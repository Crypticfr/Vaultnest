import assert from "node:assert/strict";
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  CHUNK_RECORD_HEADER_BYTES,
  CHUNK_SIZE,
  CONTAINER_HEADER_BYTES,
  initCrypto,
  initializeVaultRecord,
  NONCE_BYTES,
  TAG_BYTES,
  unlockMasterKeyWithPassword,
  zeroize,
} from "../src/crypto/index.js";
import {
  decryptFileFromVault,
  encryptFileToVault,
  getBlobPath,
  getMetaPath,
  getVaultPaths,
  inspectFileInVault,
  writeNewVaultRecord,
} from "../src/storage/index.js";

const FULL_CHUNK_RECORD_BYTES =
  CHUNK_RECORD_HEADER_BYTES + NONCE_BYTES + CHUNK_SIZE + TAG_BYTES;

function makeBuffer(length: number, fillByte: number): Uint8Array {
  const buf = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    buf[i] = (fillByte + i * 31) & 0xff;
  }
  return buf;
}

describe("tamper resistance: modified bytes, missing, reordered, duplicated, swapped chunks", () => {
  let tmpRoot: string;
  let masterKey: Uint8Array;
  let baseVaultPaths: ReturnType<typeof getVaultPaths>;
  let fileAId: string;
  let fileBId: string;

  before(async () => {
    await initCrypto();
    tmpRoot = await mkdtemp(path.join(os.tmpdir(), "vaultnest-tamper-"));
    const srcDir = path.join(tmpRoot, "src");
    await mkdir(srcDir, { recursive: true });

    baseVaultPaths = getVaultPaths(path.join(tmpRoot, "base-vault"));
    const password = "tamper-test-password-123";
    const { vault } = initializeVaultRecord(password);
    await writeNewVaultRecord(baseVaultPaths, vault);
    masterKey = unlockMasterKeyWithPassword(vault, password);

    // File A: 3 chunks (4 MiB + 4 MiB + 1024 B)
    const fileAPath = path.join(srcDir, "file-a.bin");
    await writeFile(fileAPath, makeBuffer(CHUNK_SIZE * 2 + 1024, 1));
    fileAId = (await encryptFileToVault(fileAPath, baseVaultPaths, masterKey)).fileId;

    // File B: 3 chunks (different content, same chunk layout)
    const fileBPath = path.join(srcDir, "file-b.bin");
    await writeFile(fileBPath, makeBuffer(CHUNK_SIZE * 2 + 1024, 77));
    fileBId = (await encryptFileToVault(fileBPath, baseVaultPaths, masterKey)).fileId;
  });

  after(async () => {
    zeroize(masterKey);
    await rm(tmpRoot, { recursive: true, force: true });
  });

  async function expectDecryptFailsCleanly(
    name: string,
    mutate: (blob: Uint8Array, otherBlob: Uint8Array, metaPath: string, otherMetaPath: string) => Promise<Uint8Array | void>
  ): Promise<void> {
    const caseDir = path.join(tmpRoot, `case-${name.replace(/[^a-z0-9]/gi, "_")}`);
    const outDir = path.join(caseDir, "out");
    const vaultPaths = getVaultPaths(path.join(caseDir, "vault"));
    await mkdir(vaultPaths.filesDir, { recursive: true });
    await mkdir(outDir, { recursive: true });

    await copyFile(baseVaultPaths.vaultJsonPath, vaultPaths.vaultJsonPath);
    const metaPath = getMetaPath(vaultPaths, fileAId);
    const blobPath = getBlobPath(vaultPaths, fileAId);
    const otherMetaPath = getMetaPath(baseVaultPaths, fileBId);

    await copyFile(getMetaPath(baseVaultPaths, fileAId), metaPath);
    await copyFile(getBlobPath(baseVaultPaths, fileAId), blobPath);

    const blob = new Uint8Array(await readFile(blobPath));
    const otherBlob = new Uint8Array(await readFile(getBlobPath(baseVaultPaths, fileBId)));
    const mutated = await mutate(blob, otherBlob, metaPath, otherMetaPath);
    if (mutated) {
      await writeFile(blobPath, mutated);
    }

    await assert.rejects(() => decryptFileFromVault(fileAId, vaultPaths, masterKey, outDir));

    // Guarantee: NO partial output file and NO leftover .tmp file.
    const outEntries = await readdir(outDir);
    assert.deepEqual(
      outEntries,
      [],
      `Expected empty output directory after failed decrypt (${name}), found: ${outEntries.join(", ")}`
    );
  }

  it("rejects modified container magic", async () => {
    await expectDecryptFailsCleanly("bad-magic", async (blob) => {
      blob[0] ^= 0xff;
      return blob;
    });
  });

  it("rejects modified container version", async () => {
    await expectDecryptFailsCleanly("bad-version", async (blob) => {
      blob[4] = 2;
      return blob;
    });
  });

  it("rejects modified chunk nonce", async () => {
    await expectDecryptFailsCleanly("bad-nonce", async (blob) => {
      blob[CONTAINER_HEADER_BYTES + CHUNK_RECORD_HEADER_BYTES] ^= 0x01;
      return blob;
    });
  });

  it("rejects modified ciphertext byte in chunk 1", async () => {
    await expectDecryptFailsCleanly("bad-ciphertext-chunk1", async (blob) => {
      blob[CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES + 100] ^= 0x80;
      return blob;
    });
  });

  it("rejects modified last-chunk flag", async () => {
    await expectDecryptFailsCleanly("bad-flags", async (blob) => {
      blob[CONTAINER_HEADER_BYTES] = 0x01; // Flip chunk 0 from intermediate to last
      return blob;
    });
  });

  it("rejects missing middle chunk", async () => {
    await expectDecryptFailsCleanly("missing-middle", async (blob) => {
      const header = blob.subarray(0, CONTAINER_HEADER_BYTES);
      const c0 = blob.subarray(CONTAINER_HEADER_BYTES, CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES);
      const c2 = blob.subarray(CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2);
      const out = new Uint8Array(header.length + c0.length + c2.length);
      out.set(header, 0);
      out.set(c0, header.length);
      out.set(c2, header.length + c0.length);
      return out;
    });
  });

  it("rejects missing final chunk (truncation)", async () => {
    await expectDecryptFailsCleanly("truncated-last", async (blob) => {
      return blob.slice(0, CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2);
    });
  });

  it("rejects zero-chunk container (truncated after header)", async () => {
    await expectDecryptFailsCleanly("zero-chunks", async (blob) => {
      return blob.slice(0, CONTAINER_HEADER_BYTES);
    });
  });

  it("rejects reordered chunks (chunk 0 and chunk 1 swapped)", async () => {
    await expectDecryptFailsCleanly("reordered", async (blob) => {
      const header = blob.subarray(0, CONTAINER_HEADER_BYTES);
      const c0 = blob.subarray(CONTAINER_HEADER_BYTES, CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES);
      const c1 = blob.subarray(
        CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES,
        CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2
      );
      const c2 = blob.subarray(CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2);
      const out = new Uint8Array(blob.length);
      out.set(header, 0);
      out.set(c1, header.length);
      out.set(c0, header.length + c1.length);
      out.set(c2, header.length + c1.length + c0.length);
      return out;
    });
  });

  it("rejects duplicated chunk (chunk 0 repeated)", async () => {
    await expectDecryptFailsCleanly("duplicated", async (blob) => {
      const header = blob.subarray(0, CONTAINER_HEADER_BYTES);
      const c0 = blob.subarray(CONTAINER_HEADER_BYTES, CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES);
      const c2 = blob.subarray(CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2);
      const out = new Uint8Array(header.length + c0.length * 2 + c2.length);
      out.set(header, 0);
      out.set(c0, header.length);
      out.set(c0, header.length + c0.length);
      out.set(c2, header.length + c0.length * 2);
      return out;
    });
  });

  it("rejects chunk swapped from another file", async () => {
    await expectDecryptFailsCleanly("swapped-from-file-b", async (blob, otherBlob) => {
      const out = blob.slice();
      const start = CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES;
      const end = CONTAINER_HEADER_BYTES + FULL_CHUNK_RECORD_BYTES * 2;
      out.set(otherBlob.subarray(start, end), start);
      return out;
    });
  });

  it("rejects trailing bytes appended after the final chunk", async () => {
    await expectDecryptFailsCleanly("trailing-bytes", async (blob) => {
      const out = new Uint8Array(blob.length + 1);
      out.set(blob, 0);
      out[blob.length] = 0x42;
      return out;
    });
  });

  it("rejects swapped encryptedFilename from another file", async () => {
    await expectDecryptFailsCleanly("swapped-filename", async (_blob, _otherBlob, metaPath, otherMetaPath) => {
      const metaA = JSON.parse(await readFile(metaPath, "utf8"));
      const metaB = JSON.parse(await readFile(otherMetaPath, "utf8"));
      metaA.encryptedFilename = metaB.encryptedFilename;
      await writeFile(metaPath, JSON.stringify(metaA, null, 2));
    });
  });

  it("rejects swapped encryptedFileKey from another file", async () => {
    await expectDecryptFailsCleanly("swapped-filekey", async (_blob, _otherBlob, metaPath, otherMetaPath) => {
      const metaA = JSON.parse(await readFile(metaPath, "utf8"));
      const metaB = JSON.parse(await readFile(otherMetaPath, "utf8"));
      metaA.encryptedFileKey = metaB.encryptedFileKey;
      await writeFile(metaPath, JSON.stringify(metaA, null, 2));
    });
  });

  it("inspect reports trailing data anomaly without decrypting", async () => {
    const caseDir = path.join(tmpRoot, "case-inspect-trailing");
    const vaultPaths = getVaultPaths(path.join(caseDir, "vault"));
    await mkdir(vaultPaths.filesDir, { recursive: true });
    await copyFile(getMetaPath(baseVaultPaths, fileAId), getMetaPath(vaultPaths, fileAId));
    const orig = new Uint8Array(await readFile(getBlobPath(baseVaultPaths, fileAId)));
    const appended = new Uint8Array(orig.length + 5);
    appended.set(orig, 0);
    await writeFile(getBlobPath(vaultPaths, fileAId), appended);

    const inspected = await inspectFileInVault(fileAId, vaultPaths);
    assert.ok(inspected.anomalies.some((a) => a.includes("Trailing data")));
  });
});

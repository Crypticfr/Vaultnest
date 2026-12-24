import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  CHUNK_SIZE,
  initCrypto,
  initializeVaultRecord,
  rewrapVaultForPasswordChange,
  rewrapVaultForRecovery,
  unlockMasterKeyWithPassword,
  unlockMasterKeyWithRecoveryKey,
  zeroize,
} from "../src/crypto/index.js";
import {
  decryptFileFromVault,
  encryptFileToVault,
  getMetaPath,
  getVaultPaths,
  inspectFileInVault,
  listFilesInVault,
  readVaultRecord,
  replaceVaultRecord,
  StorageError,
  validateFileId,
  writeNewVaultRecord,
} from "../src/storage/index.js";

function sha256(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function deterministicBytes(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    out[i] = (state >>> 24) & 0xff;
  }
  return out;
}

describe("vault: round trips, password change, recovery, and overwrite rules", () => {
  let tmpRoot: string;

  before(async () => {
    await initCrypto();
    tmpRoot = await mkdtemp(path.join(os.tmpdir(), "vaultnest-test-"));
  });

  after(async () => {
    await rm(tmpRoot, { recursive: true, force: true });
  });

  it("round-trips empty, small, exact-chunk-size, and multi-chunk files with matching SHA-256", async () => {
    const workDir = path.join(tmpRoot, "roundtrip");
    const srcDir = path.join(workDir, "src");
    const outDir = path.join(workDir, "out");
    const vaultPaths = getVaultPaths(path.join(workDir, "vault"));

    const password = "correct-horse-battery-staple";
    const { vault } = initializeVaultRecord(password);
    await writeNewVaultRecord(vaultPaths, vault);

    const masterKey = unlockMasterKeyWithPassword(vault, password);
    try {
      const cases = [
        { name: "empty.bin", bytes: new Uint8Array(0), expectedChunks: 1 },
        { name: "small-note.txt", bytes: new TextEncoder().encode("hello vaultnest!"), expectedChunks: 1 },
        { name: "exact-4mib.bin", bytes: deterministicBytes(CHUNK_SIZE, 42), expectedChunks: 1 },
        { name: "multi-4mib-plus-1.bin", bytes: deterministicBytes(CHUNK_SIZE + 1, 99), expectedChunks: 2 },
        { name: "multi-3-chunks.bin", bytes: deterministicBytes(CHUNK_SIZE * 2 + 1234, 7), expectedChunks: 3 },
      ];

      await import("node:fs/promises").then((fs) => fs.mkdir(srcDir, { recursive: true }));
      await import("node:fs/promises").then((fs) => fs.mkdir(outDir, { recursive: true }));

      const stored: Array<{ fileId: string; name: string; hash: string; size: number }> = [];

      for (const tc of cases) {
        const srcPath = path.join(srcDir, tc.name);
        await writeFile(srcPath, tc.bytes);
        const enc = await encryptFileToVault(srcPath, vaultPaths, masterKey);
        assert.equal(enc.chunkCount, tc.expectedChunks, `${tc.name} chunk count`);
        assert.equal(enc.plaintextBytes, tc.bytes.byteLength);

        const dec = await decryptFileFromVault(enc.fileId, vaultPaths, masterKey, outDir);
        const recovered = await readFile(dec.outputPath);
        assert.equal(sha256(recovered), sha256(tc.bytes), `${tc.name} SHA-256 mismatch`);
        assert.equal(dec.filename, tc.name);

        const inspected = await inspectFileInVault(enc.fileId, vaultPaths);
        assert.equal(inspected.containerHeaderValid, true);
        assert.equal(inspected.chunkCount, tc.expectedChunks);
        assert.equal(inspected.computedPlaintextBytes, tc.bytes.byteLength);
        assert.deepEqual(inspected.anomalies, []);

        stored.push({
          fileId: enc.fileId,
          name: tc.name,
          hash: sha256(tc.bytes),
          size: tc.bytes.byteLength,
        });
      }

      // list decrypts all filenames and reveals no errors.
      const listed = await listFilesInVault(vaultPaths, masterKey);
      assert.equal(listed.length, cases.length);
      for (const item of listed) {
        assert.equal(item.status, "ok");
      }

      // Confirm no leftover .tmp files exist in vault/files or outDir.
      const vaultEntries = await readdir(vaultPaths.filesDir);
      const outEntries = await readdir(outDir);
      assert.equal(vaultEntries.some((f) => f.endsWith(".tmp")), false);
      assert.equal(outEntries.some((f) => f.endsWith(".tmp")), false);

      // Confirm on-disk names are strictly random hex IDs (no original filenames leaked).
      for (const entry of vaultEntries) {
        assert.match(entry, /^[0-9a-f]{32}\.(meta\.json|enc)$/);
      }

      // Confirm wrong password fails cleanly.
      assert.throws(() => unlockMasterKeyWithPassword(vault, "wrong-password-1234"));

      // Confirm decrypt refuses to overwrite existing output file (hard-link publish).
      const targetPath = path.join(outDir, stored[1].name);
      const beforeOverwriteAttempt = await readFile(targetPath);
      await assert.rejects(
        () => decryptFileFromVault(stored[1].fileId, vaultPaths, masterKey, outDir),
        (err: unknown) => err instanceof StorageError && err.code === "FILE_EXISTS"
      );
      assert.deepEqual(await readFile(targetPath), beforeOverwriteAttempt);
      assert.equal((await readdir(outDir)).some((f) => f.endsWith(".tmp")), false);
    } finally {
      zeroize(masterKey);
    }
  });

  it("password change and recovery (with key rotation) still open existing files, while old vault.json snapshots remain usable", async () => {
    const workDir = path.join(tmpRoot, "pw-recover");
    const srcDir = path.join(workDir, "src");
    const outDir = path.join(workDir, "out");
    const vaultPaths = getVaultPaths(path.join(workDir, "vault"));

    await import("node:fs/promises").then((fs) => fs.mkdir(srcDir, { recursive: true }));
    await import("node:fs/promises").then((fs) => fs.mkdir(outDir, { recursive: true }));

    const pw1 = "first-password-1234";
    const pw2 = "second-password-5678";
    const pw3 = "third-password-9012";

    const { vault: v1, recoveryKeyFormatted: rec1 } = initializeVaultRecord(pw1);
    await writeNewVaultRecord(vaultPaths, v1);

    // Writing a brand-new vault over an existing vault.json MUST fail (hard-link publish).
    await assert.rejects(
      () => writeNewVaultRecord(vaultPaths, v1),
      (err: unknown) => err instanceof StorageError && err.code === "FILE_EXISTS"
    );

    const payload = deterministicBytes(250_000, 123);
    const srcPath = path.join(srcDir, "keep-me.bin");
    await writeFile(srcPath, payload);
    const expectedHash = sha256(payload);

    let fileId: string;
    let mk = unlockMasterKeyWithPassword(v1, pw1);
    try {
      const enc = await encryptFileToVault(srcPath, vaultPaths, mk);
      fileId = enc.fileId;

      // Change password (atomic rename over existing vault.json).
      const v2 = rewrapVaultForPasswordChange(v1, mk, pw2);
      await replaceVaultRecord(vaultPaths, v2);
    } finally {
      zeroize(mk);
    }

    const v2Disk = await readVaultRecord(vaultPaths);
    assert.throws(() => unlockMasterKeyWithPassword(v2Disk, pw1));
    // Old snapshot v1 STILL works with old password pw1.
    const mkOldPw = unlockMasterKeyWithPassword(v1, pw1);
    zeroize(mkOldPw);

    // New password opens existing file.
    mk = unlockMasterKeyWithPassword(v2Disk, pw2);
    try {
      const dec1 = await decryptFileFromVault(fileId, vaultPaths, mk, outDir);
      assert.equal(sha256(await readFile(dec1.outputPath)), expectedHash);
    } finally {
      zeroize(mk);
    }

    // Recover using rec1, set pw3, AND rotate recovery key to rec2.
    mk = unlockMasterKeyWithRecoveryKey(v2Disk, rec1);
    let rec2: string;
    try {
      const recovered = rewrapVaultForRecovery(v2Disk, mk, pw3);
      rec2 = recovered.recoveryKeyFormatted;
      assert.notEqual(rec2, rec1);
      // Replaces existing vault.json via atomic rename.
      await replaceVaultRecord(vaultPaths, recovered.vault);
    } finally {
      zeroize(mk);
    }

    const v3Disk = await readVaultRecord(vaultPaths);
    // Old password and old recovery key fail on the updated vault.json.
    assert.throws(() => unlockMasterKeyWithPassword(v3Disk, pw2));
    assert.throws(() => unlockMasterKeyWithRecoveryKey(v3Disk, rec1));

    // Old snapshot v2 STILL works with old recovery key rec1.
    const mkOldRec = unlockMasterKeyWithRecoveryKey(v2Disk, rec1);
    zeroize(mkOldRec);

    // New password and new rotated recovery key both open existing file.
    const outDir2 = path.join(workDir, "out2");
    const outDir3 = path.join(workDir, "out3");
    await import("node:fs/promises").then((fs) => fs.mkdir(outDir2, { recursive: true }));
    await import("node:fs/promises").then((fs) => fs.mkdir(outDir3, { recursive: true }));

    const mkPw3 = unlockMasterKeyWithPassword(v3Disk, pw3);
    try {
      const dec2 = await decryptFileFromVault(fileId, vaultPaths, mkPw3, outDir2);
      assert.equal(sha256(await readFile(dec2.outputPath)), expectedHash);
    } finally {
      zeroize(mkPw3);
    }

    const mkRec2 = unlockMasterKeyWithRecoveryKey(v3Disk, rec2);
    try {
      const dec3 = await decryptFileFromVault(fileId, vaultPaths, mkRec2, outDir3);
      assert.equal(sha256(await readFile(dec3.outputPath)), expectedHash);
    } finally {
      zeroize(mkRec2);
    }
  });

  it("flags corrupted metadata in list without crashing and rejects traversal file IDs", async () => {
    const workDir = path.join(tmpRoot, "list-corrupt");
    const srcDir = path.join(workDir, "src");
    const vaultPaths = getVaultPaths(path.join(workDir, "vault"));
    await import("node:fs/promises").then((fs) => fs.mkdir(srcDir, { recursive: true }));

    const password = "list-test-password-123";
    const { vault } = initializeVaultRecord(password);
    await writeNewVaultRecord(vaultPaths, vault);

    const mk = unlockMasterKeyWithPassword(vault, password);
    try {
      const p1 = path.join(srcDir, "good.txt");
      const p2 = path.join(srcDir, "corrupt.txt");
      await writeFile(p1, "good data");
      await writeFile(p2, "bad data");

      const f1 = await encryptFileToVault(p1, vaultPaths, mk);
      const f2 = await encryptFileToVault(p2, vaultPaths, mk);

      // Corrupt f2's metadata JSON.
      await writeFile(getMetaPath(vaultPaths, f2.fileId), "{ not valid json");

      const listed = await listFilesInVault(vaultPaths, mk);
      assert.equal(listed.length, 2);
      const good = listed.find((i) => i.fileId === f1.fileId);
      const bad = listed.find((i) => i.fileId === f2.fileId);
      assert.equal(good?.status, "ok");
      assert.equal(bad?.status, "corrupted");

      assert.throws(() => validateFileId("../../etc/passwd"));
      assert.throws(() => validateFileId("NOTHEX".padEnd(32, "0")));
    } finally {
      zeroize(mk);
    }
  });
});

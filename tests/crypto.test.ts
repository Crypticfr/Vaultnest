import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import {
  buildContainerHeader,
  CHUNK_SIZE,
  createChunkAadBuffer,
  decodeFilenamePayload,
  decryptFileKey,
  decryptFilename,
  deriveKeysFromPassword,
  encodeFilenamePayload,
  encryptFileKey,
  encryptFilename,
  FORMAT_VERSION,
  generateFileId,
  generateFileKey,
  initCrypto,
  initializeVaultRecord,
  MAX_KDF_MEMLIMIT,
  MAX_KDF_OPSLIMIT,
  parseContainerHeader,
  parseRecoveryKey,
  rewrapVaultForPasswordChange,
  rewrapVaultForRecovery,
  unlockMasterKeyWithPassword,
  unlockMasterKeyWithRecoveryKey,
  updateChunkAad,
  validateFilename,
  validateKdfParams,
  validateNewPassword,
  VaultCryptoError,
  zeroize,
} from "../src/crypto/index.js";
import { validateFileMetadata } from "../src/storage/index.js";
import sodium from "libsodium-wrappers-sumo";

before(async () => {
  await initCrypto();
});

describe("crypto: password policy & KDF separation", () => {
  it("rejects passwords shorter than 12 Unicode code points", () => {
    assert.throws(() => validateNewPassword("short"), (err: unknown) => {
      return err instanceof VaultCryptoError && err.code === "PASSWORD_TOO_SHORT";
    });
    assert.throws(() => validateNewPassword("12345678901"), (err: unknown) => {
      return err instanceof VaultCryptoError && err.code === "PASSWORD_TOO_SHORT";
    });
    // 11 emojis = 22 UTF-16 code units, but only 11 Unicode code points -> must reject.
    assert.throws(() => validateNewPassword("🔑".repeat(11)), (err: unknown) => {
      return err instanceof VaultCryptoError && err.code === "PASSWORD_TOO_SHORT";
    });
    // 12 emojis = 12 code points -> accepted.
    assert.doesNotThrow(() => validateNewPassword("🔑".repeat(12)));
    assert.doesNotThrow(() => validateNewPassword("correct horse battery staple"));
  });

  it("enforces NFC normalization identically across decomposed/composed passwords", () => {
    const salt = sodium.randombytes_buf(16);
    const nfc = "café-secure-pass";
    const nfd = "cafe\u0301-secure-pass";
    assert.notEqual(nfc, nfd);

    const k1 = deriveKeysFromPassword(
      nfc,
      salt,
      sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
      sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE
    );
    const k2 = deriveKeysFromPassword(
      nfd,
      salt,
      sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
      sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE
    );
    try {
      assert.deepEqual(k1.authKey, k2.authKey);
      assert.deepEqual(k1.wrapKey, k2.wrapKey);
      assert.notDeepEqual(k1.authKey, k1.wrapKey);
    } finally {
      zeroize(k1.authKey, k1.wrapKey, k2.authKey, k2.wrapKey);
    }
  });

  it("enforces KDF minimum and maximum parameter bounds", () => {
    const { vault } = initializeVaultRecord("strong-password-1234");
    assert.doesNotThrow(() => validateKdfParams(vault.kdf));

    assert.throws(() =>
      validateKdfParams({ ...vault.kdf, opslimit: vault.kdf.opslimit - 1 })
    );
    assert.throws(() =>
      validateKdfParams({ ...vault.kdf, memlimit: vault.kdf.memlimit - 1 })
    );
    assert.throws(() =>
      validateKdfParams({ ...vault.kdf, opslimit: MAX_KDF_OPSLIMIT + 1 })
    );
    assert.throws(() =>
      validateKdfParams({ ...vault.kdf, memlimit: MAX_KDF_MEMLIMIT + 1 })
    );
    assert.throws(() =>
      validateKdfParams({ ...vault.kdf, algorithm: "pbkdf2" as never })
    );
  });

  it("rejects swapping passwordWrappedMasterKey and recoveryWrappedMasterKey (domain separation)", () => {
    const password = "alpha-beta-gamma-delta";
    const { vault, recoveryKeyFormatted } = initializeVaultRecord(password);

    const swapped = {
      ...vault,
      passwordWrappedMasterKey: vault.recoveryWrappedMasterKey,
      recoveryWrappedMasterKey: vault.passwordWrappedMasterKey,
    };

    assert.throws(() => unlockMasterKeyWithPassword(swapped, password));
    assert.throws(() => unlockMasterKeyWithRecoveryKey(swapped, recoveryKeyFormatted));
  });

  it("rejects transplanting wrapped master key to a different accountId", () => {
    const password = "alpha-beta-gamma-delta";
    const { vault } = initializeVaultRecord(password);
    const otherAccountId = sodium.to_hex(sodium.randombytes_buf(16));

    assert.throws(() =>
      unlockMasterKeyWithPassword({ ...vault, accountId: otherAccountId }, password)
    );
  });

  it("rejects malformed or invalid recovery keys", () => {
    assert.throws(() => parseRecoveryKey(""));
    assert.throws(() => parseRecoveryKey("INVALID-CHAR-0189"));
    assert.throws(() => parseRecoveryKey("AAAA-BBBB"));
  });

  it("enforces password policy on change-password and recover rewrap", () => {
    const { vault } = initializeVaultRecord("original-password-99");
    const masterKey = unlockMasterKeyWithPassword(vault, "original-password-99");
    try {
      assert.throws(() => rewrapVaultForPasswordChange(vault, masterKey, "too-short"));
      assert.throws(() => rewrapVaultForRecovery(vault, masterKey, "too-short"));
    } finally {
      zeroize(masterKey);
    }
  });
});

describe("crypto: shared filename validation & padding", () => {
  it("accepts valid names including Unicode and exact 255 UTF-8 byte boundary", () => {
    assert.equal(validateFilename("report-2026.pdf"), "report-2026.pdf");
    assert.equal(validateFilename("résumé.txt"), "résumé.txt");
    const exact255 = "a".repeat(255);
    assert.equal(validateFilename(exact255), exact255);
    const payload = encodeFilenamePayload(exact255);
    assert.equal(payload.byteLength, 320); // 2 + 255 = 257 -> rounded up to 5 * 64
    assert.equal(decodeFilenamePayload(payload), exact255);
  });

  it("rejects unsafe names and names exceeding 255 UTF-8 bytes", () => {
    const invalid = [
      "",
      ".",
      "..",
      "a/b.txt",
      "a\\b.txt",
      "bad\0name.txt",
      "bad\nname.txt",
      "C:secret.txt",
      "trailing ",
      "trailing.",
      "CON",
      "nul.txt",
      "COM1",
      "lpt9.log",
      "a".repeat(256),
      "é".repeat(128), // 128 * 2 = 256 UTF-8 bytes
    ];
    for (const name of invalid) {
      assert.throws(
        () => validateFilename(name),
        (err: unknown) => err instanceof VaultCryptoError && err.code === "INVALID_FILENAME",
        `Expected rejection for filename ${JSON.stringify(name)}`
      );
    }
  });

  it("pads filenames to 64-byte buckets and rejects tampered non-zero padding", () => {
    const payload = encodeFilenamePayload("notes.txt");
    assert.equal(payload.byteLength, 64);
    assert.equal(decodeFilenamePayload(payload), "notes.txt");

    payload[63] = 0x01;
    assert.throws(() => decodeFilenamePayload(payload));
  });

  it("binds encryptedFilename and encryptedFileKey to fileId", () => {
    const masterKey = sodium.randombytes_buf(32);
    const fileKey = generateFileKey();
    const fileIdA = generateFileId();
    const fileIdB = generateFileId();
    try {
      const wrappedKey = encryptFileKey(fileKey, masterKey, fileIdA);
      const wrappedName = encryptFilename("secret.doc", fileKey, fileIdA);

      assert.deepEqual(decryptFileKey(wrappedKey, masterKey, fileIdA), fileKey);
      assert.equal(decryptFilename(wrappedName, fileKey, fileIdA), "secret.doc");

      assert.throws(() => decryptFileKey(wrappedKey, masterKey, fileIdB));
      assert.throws(() => decryptFilename(wrappedName, fileKey, fileIdB));
    } finally {
      zeroize(masterKey, fileKey);
    }
  });
});

describe("crypto: fixed 4 MiB chunk size & chunk AAD", () => {
  it("accepts only 4 MiB chunk size in format version 1", () => {
    const fileId = generateFileId();
    const validHeader = buildContainerHeader(fileId, FORMAT_VERSION, CHUNK_SIZE);
    const parsed = parseContainerHeader(validHeader, fileId);
    assert.equal(parsed.chunkSize, CHUNK_SIZE);

    assert.throws(() => buildContainerHeader(fileId, FORMAT_VERSION, 1024 * 1024));
    assert.throws(() => buildContainerHeader(fileId, FORMAT_VERSION, 8 * 1024 * 1024));

    const badHeader = validHeader.slice();
    badHeader[21] = 0;
    badHeader[22] = 16; // 1 MiB instead of 4 MiB
    badHeader[23] = 0;
    badHeader[24] = 0;
    assert.throws(() => parseContainerHeader(badHeader, fileId));

    const validMeta = {
      version: FORMAT_VERSION,
      fileId: sodium.to_hex(fileId),
      cipher: "xchacha20-poly1305-ietf",
      chunkSize: CHUNK_SIZE,
      createdAt: new Date().toISOString(),
      encryptedFileKey: { nonce: "AAAA", ciphertext: "BBBB" },
      encryptedFilename: { nonce: "AAAA", ciphertext: "BBBB" },
    };
    assert.doesNotThrow(() => validateFileMetadata(validMeta));
    assert.throws(() => validateFileMetadata({ ...validMeta, chunkSize: 1024 * 1024 }));
  });

  it("mutates only chunkIndex and isLast in reused chunk AAD buffer", () => {
    const fileId = generateFileId();
    const aad = createChunkAadBuffer(FORMAT_VERSION, fileId);
    const prefixBefore = aad.slice(0, 21);

    updateChunkAad(aad, 0x0102030405, true);
    assert.deepEqual(aad.slice(0, 21), prefixBefore);
    assert.equal(aad[24], 0x01);
    assert.equal(aad[25], 0x02);
    assert.equal(aad[26], 0x03);
    assert.equal(aad[27], 0x04);
    assert.equal(aad[28], 0x05);
    assert.equal(aad[29], 0x01);
  });
});

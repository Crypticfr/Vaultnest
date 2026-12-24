/**
 * Key derivation, master key wrapping, recovery key handling, and per-file key envelopes.
 *
 * Zero Node.js APIs — safe to import in browsers as-is.
 */

import sodium from "libsodium-wrappers-sumo";
import {
  buildFileKeyAad,
  buildPasswordWrapAad,
  buildRecoveryWrapAad,
} from "./aad.js";
import {
  ACCOUNT_ID_BYTES,
  CIPHER_NAME,
  FILE_ID_BYTES,
  FORMAT_VERSION,
  KDF_ALGORITHM_NAME,
  KDF_CONTEXT,
  KEY_BYTES,
  MAX_KDF_MEMLIMIT,
  MAX_KDF_OPSLIMIT,
  NONCE_BYTES,
  SALT_BYTES,
  SUBKEY_ID_AUTH,
  SUBKEY_ID_WRAP,
  TAG_BYTES,
  VaultCryptoError,
  VaultRecord,
  WrappedValue,
  KdfParams,
} from "./constants.js";
import {
  decodeBase32Strict,
  encodeBase32Grouped,
  encodePassword,
  fromBase64Strict,
  fromHexStrict,
  toBase64,
  toHex,
  validateNewPassword,
  zeroize,
} from "./encoding.js";

/**
 * Validate KDF parameters loaded from vault.json before running Argon2id.
 * Blocks both downgrade tampering (below libsodium interactive) and DoS/OOM values.
 */
export function validateKdfParams(kdf: KdfParams): Uint8Array {
  if (kdf.algorithm !== KDF_ALGORITHM_NAME) {
    throw new VaultCryptoError(
      "UNSUPPORTED_KDF",
      `Unsupported KDF algorithm: ${String(kdf.algorithm)}.`
    );
  }
  const minOps = sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const minMem = sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;

  if (
    !Number.isInteger(kdf.opslimit) ||
    kdf.opslimit < minOps ||
    kdf.opslimit > MAX_KDF_OPSLIMIT
  ) {
    throw new VaultCryptoError(
      "INVALID_KDF_PARAMS",
      `Argon2id opslimit must be between ${minOps} and ${MAX_KDF_OPSLIMIT}.`
    );
  }
  if (
    !Number.isInteger(kdf.memlimit) ||
    kdf.memlimit < minMem ||
    kdf.memlimit > MAX_KDF_MEMLIMIT
  ) {
    throw new VaultCryptoError(
      "INVALID_KDF_PARAMS",
      `Argon2id memlimit must be between ${minMem} and ${MAX_KDF_MEMLIMIT} bytes.`
    );
  }
  return fromBase64Strict(kdf.salt, SALT_BYTES);
}

/**
 * Derive authKey and wrapKey from the user password using Argon2id -> BLAKE2b KDF.
 *
 * authKey (id=1) is kept strictly separate from wrapKey (id=2) so a future server
 * compromise of authKey reveals nothing about wrapKey or rootKey.
 *
 * Callers must wipe both returned keys with zeroize() once finished.
 */
export function deriveKeysFromPassword(
  password: string,
  salt: Uint8Array,
  opslimit: number,
  memlimit: number
): { authKey: Uint8Array; wrapKey: Uint8Array } {
  const pwBytes = encodePassword(password);
  let rootKey: Uint8Array | undefined;
  try {
    rootKey = sodium.crypto_pwhash(
      KEY_BYTES,
      pwBytes,
      salt,
      opslimit,
      memlimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );
    const authKey = sodium.crypto_kdf_derive_from_key(
      KEY_BYTES,
      SUBKEY_ID_AUTH,
      KDF_CONTEXT,
      rootKey
    );
    const wrapKey = sodium.crypto_kdf_derive_from_key(
      KEY_BYTES,
      SUBKEY_ID_WRAP,
      KDF_CONTEXT,
      rootKey
    );
    return { authKey, wrapKey };
  } finally {
    zeroize(pwBytes, rootKey);
  }
}

export function createRecommendedKdfParams(): { params: KdfParams; salt: Uint8Array } {
  const salt = sodium.randombytes_buf(SALT_BYTES);
  const params: KdfParams = {
    algorithm: KDF_ALGORITHM_NAME,
    opslimit: sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    memlimit: sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    salt: toBase64(salt),
  };
  return { params, salt };
}

function wrapSecretKey(
  secretKey: Uint8Array,
  wrappingKey: Uint8Array,
  aad: Uint8Array
): WrappedValue {
  if (secretKey.length !== KEY_BYTES || wrappingKey.length !== KEY_BYTES) {
    throw new VaultCryptoError("INVALID_KEY_LENGTH", `Keys must be ${KEY_BYTES} bytes.`);
  }
  const nonce = sodium.randombytes_buf(NONCE_BYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    secretKey,
    aad,
    null,
    nonce,
    wrappingKey
  );
  return {
    nonce: toBase64(nonce),
    ciphertext: toBase64(ciphertext),
  };
}

function unwrapSecretKey(
  wrapped: WrappedValue,
  wrappingKey: Uint8Array,
  aad: Uint8Array,
  errorCode: string,
  errorMessage: string
): Uint8Array {
  if (wrappingKey.length !== KEY_BYTES) {
    throw new VaultCryptoError("INVALID_KEY_LENGTH", `Keys must be ${KEY_BYTES} bytes.`);
  }
  const nonce = fromBase64Strict(wrapped.nonce, NONCE_BYTES);
  const ciphertext = fromBase64Strict(wrapped.ciphertext, KEY_BYTES + TAG_BYTES);
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      aad,
      nonce,
      wrappingKey
    );
  } catch {
    throw new VaultCryptoError(errorCode, errorMessage);
  }
}

export function formatRecoveryKey(recoveryKey: Uint8Array): string {
  if (recoveryKey.length !== KEY_BYTES) {
    throw new VaultCryptoError("INVALID_RECOVERY_KEY", `Recovery key must be ${KEY_BYTES} bytes.`);
  }
  return encodeBase32Grouped(recoveryKey, 4);
}

export function parseRecoveryKey(input: string): Uint8Array {
  return decodeBase32Strict(input, KEY_BYTES);
}

/**
 * Create a brand-new vault record and its one-time Base32 recovery key.
 * authKey is derived per the spec and immediately wiped (never stored on disk).
 */
export function initializeVaultRecord(
  password: string,
  nowIso = new Date().toISOString()
): { vault: VaultRecord; recoveryKeyFormatted: string } {
  validateNewPassword(password);

  const accountId = sodium.randombytes_buf(ACCOUNT_ID_BYTES);
  const masterKey = sodium.randombytes_buf(KEY_BYTES);
  const recoveryKey = sodium.randombytes_buf(KEY_BYTES);
  const { params: kdf, salt } = createRecommendedKdfParams();

  let authKey: Uint8Array | undefined;
  let wrapKey: Uint8Array | undefined;
  try {
    ({ authKey, wrapKey } = deriveKeysFromPassword(
      password,
      salt,
      kdf.opslimit,
      kdf.memlimit
    ));

    const passwordWrappedMasterKey = wrapSecretKey(
      masterKey,
      wrapKey,
      buildPasswordWrapAad(FORMAT_VERSION, accountId)
    );
    const recoveryWrappedMasterKey = wrapSecretKey(
      masterKey,
      recoveryKey,
      buildRecoveryWrapAad(FORMAT_VERSION, accountId)
    );
    const recoveryKeyFormatted = formatRecoveryKey(recoveryKey);

    const vault: VaultRecord = {
      version: FORMAT_VERSION,
      accountId: toHex(accountId),
      cipher: CIPHER_NAME,
      kdf,
      passwordWrappedMasterKey,
      recoveryWrappedMasterKey,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    return { vault, recoveryKeyFormatted };
  } finally {
    zeroize(masterKey, recoveryKey, authKey, wrapKey);
  }
}

/**
 * Unlock the 32-byte masterKey using the user password.
 * Caller is responsible for calling zeroize(masterKey) when done.
 */
export function unlockMasterKeyWithPassword(
  vault: VaultRecord,
  password: string
): Uint8Array {
  const accountId = fromHexStrict(vault.accountId, ACCOUNT_ID_BYTES);
  const salt = validateKdfParams(vault.kdf);

  let authKey: Uint8Array | undefined;
  let wrapKey: Uint8Array | undefined;
  try {
    ({ authKey, wrapKey } = deriveKeysFromPassword(
      password,
      salt,
      vault.kdf.opslimit,
      vault.kdf.memlimit
    ));
    return unwrapSecretKey(
      vault.passwordWrappedMasterKey,
      wrapKey,
      buildPasswordWrapAad(vault.version, accountId),
      "WRONG_PASSWORD_OR_CORRUPT_VAULT",
      "Invalid password or corrupted vault metadata."
    );
  } finally {
    zeroize(authKey, wrapKey);
  }
}

/**
 * Unlock the 32-byte masterKey using the Base32 recovery key.
 * Caller is responsible for calling zeroize(masterKey) when done.
 */
export function unlockMasterKeyWithRecoveryKey(
  vault: VaultRecord,
  recoveryKeyInput: string
): Uint8Array {
  const accountId = fromHexStrict(vault.accountId, ACCOUNT_ID_BYTES);
  const recoveryKey = parseRecoveryKey(recoveryKeyInput);
  try {
    return unwrapSecretKey(
      vault.recoveryWrappedMasterKey,
      recoveryKey,
      buildRecoveryWrapAad(vault.version, accountId),
      "INVALID_RECOVERY_KEY_OR_CORRUPT_VAULT",
      "Invalid recovery key or corrupted vault metadata."
    );
  } finally {
    zeroize(recoveryKey);
  }
}

/**
 * Re-wrap an already-unlocked masterKey under a new password (fresh salt + nonce).
 * Leaves recoveryWrappedMasterKey unchanged and does not require re-encrypting files.
 * Note: Old snapshots of vault.json remain decryptable with the old password.
 */
export function rewrapVaultForPasswordChange(
  vault: VaultRecord,
  masterKey: Uint8Array,
  newPassword: string,
  nowIso = new Date().toISOString()
): VaultRecord {
  validateNewPassword(newPassword);
  const accountId = fromHexStrict(vault.accountId, ACCOUNT_ID_BYTES);
  const { params: kdf, salt } = createRecommendedKdfParams();

  let authKey: Uint8Array | undefined;
  let wrapKey: Uint8Array | undefined;
  try {
    ({ authKey, wrapKey } = deriveKeysFromPassword(
      newPassword,
      salt,
      kdf.opslimit,
      kdf.memlimit
    ));
    const passwordWrappedMasterKey = wrapSecretKey(
      masterKey,
      wrapKey,
      buildPasswordWrapAad(vault.version, accountId)
    );
    return {
      ...vault,
      kdf,
      passwordWrappedMasterKey,
      updatedAt: nowIso,
    };
  } finally {
    zeroize(authKey, wrapKey);
  }
}

/**
 * Re-wrap an already-unlocked masterKey under BOTH a new password AND a freshly
 * rotated recovery key.
 * Note: Old snapshots of vault.json still work with the old password or old recovery key
 * because masterKey itself is not rotated.
 */
export function rewrapVaultForRecovery(
  vault: VaultRecord,
  masterKey: Uint8Array,
  newPassword: string,
  nowIso = new Date().toISOString()
): { vault: VaultRecord; recoveryKeyFormatted: string } {
  validateNewPassword(newPassword);
  const accountId = fromHexStrict(vault.accountId, ACCOUNT_ID_BYTES);
  const { params: kdf, salt } = createRecommendedKdfParams();
  const newRecoveryKey = sodium.randombytes_buf(KEY_BYTES);

  let authKey: Uint8Array | undefined;
  let wrapKey: Uint8Array | undefined;
  try {
    ({ authKey, wrapKey } = deriveKeysFromPassword(
      newPassword,
      salt,
      kdf.opslimit,
      kdf.memlimit
    ));
    const passwordWrappedMasterKey = wrapSecretKey(
      masterKey,
      wrapKey,
      buildPasswordWrapAad(vault.version, accountId)
    );
    const recoveryWrappedMasterKey = wrapSecretKey(
      masterKey,
      newRecoveryKey,
      buildRecoveryWrapAad(vault.version, accountId)
    );
    const recoveryKeyFormatted = formatRecoveryKey(newRecoveryKey);

    return {
      vault: {
        ...vault,
        kdf,
        passwordWrappedMasterKey,
        recoveryWrappedMasterKey,
        updatedAt: nowIso,
      },
      recoveryKeyFormatted,
    };
  } finally {
    zeroize(newRecoveryKey, authKey, wrapKey);
  }
}

export function generateFileId(): Uint8Array {
  return sodium.randombytes_buf(FILE_ID_BYTES);
}

export function generateFileKey(): Uint8Array {
  return sodium.randombytes_buf(KEY_BYTES);
}

export function encryptFileKey(
  fileKey: Uint8Array,
  masterKey: Uint8Array,
  fileId: Uint8Array,
  version = FORMAT_VERSION
): WrappedValue {
  return wrapSecretKey(fileKey, masterKey, buildFileKeyAad(version, fileId));
}

export function decryptFileKey(
  wrapped: WrappedValue,
  masterKey: Uint8Array,
  fileId: Uint8Array,
  version = FORMAT_VERSION
): Uint8Array {
  return unwrapSecretKey(
    wrapped,
    masterKey,
    buildFileKeyAad(version, fileId),
    "FILE_KEY_DECRYPT_FAILED",
    "Failed to authenticate or decrypt file key."
  );
}

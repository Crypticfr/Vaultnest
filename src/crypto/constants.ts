/**
 * Format constants, cryptographic sizes, and domain separation tags.
 *
 * This module contains zero Node.js APIs so it can run unchanged in browsers.
 */

export const FORMAT_VERSION = 1;

/**
 * Only a 4 MiB chunk size is accepted in format version 1.
 * Fixing the chunk size eliminates re-framing ambiguity and allows the
 * streaming layer to reuse a single fixed-size buffer with predictable RAM.
 */
export const CHUNK_SIZE = 4 * 1024 * 1024; // 4,194,304 bytes

export const CIPHER_NAME = "xchacha20-poly1305-ietf" as const;
export const KDF_ALGORITHM_NAME = "argon2id13" as const;

/** Fixed lengths (in bytes) matching libsodium's XChaCha20-Poly1305 and Argon2id parameters. */
export const ACCOUNT_ID_BYTES = 16;
export const FILE_ID_BYTES = 16;
export const KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const NONCE_BYTES = 24;
export const TAG_BYTES = 16;

/** Minimum password length (in Unicode code points after NFC normalization) when setting a password. */
export const MIN_PASSWORD_LENGTH = 12;

/**
 * Filename rules shared identically between encrypt and decrypt.
 * 255 UTF-8 bytes matches POSIX and NTFS single-component limits.
 * Padding to 64-byte buckets hides exact filename length up to the bucket boundary.
 */
export const MAX_FILENAME_UTF8_BYTES = 255;
export const FILENAME_PAD_BLOCK_BYTES = 64;
/** 2-byte length prefix + max 255 bytes = 257 bytes -> rounded up to 5 * 64 = 320 bytes. */
export const MAX_FILENAME_PADDED_BYTES = 320;

/**
 * libsodium KDF context (must be exactly 8 ASCII bytes).
 * Using a distinct application context ensures derived subkeys cannot collide
 * with any other protocol using the same root key.
 */
export const KDF_CONTEXT = "VNESTKDF";
export const SUBKEY_ID_AUTH = 1;
export const SUBKEY_ID_WRAP = 2;

/**
 * 4-byte ASCII domain tags embedded in fixed-length binary AEAD AAD.
 * Mutually distinct tags prevent cross-purpose ciphertext transplantation
 * (for example, swapping passwordWrappedMasterKey with recoveryWrappedMasterKey).
 */
export const AAD_TAG_PASSWORD_WRAP = new Uint8Array([0x56, 0x4e, 0x50, 0x57]); // "VNPW"
export const AAD_TAG_RECOVERY_WRAP = new Uint8Array([0x56, 0x4e, 0x52, 0x57]); // "VNRW"
export const AAD_TAG_FILE_KEY = new Uint8Array([0x56, 0x4e, 0x46, 0x4b]); // "VNFK"
export const AAD_TAG_FILENAME = new Uint8Array([0x56, 0x4e, 0x46, 0x4e]); // "VNFN"
export const AAD_TAG_CHUNK = new Uint8Array([0x56, 0x4e, 0x43, 0x48]); // "VNCH"

/** Exact binary AAD sizes. */
export const KEY_AAD_BYTES = 4 + 1 + 16; // 21 bytes: tag(4) || version(1) || id(16)
export const CHUNK_AAD_BYTES = 4 + 1 + 16 + 8 + 1; // 30 bytes: tag(4) || version(1) || fileId(16) || chunkIndex(8) || isLast(1)

/** Binary chunk container format constants. */
export const CONTAINER_MAGIC = new Uint8Array([0x56, 0x4e, 0x53, 0x54]); // "VNST"
export const CONTAINER_HEADER_BYTES = 4 + 1 + FILE_ID_BYTES + 4; // 25 bytes
export const CHUNK_RECORD_HEADER_BYTES = 1 + 4; // 5 bytes: flags(1) || ciphertextLen(4 BE)
export const CHUNK_FLAG_INTERMEDIATE = 0x00;
export const CHUNK_FLAG_LAST = 0x01;

/**
 * Upper bounds on KDF parameters loaded from vault.json to defend against
 * resource-exhaustion (CPU/OOM) tampering while allowing future parameter upgrades.
 * Lower bounds are enforced dynamically against libsodium's interactive constants.
 */
export const MAX_KDF_OPSLIMIT = 16;
export const MAX_KDF_MEMLIMIT = 1024 * 1024 * 1024; // 1 GiB

/** Strict regex for validating random 128-bit hex IDs before constructing file paths. */
export const HEX_ID_REGEX = /^[0-9a-f]{32}$/;

export interface WrappedValue {
  /** Base64-encoded 24-byte random nonce. */
  nonce: string;
  /** Base64-encoded AEAD ciphertext (includes 16-byte Poly1305 tag). */
  ciphertext: string;
}

export interface KdfParams {
  algorithm: typeof KDF_ALGORITHM_NAME;
  opslimit: number;
  memlimit: number;
  /** Base64-encoded 16-byte random salt. */
  salt: string;
}

export interface VaultRecord {
  version: typeof FORMAT_VERSION;
  accountId: string;
  cipher: typeof CIPHER_NAME;
  kdf: KdfParams;
  passwordWrappedMasterKey: WrappedValue;
  recoveryWrappedMasterKey: WrappedValue;
  createdAt: string;
  updatedAt: string;
}

export interface FileMetadata {
  version: typeof FORMAT_VERSION;
  fileId: string;
  cipher: typeof CIPHER_NAME;
  chunkSize: typeof CHUNK_SIZE;
  createdAt: string;
  encryptedFileKey: WrappedValue;
  encryptedFilename: WrappedValue;
}

export class VaultCryptoError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "VaultCryptoError";
    this.code = code;
  }
}

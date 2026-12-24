/**
 * Shared filename validation, 64-byte bucket padding, and AEAD encryption.
 *
 * Both encrypt and decrypt call validateFilename() so nothing can be encrypted
 * that cannot be decrypted safely across POSIX and Windows filesystems.
 */

import sodium from "libsodium-wrappers-sumo";
import { buildFilenameAad } from "./aad.js";
import {
  FILENAME_PAD_BLOCK_BYTES,
  FORMAT_VERSION,
  MAX_FILENAME_PADDED_BYTES,
  MAX_FILENAME_UTF8_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  VaultCryptoError,
  WrappedValue,
} from "./constants.js";
import {
  decodeUtf8Strict,
  encodeUtf8,
  fromBase64Strict,
  toBase64,
  zeroize,
} from "./encoding.js";

/** Windows reserved device names (case-insensitive, with or without extension). */
const WINDOWS_RESERVED_NAME_REGEX = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i;
/** Windows drive-letter prefix such as "C:" or "C:foo". */
const WINDOWS_DRIVE_PREFIX_REGEX = /^[A-Za-z]:/;

/**
 * Validate and normalize a single filename component (basename only).
 * Used identically on encrypt (before padding) and decrypt (after decoding).
 */
export function validateFilename(rawName: string): string {
  const name = rawName.normalize("NFC");

  if (name.length === 0) {
    throw new VaultCryptoError("INVALID_FILENAME", "Filename cannot be empty.");
  }
  if (name === "." || name === "..") {
    throw new VaultCryptoError("INVALID_FILENAME", `Filename "${name}" is not allowed.`);
  }
  if (name.includes("/") || name.includes("\\")) {
    throw new VaultCryptoError("INVALID_FILENAME", "Filename must not contain path separators.");
  }
  if (WINDOWS_DRIVE_PREFIX_REGEX.test(name)) {
    throw new VaultCryptoError("INVALID_FILENAME", "Filename must not start with a drive prefix.");
  }
  if (name.endsWith(" ") || name.endsWith(".")) {
    throw new VaultCryptoError(
      "INVALID_FILENAME",
      "Filename must not end with a space or period."
    );
  }
  // Reject NUL and ASCII control chars (0x00-0x1F, 0x7F) to block injection/terminal spoofing.
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      throw new VaultCryptoError(
        "INVALID_FILENAME",
        "Filename must not contain NUL or control characters."
      );
    }
  }
  if (WINDOWS_RESERVED_NAME_REGEX.test(name)) {
    throw new VaultCryptoError(
      "INVALID_FILENAME",
      `Filename "${name}" is a reserved Windows device name.`
    );
  }

  const utf8Bytes = encodeUtf8(name);
  if (utf8Bytes.length > MAX_FILENAME_UTF8_BYTES) {
    throw new VaultCryptoError(
      "INVALID_FILENAME",
      `Filename exceeds the ${MAX_FILENAME_UTF8_BYTES}-byte UTF-8 limit (${utf8Bytes.length} bytes).`
    );
  }

  return name;
}

/**
 * Frame a validated filename as [uint16BE length][UTF-8 bytes][zero padding]
 * rounded up to a multiple of 64 bytes (min 64, max 320).
 */
export function encodeFilenamePayload(rawName: string): Uint8Array {
  const name = validateFilename(rawName);
  const nameBytes = encodeUtf8(name);
  const unpaddedLen = 2 + nameBytes.length;
  const paddedLen =
    Math.ceil(unpaddedLen / FILENAME_PAD_BLOCK_BYTES) * FILENAME_PAD_BLOCK_BYTES;

  const payload = new Uint8Array(paddedLen);
  payload[0] = (nameBytes.length >>> 8) & 0xff;
  payload[1] = nameBytes.length & 0xff;
  payload.set(nameBytes, 2);
  // Remaining bytes are already zero-initialized by Uint8Array.
  return payload;
}

/**
 * Parse and strictly validate a decrypted padded filename payload.
 */
export function decodeFilenamePayload(payload: Uint8Array): string {
  if (
    payload.length < FILENAME_PAD_BLOCK_BYTES ||
    payload.length > MAX_FILENAME_PADDED_BYTES ||
    payload.length % FILENAME_PAD_BLOCK_BYTES !== 0
  ) {
    throw new VaultCryptoError(
      "INVALID_FILENAME_PAYLOAD",
      "Decrypted filename payload has invalid padded length."
    );
  }

  const len = (payload[0] << 8) | payload[1];
  if (len === 0 || len > MAX_FILENAME_UTF8_BYTES || 2 + len > payload.length) {
    throw new VaultCryptoError(
      "INVALID_FILENAME_PAYLOAD",
      "Decrypted filename length prefix is out of range."
    );
  }

  // Enforce canonical zero padding to reject tampered padding bytes.
  for (let i = 2 + len; i < payload.length; i++) {
    if (payload[i] !== 0) {
      throw new VaultCryptoError(
        "INVALID_FILENAME_PAYLOAD",
        "Decrypted filename padding contains non-zero bytes."
      );
    }
  }

  const decoded = decodeUtf8Strict(payload.subarray(2, 2 + len));
  return validateFilename(decoded);
}

/**
 * Encrypt the padded filename under fileKey with AAD bound to (version, fileId).
 * Encrypting under fileKey isolates per-file metadata and supports future file sharing.
 */
export function encryptFilename(
  rawName: string,
  fileKey: Uint8Array,
  fileId: Uint8Array,
  version = FORMAT_VERSION
): WrappedValue {
  const payload = encodeFilenamePayload(rawName);
  const aad = buildFilenameAad(version, fileId);
  const nonce = sodium.randombytes_buf(NONCE_BYTES);
  try {
    const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      payload,
      aad,
      null,
      nonce,
      fileKey
    );
    return {
      nonce: toBase64(nonce),
      ciphertext: toBase64(ciphertext),
    };
  } finally {
    zeroize(payload);
  }
}

/**
 * Decrypt and validate the filename under fileKey with AAD bound to (version, fileId).
 */
export function decryptFilename(
  encrypted: WrappedValue,
  fileKey: Uint8Array,
  fileId: Uint8Array,
  version = FORMAT_VERSION
): string {
  const nonce = fromBase64Strict(encrypted.nonce, NONCE_BYTES);
  const ciphertext = fromBase64Strict(encrypted.ciphertext);
  if (
    ciphertext.length < FILENAME_PAD_BLOCK_BYTES + TAG_BYTES ||
    ciphertext.length > MAX_FILENAME_PADDED_BYTES + TAG_BYTES
  ) {
    throw new VaultCryptoError(
      "INVALID_FILENAME_PAYLOAD",
      "Encrypted filename length is out of range."
    );
  }

  const aad = buildFilenameAad(version, fileId);
  let plaintext: Uint8Array | undefined;
  try {
    plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      aad,
      nonce,
      fileKey
    );
    return decodeFilenamePayload(plaintext);
  } catch (err) {
    if (err instanceof VaultCryptoError) throw err;
    throw new VaultCryptoError(
      "FILENAME_DECRYPT_FAILED",
      "Failed to authenticate or decrypt filename."
    );
  } finally {
    zeroize(plaintext);
  }
}

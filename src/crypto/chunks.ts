/**
 * Binary chunk container header, chunk record framing, and XChaCha20-Poly1305
 * chunk encryption/decryption (zero Node.js APIs).
 */

import sodium from "libsodium-wrappers-sumo";
import {
  CHUNK_FLAG_INTERMEDIATE,
  CHUNK_FLAG_LAST,
  CHUNK_RECORD_HEADER_BYTES,
  CHUNK_SIZE,
  CONTAINER_HEADER_BYTES,
  CONTAINER_MAGIC,
  FILE_ID_BYTES,
  FORMAT_VERSION,
  NONCE_BYTES,
  TAG_BYTES,
  VaultCryptoError,
} from "./constants.js";
import { constantTimeEqual } from "./encoding.js";

export interface ContainerHeader {
  version: number;
  fileId: Uint8Array;
  chunkSize: number;
}

export interface ChunkRecordHeader {
  flags: number;
  isLast: boolean;
  ciphertextLen: number;
}

function writeUint32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

function readUint32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

/**
 * Serialize the 25-byte container header:
 *   [0..3]   "VNST"
 *   [4]      version (0x01)
 *   [5..20]  fileId (16 bytes)
 *   [21..24] chunkSize (uint32BE, strictly 4 MiB in v1)
 */
export function buildContainerHeader(
  fileId: Uint8Array,
  version = FORMAT_VERSION,
  chunkSize = CHUNK_SIZE
): Uint8Array {
  if (fileId.length !== FILE_ID_BYTES) {
    throw new VaultCryptoError("INVALID_FILE_ID", `fileId must be ${FILE_ID_BYTES} bytes.`);
  }
  if (version !== FORMAT_VERSION) {
    throw new VaultCryptoError("UNSUPPORTED_VERSION", `Unsupported format version: ${version}.`);
  }
  if (chunkSize !== CHUNK_SIZE) {
    throw new VaultCryptoError(
      "INVALID_CHUNK_SIZE",
      `Format version 1 requires a chunk size of ${CHUNK_SIZE} bytes.`
    );
  }
  const header = new Uint8Array(CONTAINER_HEADER_BYTES);
  header.set(CONTAINER_MAGIC, 0);
  header[4] = version;
  header.set(fileId, 5);
  writeUint32BE(header, 21, chunkSize);
  return header;
}

/**
 * Parse and strictly validate the 25-byte container header.
 * Optionally verifies the header's fileId matches the expected fileId.
 */
export function parseContainerHeader(
  header: Uint8Array,
  expectedFileId?: Uint8Array
): ContainerHeader {
  if (header.length !== CONTAINER_HEADER_BYTES) {
    throw new VaultCryptoError(
      "TRUNCATED_HEADER",
      "Encrypted container header is missing or truncated."
    );
  }
  for (let i = 0; i < CONTAINER_MAGIC.length; i++) {
    if (header[i] !== CONTAINER_MAGIC[i]) {
      throw new VaultCryptoError("INVALID_MAGIC", "Encrypted container magic bytes do not match.");
    }
  }
  const version = header[4];
  if (version !== FORMAT_VERSION) {
    throw new VaultCryptoError("UNSUPPORTED_VERSION", `Unsupported format version: ${version}.`);
  }
  const fileId = header.slice(5, 5 + FILE_ID_BYTES);
  if (expectedFileId && !constantTimeEqual(fileId, expectedFileId)) {
    throw new VaultCryptoError(
      "FILE_ID_MISMATCH",
      "Container header fileId does not match expected fileId."
    );
  }
  const chunkSize = readUint32BE(header, 21);
  if (chunkSize !== CHUNK_SIZE) {
    throw new VaultCryptoError(
      "INVALID_CHUNK_SIZE",
      `Format version 1 accepts only ${CHUNK_SIZE}-byte chunks, got ${chunkSize}.`
    );
  }
  return { version, fileId, chunkSize };
}

/**
 * Write the 5-byte chunk record header into a reused buffer:
 *   [0]    flags (0x00 intermediate, 0x01 last)
 *   [1..4] ciphertextLen (uint32BE = plaintextLen + 16)
 */
export function writeChunkRecordHeader(
  out: Uint8Array,
  isLast: boolean,
  ciphertextLen: number
): void {
  if (out.length < CHUNK_RECORD_HEADER_BYTES) {
    throw new VaultCryptoError("INVALID_BUFFER", "Chunk record header buffer is too small.");
  }
  out[0] = isLast ? CHUNK_FLAG_LAST : CHUNK_FLAG_INTERMEDIATE;
  writeUint32BE(out, 1, ciphertextLen);
}

/**
 * Parse and validate a 5-byte chunk record header.
 * Enforces exact chunkSize for intermediate chunks and [16, chunkSize+16] for the last chunk.
 */
export function parseChunkRecordHeader(
  header: Uint8Array,
  chunkSize = CHUNK_SIZE
): ChunkRecordHeader {
  if (header.length !== CHUNK_RECORD_HEADER_BYTES) {
    throw new VaultCryptoError("TRUNCATED_CHUNK", "Chunk record header is truncated.");
  }
  const flags = header[0];
  if (flags !== CHUNK_FLAG_INTERMEDIATE && flags !== CHUNK_FLAG_LAST) {
    throw new VaultCryptoError("INVALID_CHUNK_FLAGS", `Unknown chunk flags byte: 0x${flags.toString(16)}.`);
  }
  const isLast = flags === CHUNK_FLAG_LAST;
  const ciphertextLen = readUint32BE(header, 1);

  if (isLast) {
    if (ciphertextLen < TAG_BYTES || ciphertextLen > chunkSize + TAG_BYTES) {
      throw new VaultCryptoError(
        "INVALID_CHUNK_LENGTH",
        `Final chunk ciphertext length ${ciphertextLen} is out of bounds.`
      );
    }
  } else {
    if (ciphertextLen !== chunkSize + TAG_BYTES) {
      throw new VaultCryptoError(
        "INVALID_CHUNK_LENGTH",
        `Intermediate chunk ciphertext length must be ${chunkSize + TAG_BYTES}, got ${ciphertextLen}.`
      );
    }
  }

  return { flags, isLast, ciphertextLen };
}

/**
 * Encrypt one file chunk with a fresh random 24-byte nonce and the provided chunk AAD.
 *
 * Returns nonce and ciphertext separately so the storage layer can write
 * [recordHeader][nonce][ciphertext] sequentially without copying them into one buffer.
 */
export function encryptChunk(
  plaintext: Uint8Array,
  aad: Uint8Array,
  fileKey: Uint8Array
): { nonce: Uint8Array; ciphertext: Uint8Array } {
  if (plaintext.length > CHUNK_SIZE) {
    throw new VaultCryptoError(
      "INVALID_CHUNK_LENGTH",
      `Chunk plaintext exceeds ${CHUNK_SIZE} bytes.`
    );
  }
  const nonce = sodium.randombytes_buf(NONCE_BYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    fileKey
  );
  return { nonce, ciphertext };
}

/**
 * Authenticate and decrypt one file chunk using XChaCha20-Poly1305.
 * Throws VaultCryptoError immediately on any tampering, reordering, truncation, or wrong key.
 */
export function decryptChunk(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  fileKey: Uint8Array
): Uint8Array {
  if (nonce.length !== NONCE_BYTES) {
    throw new VaultCryptoError("INVALID_NONCE", `Nonce must be ${NONCE_BYTES} bytes.`);
  }
  if (ciphertext.length < TAG_BYTES) {
    throw new VaultCryptoError("TRUNCATED_CHUNK", "Chunk ciphertext is shorter than the auth tag.");
  }
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      aad,
      nonce,
      fileKey
    );
  } catch {
    throw new VaultCryptoError(
      "CHUNK_DECRYPT_FAILED",
      "Chunk authentication failed (corrupted, modified, missing, reordered, or swapped chunk)."
    );
  }
}

/**
 * Fixed-length binary AEAD Associated Data (AAD) builders.
 *
 * Binary layouts avoid JSON canonicalization bugs (key ordering, whitespace),
 * keep every binding unambiguous across languages/browsers, and allow zero-allocation
 * buffer reuse while streaming file chunks.
 */

import {
  AAD_TAG_CHUNK,
  AAD_TAG_FILE_KEY,
  AAD_TAG_FILENAME,
  AAD_TAG_PASSWORD_WRAP,
  AAD_TAG_RECOVERY_WRAP,
  ACCOUNT_ID_BYTES,
  CHUNK_AAD_BYTES,
  FILE_ID_BYTES,
  KEY_AAD_BYTES,
  VaultCryptoError,
} from "./constants.js";

function writeIdEnvelopeAad(
  tag: Uint8Array,
  version: number,
  id: Uint8Array,
  expectedIdBytes: number
): Uint8Array {
  if (id.length !== expectedIdBytes) {
    throw new VaultCryptoError("INVALID_ID_LENGTH", `Expected ${expectedIdBytes}-byte ID.`);
  }
  if (!Number.isInteger(version) || version < 0 || version > 0xff) {
    throw new VaultCryptoError("INVALID_VERSION", "Format version must fit in a single byte.");
  }
  const aad = new Uint8Array(KEY_AAD_BYTES);
  aad.set(tag, 0);
  aad[4] = version;
  aad.set(id, 5);
  return aad;
}

export function buildPasswordWrapAad(version: number, accountId: Uint8Array): Uint8Array {
  return writeIdEnvelopeAad(AAD_TAG_PASSWORD_WRAP, version, accountId, ACCOUNT_ID_BYTES);
}

export function buildRecoveryWrapAad(version: number, accountId: Uint8Array): Uint8Array {
  return writeIdEnvelopeAad(AAD_TAG_RECOVERY_WRAP, version, accountId, ACCOUNT_ID_BYTES);
}

export function buildFileKeyAad(version: number, fileId: Uint8Array): Uint8Array {
  return writeIdEnvelopeAad(AAD_TAG_FILE_KEY, version, fileId, FILE_ID_BYTES);
}

export function buildFilenameAad(version: number, fileId: Uint8Array): Uint8Array {
  return writeIdEnvelopeAad(AAD_TAG_FILENAME, version, fileId, FILE_ID_BYTES);
}

/**
 * Allocate the fixed prefix of a chunk AAD buffer once per file stream.
 * Layout (30 bytes):
 *   [0..3]   "VNCH"
 *   [4]      version (uint8)
 *   [5..20]  fileId (16 bytes)
 *   [21..28] chunkIndex (uint64 big-endian)
 *   [29]     isLast (0x00 or 0x01)
 */
export function createChunkAadBuffer(version: number, fileId: Uint8Array): Uint8Array {
  if (fileId.length !== FILE_ID_BYTES) {
    throw new VaultCryptoError("INVALID_FILE_ID", `Expected ${FILE_ID_BYTES}-byte fileId.`);
  }
  if (!Number.isInteger(version) || version < 0 || version > 0xff) {
    throw new VaultCryptoError("INVALID_VERSION", "Format version must fit in a single byte.");
  }
  const aad = new Uint8Array(CHUNK_AAD_BYTES);
  aad.set(AAD_TAG_CHUNK, 0);
  aad[4] = version;
  aad.set(fileId, 5);
  return aad;
}

/**
 * Mutate only chunkIndex and isLast in a pre-allocated 30-byte chunk AAD buffer
 * to avoid allocating a new Uint8Array on every 4 MiB chunk.
 */
export function updateChunkAad(
  aad: Uint8Array,
  chunkIndex: number,
  isLast: boolean
): Uint8Array {
  if (aad.length !== CHUNK_AAD_BYTES) {
    throw new VaultCryptoError("INVALID_AAD", "Chunk AAD buffer has unexpected length.");
  }
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
    throw new VaultCryptoError("INVALID_CHUNK_INDEX", "Chunk index must be a non-negative safe integer.");
  }
  // Write 64-bit big-endian unsigned integer without allocating a BigInt or DataView.
  const high = Math.floor(chunkIndex / 0x100000000);
  const low = chunkIndex >>> 0;
  aad[21] = (high >>> 24) & 0xff;
  aad[22] = (high >>> 16) & 0xff;
  aad[23] = (high >>> 8) & 0xff;
  aad[24] = high & 0xff;
  aad[25] = (low >>> 24) & 0xff;
  aad[26] = (low >>> 16) & 0xff;
  aad[27] = (low >>> 8) & 0xff;
  aad[28] = low & 0xff;
  aad[29] = isLast ? 0x01 : 0x00;
  return aad;
}

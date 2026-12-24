/**
 * Low-CPU streaming encrypt, decrypt, list, and header-only inspect operations.
 *
 * Optimisation notes:
 * - Processes files sequentially in fixed 4 MiB chunks with reused buffers.
 * - Writes [recordHeader][nonce][ciphertext] sequentially without copying them
 *   into a combined buffer.
 * - Never derives keys per file or per chunk; caller supplies the unlocked masterKey.
 * - Uses no busy loops (async fs/promises I/O only).
 * - inspect() skips ciphertext payloads using positional reads.
 */

import { lstat, open, stat, unlink, type FileHandle } from "node:fs/promises";
import path from "node:path";
import {
  buildContainerHeader,
  CHUNK_RECORD_HEADER_BYTES,
  CHUNK_SIZE,
  CIPHER_NAME,
  CONTAINER_HEADER_BYTES,
  createChunkAadBuffer,
  decryptChunk,
  decryptFileKey,
  decryptFilename,
  encryptChunk,
  encryptFileKey,
  encryptFilename,
  FORMAT_VERSION,
  fromBase64Strict,
  fromHexStrict,
  generateFileId,
  generateFileKey,
  NONCE_BYTES,
  parseChunkRecordHeader,
  parseContainerHeader,
  TAG_BYTES,
  toHex,
  updateChunkAad,
  validateFilename,
  VaultCryptoError,
  writeChunkRecordHeader,
  zeroize,
  type FileMetadata,
} from "../crypto/index.js";
import {
  cleanupTempFile,
  createTempFile,
  publishNewFileNoOverwrite,
  readUpTo,
  StorageError,
  writeAll,
} from "./atomic.js";
import {
  ensureVaultDirs,
  fileExists,
  getBlobPath,
  listStoredFileIds,
  readFileMetadata,
  validateFileId,
  writeNewFileMetadata,
  type VaultPaths,
} from "./vault-store.js";

export interface EncryptResult {
  fileId: string;
  filename: string;
  plaintextBytes: number;
  storedBytes: number;
  chunkCount: number;
}

export interface DecryptResult {
  fileId: string;
  filename: string;
  outputPath: string;
  plaintextBytes: number;
  chunkCount: number;
}

export interface FileListItem {
  fileId: string;
  status: "ok" | "corrupted";
  filename?: string;
  storedBytes?: number;
  createdAt?: string;
  error?: string;
}

export interface ChunkInspectionEntry {
  index: number;
  flags: number;
  isLast: boolean;
  nonceHex: string;
  ciphertextBytes: number;
  plaintextBytes: number;
}

export interface InspectResult {
  fileId: string;
  version: number;
  cipher: string;
  chunkSize: number;
  createdAt: string;
  encryptedFileKey: {
    nonceBytes: number;
    ciphertextBytes: number;
    tagBytes: number;
    nonceHex: string;
  };
  encryptedFilename: {
    nonceBytes: number;
    ciphertextBytes: number;
    tagBytes: number;
    nonceHex: string;
  };
  blobExists: boolean;
  storedBytes: number;
  containerHeaderValid: boolean;
  chunkCount: number;
  computedPlaintextBytes: number;
  chunks: ChunkInspectionEntry[];
  anomalies: string[];
}

/**
 * Encrypt a local file into ./vault/files/<fileId>.enc and .meta.json.
 * Streams 4 MiB at a time using reused buffers and atomic hard-link publishing.
 */
export async function encryptFileToVault(
  sourcePath: string,
  vaultPaths: VaultPaths,
  masterKey: Uint8Array
): Promise<EncryptResult> {
  const sourceStat = await lstat(sourcePath);
  if (!sourceStat.isFile()) {
    throw new StorageError("NOT_A_FILE", `Source path is not a regular file: ${sourcePath}`);
  }

  // Validate basename BEFORE generating keys or doing any I/O into the vault.
  const basename = validateFilename(path.basename(sourcePath));
  await ensureVaultDirs(vaultPaths);

  const fileIdBytes = generateFileId();
  const fileId = toHex(fileIdBytes);
  const fileKey = generateFileKey();

  const blobDestPath = getBlobPath(vaultPaths, fileId);

  // Reusable buffers kept across the entire stream to minimise heap churn.
  const readBuf = new Uint8Array(CHUNK_SIZE);
  const nextFirstByte = new Uint8Array(1);
  const recordHeaderBuf = new Uint8Array(CHUNK_RECORD_HEADER_BYTES);
  const aadBuf = createChunkAadBuffer(FORMAT_VERSION, fileIdBytes);

  let sourceHandle: FileHandle | undefined;
  let tmp: Awaited<ReturnType<typeof createTempFile>> | undefined;
  let blobPublished = false;
  let metaPublished = false;
  let plaintextBytes = 0;
  let storedBytes = 0;
  let chunkCount = 0;

  try {
    const encryptedFileKey = encryptFileKey(fileKey, masterKey, fileIdBytes, FORMAT_VERSION);
    const encryptedFilename = encryptFilename(basename, fileKey, fileIdBytes, FORMAT_VERSION);
    const containerHeader = buildContainerHeader(fileIdBytes, FORMAT_VERSION, CHUNK_SIZE);

    sourceHandle = await open(sourcePath, "r");
    tmp = await createTempFile(vaultPaths.filesDir);

    await writeAll(tmp.handle, containerHeader);
    storedBytes += containerHeader.byteLength;

    let bytesRead = await readUpTo(sourceHandle, readBuf, CHUNK_SIZE);

    if (bytesRead === 0) {
      // Empty files MUST emit 1 authenticated chunk so truncation-to-empty fails on decrypt.
      updateChunkAad(aadBuf, 0, true);
      const { nonce, ciphertext } = encryptChunk(readBuf.subarray(0, 0), aadBuf, fileKey);
      writeChunkRecordHeader(recordHeaderBuf, true, ciphertext.byteLength);
      await writeAll(tmp.handle, recordHeaderBuf);
      await writeAll(tmp.handle, nonce);
      await writeAll(tmp.handle, ciphertext);
      storedBytes += recordHeaderBuf.byteLength + nonce.byteLength + ciphertext.byteLength;
      chunkCount = 1;
    } else {
      let chunkIndex = 0;
      while (true) {
        let isLast: boolean;
        let hasPeekedByte = false;

        if (bytesRead < CHUNK_SIZE) {
          // Short read guarantees EOF — no extra lookahead syscall needed.
          isLast = true;
        } else {
          // 1-byte lookahead ensures exact multiples of 4 MiB do NOT emit a trailing empty chunk.
          const peekRead = await readUpTo(sourceHandle, nextFirstByte, 1);
          isLast = peekRead === 0;
          hasPeekedByte = peekRead === 1;
        }

        updateChunkAad(aadBuf, chunkIndex, isLast);
        const { nonce, ciphertext } = encryptChunk(
          readBuf.subarray(0, bytesRead),
          aadBuf,
          fileKey
        );
        writeChunkRecordHeader(recordHeaderBuf, isLast, ciphertext.byteLength);

        // Sequential writes avoid allocating a combined [header+nonce+ciphertext] buffer.
        await writeAll(tmp.handle, recordHeaderBuf);
        await writeAll(tmp.handle, nonce);
        await writeAll(tmp.handle, ciphertext);

        plaintextBytes += bytesRead;
        storedBytes += recordHeaderBuf.byteLength + nonce.byteLength + ciphertext.byteLength;
        chunkCount++;

        if (isLast) {
          break;
        }

        if (hasPeekedByte) {
          readBuf[0] = nextFirstByte[0];
          const restRead = await readUpTo(
            sourceHandle,
            readBuf.subarray(1),
            CHUNK_SIZE - 1
          );
          bytesRead = 1 + restRead;
        }
        chunkIndex++;
      }
    }

    await tmp.handle.sync();
    await tmp.handle.close();
    await publishNewFileNoOverwrite(tmp.path, blobDestPath);
    blobPublished = true;

    // Write metadata AFTER blob so a crash never leaves metadata pointing at a missing blob.
    const metadata: FileMetadata = {
      version: FORMAT_VERSION,
      fileId,
      cipher: CIPHER_NAME,
      chunkSize: CHUNK_SIZE,
      createdAt: new Date().toISOString(),
      encryptedFileKey,
      encryptedFilename,
    };
    await writeNewFileMetadata(vaultPaths, metadata);
    metaPublished = true;

    return {
      fileId,
      filename: basename,
      plaintextBytes,
      storedBytes,
      chunkCount,
    };
  } catch (err) {
    if (tmp && !blobPublished) {
      await cleanupTempFile(tmp.path, tmp.handle);
    }
    if (blobPublished && !metaPublished) {
      try {
        await unlink(blobDestPath);
      } catch {
        // Best-effort cleanup of orphaned blob if metadata publish failed.
      }
    }
    throw err;
  } finally {
    if (sourceHandle) {
      await sourceHandle.close().catch(() => undefined);
    }
    zeroize(fileKey, readBuf, nextFirstByte);
  }
}

/**
 * Decrypt a stored file into outDir without ever overwriting an existing file.
 * Fails safely: any authentication, framing, or I/O error removes the temp file
 * and leaves no partial output file behind.
 */
export async function decryptFileFromVault(
  fileIdInput: string,
  vaultPaths: VaultPaths,
  masterKey: Uint8Array,
  outDir: string
): Promise<DecryptResult> {
  const fileId = validateFileId(fileIdInput);
  const metadata = await readFileMetadata(vaultPaths, fileId);
  const fileIdBytes = fromHexStrict(fileId, 16);

  const blobPath = getBlobPath(vaultPaths, fileId);
  let fileKey: Uint8Array | undefined;
  let blobHandle: FileHandle | undefined;
  let tmp: Awaited<ReturnType<typeof createTempFile>> | undefined;
  let published = false;

  // Pre-allocated reusable buffers for zero-churn chunk streaming.
  const containerHeaderBuf = new Uint8Array(CONTAINER_HEADER_BYTES);
  const recordHeaderBuf = new Uint8Array(CHUNK_RECORD_HEADER_BYTES);
  const nonceBuf = new Uint8Array(NONCE_BYTES);
  const ciphertextBuf = new Uint8Array(CHUNK_SIZE + TAG_BYTES);
  const trailingProbe = new Uint8Array(1);
  const aadBuf = createChunkAadBuffer(metadata.version, fileIdBytes);

  try {
    fileKey = decryptFileKey(metadata.encryptedFileKey, masterKey, fileIdBytes, metadata.version);
    const filename = decryptFilename(
      metadata.encryptedFilename,
      fileKey,
      fileIdBytes,
      metadata.version
    );

    const destPath = path.join(outDir, filename);
    // Fast-fail UX check only; the race-free guarantee is atomic link() below.
    if (await fileExists(destPath)) {
      throw new StorageError(
        "FILE_EXISTS",
        `Refusing to overwrite existing output file: ${destPath}`
      );
    }

    try {
      blobHandle = await open(blobPath, "r");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new StorageError("BLOB_NOT_FOUND", `Encrypted data missing for file ID ${fileId}.`);
      }
      throw err;
    }

    const headerRead = await readUpTo(blobHandle, containerHeaderBuf, CONTAINER_HEADER_BYTES);
    if (headerRead !== CONTAINER_HEADER_BYTES) {
      throw new VaultCryptoError("TRUNCATED_HEADER", "Encrypted container header is truncated.");
    }
    const containerHeader = parseContainerHeader(containerHeaderBuf, fileIdBytes);

    // Create temp file in destination directory so hard-link publish stays on the same filesystem.
    tmp = await createTempFile(outDir);

    let chunkIndex = 0;
    let plaintextBytes = 0;
    let sawLastChunk = false;

    while (true) {
      const recHeaderRead = await readUpTo(
        blobHandle,
        recordHeaderBuf,
        CHUNK_RECORD_HEADER_BYTES
      );
      if (recHeaderRead === 0) {
        if (chunkIndex === 0) {
          throw new VaultCryptoError(
            "EMPTY_CONTAINER",
            "Encrypted container has zero chunks (truncated or invalid)."
          );
        }
        throw new VaultCryptoError(
          "MISSING_FINAL_CHUNK",
          "Unexpected end of file before final authenticated chunk."
        );
      }
      if (recHeaderRead !== CHUNK_RECORD_HEADER_BYTES) {
        throw new VaultCryptoError("TRUNCATED_CHUNK", "Chunk record header is truncated.");
      }

      const recHeader = parseChunkRecordHeader(recordHeaderBuf, containerHeader.chunkSize);

      const nonceRead = await readUpTo(blobHandle, nonceBuf, NONCE_BYTES);
      if (nonceRead !== NONCE_BYTES) {
        throw new VaultCryptoError("TRUNCATED_CHUNK", "Chunk nonce is truncated.");
      }

      const ctRead = await readUpTo(blobHandle, ciphertextBuf, recHeader.ciphertextLen);
      if (ctRead !== recHeader.ciphertextLen) {
        throw new VaultCryptoError("TRUNCATED_CHUNK", "Chunk ciphertext is truncated.");
      }

      updateChunkAad(aadBuf, chunkIndex, recHeader.isLast);
      const plaintext = decryptChunk(
        ciphertextBuf.subarray(0, recHeader.ciphertextLen),
        nonceBuf,
        aadBuf,
        fileKey
      );
      try {
        await writeAll(tmp.handle, plaintext);
        plaintextBytes += plaintext.byteLength;
      } finally {
        zeroize(plaintext);
      }

      chunkIndex++;

      if (recHeader.isLast) {
        sawLastChunk = true;
        // Reject any appended bytes or extra chunks after the authenticated final chunk.
        const extraBytes = await readUpTo(blobHandle, trailingProbe, 1);
        if (extraBytes > 0) {
          throw new VaultCryptoError(
            "TRAILING_DATA",
            "Unexpected trailing bytes found after the final authenticated chunk."
          );
        }
        break;
      }
    }

    if (!sawLastChunk) {
      throw new VaultCryptoError("MISSING_FINAL_CHUNK", "Missing final authenticated chunk.");
    }

    await tmp.handle.sync();
    await tmp.handle.close();
    await publishNewFileNoOverwrite(tmp.path, destPath);
    published = true;

    return {
      fileId,
      filename,
      outputPath: destPath,
      plaintextBytes,
      chunkCount: chunkIndex,
    };
  } catch (err) {
    if (tmp && !published) {
      await cleanupTempFile(tmp.path, tmp.handle);
    }
    throw err;
  } finally {
    if (blobHandle) {
      await blobHandle.close().catch(() => undefined);
    }
    zeroize(fileKey, ciphertextBuf, nonceBuf, recordHeaderBuf, containerHeaderBuf);
  }
}

/**
 * List stored files by decrypting only metadata envelopes (never reads chunk payloads).
 * Reports corrupted entries explicitly instead of silently hiding them.
 */
export async function listFilesInVault(
  vaultPaths: VaultPaths,
  masterKey: Uint8Array
): Promise<FileListItem[]> {
  const fileIds = await listStoredFileIds(vaultPaths);
  const items: FileListItem[] = [];

  for (const fileId of fileIds) {
    let fileKey: Uint8Array | undefined;
    try {
      validateFileId(fileId);
      const metadata = await readFileMetadata(vaultPaths, fileId);
      const fileIdBytes = fromHexStrict(fileId, 16);
      fileKey = decryptFileKey(
        metadata.encryptedFileKey,
        masterKey,
        fileIdBytes,
        metadata.version
      );
      const filename = decryptFilename(
        metadata.encryptedFilename,
        fileKey,
        fileIdBytes,
        metadata.version
      );
      let storedBytes = 0;
      try {
        const blobStat = await stat(getBlobPath(vaultPaths, fileId));
        storedBytes = blobStat.size;
      } catch {
        throw new StorageError("BLOB_MISSING", "Encrypted blob file is missing.");
      }

      items.push({
        fileId,
        status: "ok",
        filename,
        storedBytes,
        createdAt: metadata.createdAt,
      });
    } catch (err) {
      items.push({
        fileId,
        status: "corrupted",
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      zeroize(fileKey);
    }
  }

  return items;
}

/**
 * Inspect what is stored for a file ID WITHOUT a password or any secrets.
 * Walks the container using positional reads to skip ciphertext payloads.
 */
export async function inspectFileInVault(
  fileIdInput: string,
  vaultPaths: VaultPaths
): Promise<InspectResult> {
  const fileId = validateFileId(fileIdInput);
  const metadata = await readFileMetadata(vaultPaths, fileId);
  const fileIdBytes = fromHexStrict(fileId, 16);

  const fkNonce = fromBase64Strict(metadata.encryptedFileKey.nonce);
  const fkCiphertext = fromBase64Strict(metadata.encryptedFileKey.ciphertext);
  const fnNonce = fromBase64Strict(metadata.encryptedFilename.nonce);
  const fnCiphertext = fromBase64Strict(metadata.encryptedFilename.ciphertext);

  const blobPath = getBlobPath(vaultPaths, fileId);
  const anomalies: string[] = [];
  const chunks: ChunkInspectionEntry[] = [];
  let blobExists = false;
  let storedBytes = 0;
  let containerHeaderValid = false;
  let computedPlaintextBytes = 0;

  let blobHandle: FileHandle | undefined;
  try {
    const blobStat = await stat(blobPath);
    blobExists = true;
    storedBytes = blobStat.size;

    blobHandle = await open(blobPath, "r");
    const headerBuf = new Uint8Array(CONTAINER_HEADER_BYTES);
    const headerRead = await readUpTo(blobHandle, headerBuf, CONTAINER_HEADER_BYTES, 0);

    if (headerRead !== CONTAINER_HEADER_BYTES) {
      anomalies.push("Container header is missing or truncated.");
    } else {
      try {
        const parsedHeader = parseContainerHeader(headerBuf, fileIdBytes);
        containerHeaderValid = true;

        const recHeaderBuf = new Uint8Array(CHUNK_RECORD_HEADER_BYTES);
        const nonceBuf = new Uint8Array(NONCE_BYTES);
        let offset = CONTAINER_HEADER_BYTES;
        let chunkIndex = 0;
        let sawLast = false;

        while (offset < storedBytes) {
          const recRead = await readUpTo(
            blobHandle,
            recHeaderBuf,
            CHUNK_RECORD_HEADER_BYTES,
            offset
          );
          if (recRead !== CHUNK_RECORD_HEADER_BYTES) {
            anomalies.push(`Truncated chunk header at byte offset ${offset}.`);
            break;
          }
          offset += CHUNK_RECORD_HEADER_BYTES;

          let recHeader;
          try {
            recHeader = parseChunkRecordHeader(recHeaderBuf, parsedHeader.chunkSize);
          } catch (err) {
            anomalies.push(
              `Invalid chunk header at index ${chunkIndex}: ${err instanceof Error ? err.message : String(err)}`
            );
            break;
          }

          const nonceRead = await readUpTo(blobHandle, nonceBuf, NONCE_BYTES, offset);
          if (nonceRead !== NONCE_BYTES) {
            anomalies.push(`Truncated chunk nonce at index ${chunkIndex}.`);
            break;
          }
          offset += NONCE_BYTES;

          if (offset + recHeader.ciphertextLen > storedBytes) {
            anomalies.push(
              `Truncated chunk payload at index ${chunkIndex} (expected ${recHeader.ciphertextLen} bytes).`
            );
            break;
          }

          // Skip over ciphertext bytes without reading them into memory.
          offset += recHeader.ciphertextLen;
          const ptLen = recHeader.ciphertextLen - TAG_BYTES;
          computedPlaintextBytes += ptLen;

          chunks.push({
            index: chunkIndex,
            flags: recHeader.flags,
            isLast: recHeader.isLast,
            nonceHex: toHex(nonceBuf),
            ciphertextBytes: recHeader.ciphertextLen,
            plaintextBytes: ptLen,
          });

          chunkIndex++;
          if (recHeader.isLast) {
            sawLast = true;
            if (offset < storedBytes) {
              anomalies.push(
                `Trailing data: ${storedBytes - offset} unexpected byte(s) after final chunk.`
              );
            }
            break;
          }
        }

        if (chunks.length === 0) {
          anomalies.push("Container contains zero chunks.");
        } else if (!sawLast) {
          anomalies.push("Missing final chunk flag (0x01) before EOF.");
        }
      } catch (err) {
        anomalies.push(err instanceof Error ? err.message : String(err));
      }
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      anomalies.push("Encrypted blob (.enc) file is missing.");
    } else {
      throw err;
    }
  } finally {
    if (blobHandle) {
      await blobHandle.close().catch(() => undefined);
    }
  }

  return {
    fileId,
    version: metadata.version,
    cipher: metadata.cipher,
    chunkSize: metadata.chunkSize,
    createdAt: metadata.createdAt,
    encryptedFileKey: {
      nonceBytes: fkNonce.byteLength,
      ciphertextBytes: fkCiphertext.byteLength,
      tagBytes: TAG_BYTES,
      nonceHex: toHex(fkNonce),
    },
    encryptedFilename: {
      nonceBytes: fnNonce.byteLength,
      ciphertextBytes: fnCiphertext.byteLength,
      tagBytes: TAG_BYTES,
      nonceHex: toHex(fnNonce),
    },
    blobExists,
    storedBytes,
    containerHeaderValid,
    chunkCount: chunks.length,
    computedPlaintextBytes,
    chunks,
    anomalies,
  };
}

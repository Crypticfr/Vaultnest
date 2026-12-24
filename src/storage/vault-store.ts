/**
 * Vault directory paths, JSON record validation, and persistence helpers.
 */

import { access, mkdir, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import {
  CHUNK_SIZE,
  CIPHER_NAME,
  FORMAT_VERSION,
  HEX_ID_REGEX,
  KDF_ALGORITHM_NAME,
  VaultCryptoError,
  type FileMetadata,
  type VaultRecord,
  type WrappedValue,
} from "../crypto/index.js";
import {
  replaceFileAtomic,
  StorageError,
  writeNewFileAtomic,
} from "./atomic.js";

export interface VaultPaths {
  rootDir: string;
  vaultJsonPath: string;
  filesDir: string;
}

export function getVaultPaths(rootDir = path.resolve(process.cwd(), "vault")): VaultPaths {
  return {
    rootDir,
    vaultJsonPath: path.join(rootDir, "vault.json"),
    filesDir: path.join(rootDir, "files"),
  };
}

/**
 * Strictly validate fileId before constructing any filesystem path so
 * CLI input like "../../etc/passwd" can never escape ./vault/files/.
 */
export function validateFileId(fileId: string): string {
  if (!HEX_ID_REGEX.test(fileId)) {
    throw new StorageError(
      "INVALID_FILE_ID",
      `Invalid file ID "${fileId}". Expected 32 lowercase hexadecimal characters.`
    );
  }
  return fileId;
}

export function getMetaPath(vaultPaths: VaultPaths, fileId: string): string {
  return path.join(vaultPaths.filesDir, `${validateFileId(fileId)}.meta.json`);
}

export function getBlobPath(vaultPaths: VaultPaths, fileId: string): string {
  return path.join(vaultPaths.filesDir, `${validateFileId(fileId)}.enc`);
}

export async function fileExists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

export async function ensureVaultDirs(vaultPaths: VaultPaths): Promise<void> {
  await mkdir(vaultPaths.rootDir, { recursive: true, mode: 0o700 });
  await mkdir(vaultPaths.filesDir, { recursive: true, mode: 0o700 });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isWrappedValue(value: unknown): value is WrappedValue {
  return (
    isPlainObject(value) &&
    typeof value.nonce === "string" &&
    typeof value.ciphertext === "string"
  );
}

function parseJsonStrict(raw: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new StorageError("CORRUPT_JSON", `${label} is not valid JSON.`);
  }
  if (!isPlainObject(parsed)) {
    throw new StorageError("CORRUPT_JSON", `${label} must be a JSON object.`);
  }
  return parsed;
}

export function validateVaultRecord(raw: unknown): VaultRecord {
  if (!isPlainObject(raw)) {
    throw new StorageError("INVALID_VAULT", "vault.json must be a JSON object.");
  }
  if (raw.version !== FORMAT_VERSION) {
    throw new VaultCryptoError(
      "UNSUPPORTED_VERSION",
      `Unsupported vault format version: ${String(raw.version)}.`
    );
  }
  if (typeof raw.accountId !== "string" || !HEX_ID_REGEX.test(raw.accountId)) {
    throw new StorageError("INVALID_VAULT", "vault.json has an invalid accountId.");
  }
  if (raw.cipher !== CIPHER_NAME) {
    throw new StorageError("INVALID_VAULT", `Unsupported vault cipher: ${String(raw.cipher)}.`);
  }
  if (!isPlainObject(raw.kdf)) {
    throw new StorageError("INVALID_VAULT", "vault.json is missing kdf parameters.");
  }
  if (
    raw.kdf.algorithm !== KDF_ALGORITHM_NAME ||
    typeof raw.kdf.opslimit !== "number" ||
    typeof raw.kdf.memlimit !== "number" ||
    typeof raw.kdf.salt !== "string"
  ) {
    throw new StorageError("INVALID_VAULT", "vault.json has invalid kdf fields.");
  }
  if (
    !isWrappedValue(raw.passwordWrappedMasterKey) ||
    !isWrappedValue(raw.recoveryWrappedMasterKey)
  ) {
    throw new StorageError("INVALID_VAULT", "vault.json is missing wrapped master keys.");
  }
  if (typeof raw.createdAt !== "string" || typeof raw.updatedAt !== "string") {
    throw new StorageError("INVALID_VAULT", "vault.json is missing timestamps.");
  }
  return raw as unknown as VaultRecord;
}

export function validateFileMetadata(raw: unknown, expectedFileId?: string): FileMetadata {
  if (!isPlainObject(raw)) {
    throw new StorageError("INVALID_METADATA", "File metadata must be a JSON object.");
  }
  if (raw.version !== FORMAT_VERSION) {
    throw new VaultCryptoError(
      "UNSUPPORTED_VERSION",
      `Unsupported file metadata version: ${String(raw.version)}.`
    );
  }
  if (typeof raw.fileId !== "string" || !HEX_ID_REGEX.test(raw.fileId)) {
    throw new StorageError("INVALID_METADATA", "File metadata has an invalid fileId.");
  }
  if (expectedFileId !== undefined && raw.fileId !== expectedFileId) {
    throw new StorageError(
      "FILE_ID_MISMATCH",
      `Metadata fileId (${raw.fileId}) does not match requested fileId (${expectedFileId}).`
    );
  }
  if (raw.cipher !== CIPHER_NAME) {
    throw new StorageError("INVALID_METADATA", `Unsupported cipher: ${String(raw.cipher)}.`);
  }
  if (raw.chunkSize !== CHUNK_SIZE) {
    throw new VaultCryptoError(
      "INVALID_CHUNK_SIZE",
      `Format version 1 accepts only ${CHUNK_SIZE}-byte chunks, got ${String(raw.chunkSize)}.`
    );
  }
  if (typeof raw.createdAt !== "string") {
    throw new StorageError("INVALID_METADATA", "File metadata is missing createdAt.");
  }
  if (!isWrappedValue(raw.encryptedFileKey) || !isWrappedValue(raw.encryptedFilename)) {
    throw new StorageError(
      "INVALID_METADATA",
      "File metadata is missing encryptedFileKey or encryptedFilename."
    );
  }
  return raw as unknown as FileMetadata;
}

export async function readVaultRecord(vaultPaths: VaultPaths): Promise<VaultRecord> {
  let raw: string;
  try {
    raw = await readFile(vaultPaths.vaultJsonPath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new StorageError(
        "VAULT_NOT_FOUND",
        `Vault not found at ${vaultPaths.vaultJsonPath}. Run "init" first.`
      );
    }
    throw err;
  }
  return validateVaultRecord(parseJsonStrict(raw, "vault.json"));
}

/**
 * Write a brand-new vault.json using race-free hard-link publishing (never overwrites).
 */
export async function writeNewVaultRecord(
  vaultPaths: VaultPaths,
  vault: VaultRecord
): Promise<void> {
  await ensureVaultDirs(vaultPaths);
  const bytes = new TextEncoder().encode(JSON.stringify(vault, null, 2) + "\n");
  await writeNewFileAtomic(vaultPaths.vaultJsonPath, bytes);
}

/**
 * Replace an existing vault.json atomically via rename (used by change-password and recover).
 */
export async function replaceVaultRecord(
  vaultPaths: VaultPaths,
  vault: VaultRecord
): Promise<void> {
  const bytes = new TextEncoder().encode(JSON.stringify(vault, null, 2) + "\n");
  await replaceFileAtomic(vaultPaths.vaultJsonPath, bytes);
}

export async function readFileMetadata(
  vaultPaths: VaultPaths,
  fileId: string
): Promise<FileMetadata> {
  const metaPath = getMetaPath(vaultPaths, fileId);
  let raw: string;
  try {
    raw = await readFile(metaPath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new StorageError("FILE_NOT_FOUND", `No stored metadata for file ID ${fileId}.`);
    }
    throw err;
  }
  return validateFileMetadata(parseJsonStrict(raw, `${fileId}.meta.json`), fileId);
}

/**
 * Write a new <fileId>.meta.json using hard-link publishing so it never overwrites.
 */
export async function writeNewFileMetadata(
  vaultPaths: VaultPaths,
  metadata: FileMetadata
): Promise<void> {
  const metaPath = getMetaPath(vaultPaths, metadata.fileId);
  const bytes = new TextEncoder().encode(JSON.stringify(metadata, null, 2) + "\n");
  await writeNewFileAtomic(metaPath, bytes);
}

export async function listStoredFileIds(vaultPaths: VaultPaths): Promise<string[]> {
  let entries: string[];
  try {
    entries = await readdir(vaultPaths.filesDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return [];
    }
    throw err;
  }
  return entries
    .filter((name) => name.endsWith(".meta.json"))
    .map((name) => name.slice(0, -".meta.json".length))
    .sort();
}

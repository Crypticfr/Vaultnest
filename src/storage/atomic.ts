/**
 * Atomic file publishing, replacement, and SIGINT/SIGTERM temp-file cleanup.
 *
 * Security distinction:
 * - New files that must NEVER overwrite existing data (init's vault.json,
 *   <fileId>.enc, <fileId>.meta.json, and decrypted output files) use atomic
 *   hard-link publishing: link(tmp, dest) followed by unlink(tmp).
 *   This eliminates the TOCTOU race present in check-then-rename.
 * - Existing vault.json updates (change-password, recover) MUST use atomic
 *   rename(tmp, dest), because the file already exists.
 */

import { randomBytes } from "node:crypto";
import { unlinkSync } from "node:fs";
import { open, link, rename, unlink, type FileHandle } from "node:fs/promises";
import path from "node:path";

export class StorageError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "StorageError";
    this.code = code;
  }
}

/** Active temp files registered for synchronous cleanup on SIGINT/SIGTERM. */
const activeTempFiles = new Set<string>();
let signalHandlersInstalled = false;

function cleanupActiveTempFilesSync(): void {
  for (const tmpPath of activeTempFiles) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore ENOENT or already-removed files during signal shutdown.
    }
    activeTempFiles.delete(tmpPath);
  }
}

/**
 * Install idempotent SIGINT and SIGTERM handlers to remove incomplete temp files.
 *
 * Note: SIGKILL, hard OS crashes, and power loss cannot be intercepted in user
 * space and may still leave stale .<random>.tmp files on disk.
 */
export function installTempFileSignalHandlers(): void {
  if (signalHandlersInstalled) return;
  signalHandlersInstalled = true;

  const handleSignal = (signal: NodeJS.Signals, exitCode: number): void => {
    cleanupActiveTempFilesSync();
    process.exitCode = exitCode;
    // Re-raise or exit immediately so the process does not continue writing after cleanup.
    process.exit(exitCode);
    void signal;
  };

  process.on("SIGINT", () => handleSignal("SIGINT", 130));
  process.on("SIGTERM", () => handleSignal("SIGTERM", 143));
}

export function registerTempFile(tmpPath: string): void {
  installTempFileSignalHandlers();
  activeTempFiles.add(tmpPath);
}

export function unregisterTempFile(tmpPath: string): void {
  activeTempFiles.delete(tmpPath);
}

export interface TempFile {
  path: string;
  handle: FileHandle;
}

/**
 * Create an exclusively owned temporary file (0600 permissions) in targetDir.
 * Keeping the temp file in the same directory ensures hard-link/rename stay on
 * the same filesystem and remain atomic.
 */
export async function createTempFile(targetDir: string): Promise<TempFile> {
  const randomName = `.${randomBytes(16).toString("hex")}.tmp`;
  const tmpPath = path.join(targetDir, randomName);
  const handle = await open(tmpPath, "wx", 0o600);
  registerTempFile(tmpPath);
  return { path: tmpPath, handle };
}

/**
 * Safely close (if provided) and remove a temporary file.
 */
export async function cleanupTempFile(tmpPath: string, handle?: FileHandle): Promise<void> {
  if (handle) {
    try {
      await handle.close();
    } catch {
      // Ignore double-close or already-closed handle during error recovery.
    }
  }
  try {
    await unlink(tmpPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") {
      // Best-effort cleanup; avoid masking the primary error.
    }
  } finally {
    unregisterTempFile(tmpPath);
  }
}

/**
 * Publish a brand-new file WITHOUT ever overwriting an existing destination.
 *
 * Uses link(tmpPath, destPath) + unlink(tmpPath). On POSIX and NTFS, link()
 * atomically fails with EEXIST if destPath already exists, leaving zero race
 * window. Refuses to fall back to overwriting rename() on unsupported filesystems.
 */
export async function publishNewFileNoOverwrite(
  tmpPath: string,
  destPath: string
): Promise<void> {
  try {
    await link(tmpPath, destPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      throw new StorageError(
        "FILE_EXISTS",
        `Refusing to overwrite existing file: ${destPath}`
      );
    }
    if (
      code === "ENOTSUP" ||
      code === "EOPNOTSUPP" ||
      code === "EXDEV" ||
      code === "EPERM"
    ) {
      throw new StorageError(
        "HARDLINK_UNSUPPORTED",
        `Filesystem does not support atomic hard-link publishing (${code}); refusing unsafe rename fallback.`
      );
    }
    throw err;
  }

  try {
    await unlink(tmpPath);
  } finally {
    unregisterTempFile(tmpPath);
  }
}

/**
 * Atomically replace an already-existing file (used exclusively for updating
 * vault.json during change-password and recover).
 */
export async function replaceExistingFileAtomic(
  tmpPath: string,
  destPath: string
): Promise<void> {
  await rename(tmpPath, destPath);
  unregisterTempFile(tmpPath);
}

/**
 * Write all bytes from a Uint8Array to a FileHandle, handling partial writes.
 */
export async function writeAll(handle: FileHandle, data: Uint8Array): Promise<void> {
  let offset = 0;
  while (offset < data.byteLength) {
    const { bytesWritten } = await handle.write(data, offset, data.byteLength - offset);
    if (bytesWritten === 0) {
      throw new StorageError("WRITE_FAILED", "File write made zero progress.");
    }
    offset += bytesWritten;
  }
}

/**
 * Read up to out.byteLength bytes into out (from current position or explicit offset).
 * Loops only to handle short OS reads (never busy-waits); stops on buffer full or EOF.
 */
export async function readUpTo(
  handle: FileHandle,
  out: Uint8Array,
  maxBytes = out.byteLength,
  position: number | null = null
): Promise<number> {
  let totalRead = 0;
  while (totalRead < maxBytes) {
    const readPos = position === null ? null : position + totalRead;
    const { bytesRead } = await handle.read(out, totalRead, maxBytes - totalRead, readPos);
    if (bytesRead === 0) {
      break;
    }
    totalRead += bytesRead;
  }
  return totalRead;
}

/**
 * Write a complete new file atomically without overwriting any existing file.
 */
export async function writeNewFileAtomic(
  destPath: string,
  data: Uint8Array
): Promise<void> {
  const dir = path.dirname(destPath);
  const tmp = await createTempFile(dir);
  let published = false;
  try {
    await writeAll(tmp.handle, data);
    await tmp.handle.sync();
    await tmp.handle.close();
    await publishNewFileNoOverwrite(tmp.path, destPath);
    published = true;
  } finally {
    if (!published) {
      await cleanupTempFile(tmp.path, tmp.handle);
    }
  }
}

/**
 * Replace an existing file atomically via temp file + fsync + rename.
 */
export async function replaceFileAtomic(
  destPath: string,
  data: Uint8Array
): Promise<void> {
  const dir = path.dirname(destPath);
  const tmp = await createTempFile(dir);
  let replaced = false;
  try {
    await writeAll(tmp.handle, data);
    await tmp.handle.sync();
    await tmp.handle.close();
    await replaceExistingFileAtomic(tmp.path, destPath);
    replaced = true;
  } finally {
    if (!replaced) {
      await cleanupTempFile(tmp.path, tmp.handle);
    }
  }
}

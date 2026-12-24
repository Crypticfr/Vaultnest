#!/usr/bin/env node
/**
 * VaultNest CLI entry point.
 *
 * Commands:
 *   init
 *   encrypt <file>
 *   decrypt <file-id> [--out <dir>]
 *   list
 *   change-password
 *   recover
 *   inspect <file-id>
 *
 * Passwords and recovery keys are always prompted with hidden input and never
 * accepted via CLI arguments, logged, or stored on disk.
 */

import { mkdir } from "node:fs/promises";
import path from "node:path";
import {
  initCrypto,
  initializeVaultRecord,
  rewrapVaultForPasswordChange,
  rewrapVaultForRecovery,
  unlockMasterKeyWithPassword,
  unlockMasterKeyWithRecoveryKey,
  validateNewPassword,
  zeroize,
} from "../crypto/index.js";
import {
  decryptFileFromVault,
  encryptFileToVault,
  fileExists,
  getVaultPaths,
  inspectFileInVault,
  installTempFileSignalHandlers,
  listFilesInVault,
  readVaultRecord,
  replaceVaultRecord,
  writeNewVaultRecord,
} from "../storage/index.js";
import {
  confirmRecoveryKeySaved,
  PromptCancelledError,
  promptHidden,
  promptNewPassword,
} from "./prompt.js";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unitIdx = -1;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx++;
  }
  return `${value.toFixed(2)} ${units[unitIdx]} (${bytes} B)`;
}

function printUsage(): void {
  process.stdout.write(`VaultNest - End-to-End Encrypted Local Storage Prototype

Usage:
  vaultnest init                         Initialize a new vault in ./vault
  vaultnest encrypt <file>               Encrypt a file into ./vault
  vaultnest decrypt <file-id> [--out <dir>]
                                         Decrypt a stored file (never overwrites)
  vaultnest list                         List stored files (decrypts filenames only)
  vaultnest change-password              Re-wrap master key with a new password
  vaultnest recover                      Recover vault with recovery key, set new password, and rotate recovery key
  vaultnest inspect <file-id>            Show non-secret stored metadata and chunk headers

Security:
  Passwords and recovery keys are prompted interactively with hidden input.
  They are never accepted as command-line arguments.
`);
}

function rejectExtraArgs(args: string[], expected: number, usage: string): void {
  if (args.length !== expected) {
    throw new Error(`Invalid arguments.\nUsage: ${usage}`);
  }
}

async function cmdInit(args: string[]): Promise<void> {
  rejectExtraArgs(args, 0, "vaultnest init");
  const vaultPaths = getVaultPaths();

  // Fast-fail UX check; actual race-free guarantee is hard-link publishing in writeNewVaultRecord.
  if (await fileExists(vaultPaths.vaultJsonPath)) {
    throw new Error(
      `Vault already exists at ${vaultPaths.vaultJsonPath}. Refusing to overwrite.`
    );
  }

  const password = await promptNewPassword("Set vault password (min 12 chars): ");
  validateNewPassword(password);

  const { vault, recoveryKeyFormatted } = initializeVaultRecord(password);

  // Confirm the user saved the recovery key BEFORE writing vault.json.
  await confirmRecoveryKeySaved(recoveryKeyFormatted);

  await writeNewVaultRecord(vaultPaths, vault);
  process.stdout.write(`Initialized vault at ${vaultPaths.rootDir}\n`);
  process.stdout.write(`Account ID: ${vault.accountId}\n`);
}

async function cmdEncrypt(args: string[]): Promise<void> {
  rejectExtraArgs(args, 1, "vaultnest encrypt <file>");
  const sourcePath = path.resolve(args[0]);
  const vaultPaths = getVaultPaths();
  const vault = await readVaultRecord(vaultPaths);

  const password = await promptHidden("Vault password: ");
  let masterKey: Uint8Array | undefined;
  try {
    masterKey = unlockMasterKeyWithPassword(vault, password);
    const result = await encryptFileToVault(sourcePath, vaultPaths, masterKey);
    process.stdout.write(`Encrypted successfully.\n`);
    process.stdout.write(`  File ID:   ${result.fileId}\n`);
    process.stdout.write(`  Chunks:    ${result.chunkCount}\n`);
    process.stdout.write(`  Plaintext: ${formatBytes(result.plaintextBytes)}\n`);
    process.stdout.write(`  Stored:    ${formatBytes(result.storedBytes)}\n`);
  } finally {
    zeroize(masterKey);
  }
}

async function cmdDecrypt(args: string[]): Promise<void> {
  if (args.length < 1) {
    throw new Error("Invalid arguments.\nUsage: vaultnest decrypt <file-id> [--out <dir>]");
  }
  const fileId = args[0];
  let outDir = process.cwd();

  if (args.length === 1) {
    // Default to current directory.
  } else if (args.length === 3 && args[1] === "--out") {
    outDir = path.resolve(args[2]);
  } else {
    throw new Error("Invalid arguments.\nUsage: vaultnest decrypt <file-id> [--out <dir>]");
  }

  await mkdir(outDir, { recursive: true });
  const vaultPaths = getVaultPaths();
  const vault = await readVaultRecord(vaultPaths);

  const password = await promptHidden("Vault password: ");
  let masterKey: Uint8Array | undefined;
  try {
    masterKey = unlockMasterKeyWithPassword(vault, password);
    const result = await decryptFileFromVault(fileId, vaultPaths, masterKey, outDir);
    process.stdout.write(`Decrypted successfully.\n`);
    process.stdout.write(`  File ID:   ${result.fileId}\n`);
    process.stdout.write(`  Output:    ${result.outputPath}\n`);
    process.stdout.write(`  Chunks:    ${result.chunkCount}\n`);
    process.stdout.write(`  Plaintext: ${formatBytes(result.plaintextBytes)}\n`);
  } finally {
    zeroize(masterKey);
  }
}

async function cmdList(args: string[]): Promise<void> {
  rejectExtraArgs(args, 0, "vaultnest list");
  const vaultPaths = getVaultPaths();
  const vault = await readVaultRecord(vaultPaths);

  const password = await promptHidden("Vault password: ");
  let masterKey: Uint8Array | undefined;
  try {
    masterKey = unlockMasterKeyWithPassword(vault, password);
    const items = await listFilesInVault(vaultPaths, masterKey);
    if (items.length === 0) {
      process.stdout.write("Vault contains no encrypted files.\n");
      return;
    }

    for (const item of items) {
      if (item.status === "ok") {
        process.stdout.write(
          `${item.fileId}  ${formatBytes(item.storedBytes ?? 0).padEnd(28)}  ${item.createdAt}  ${item.filename}\n`
        );
      } else {
        process.stdout.write(`${item.fileId}  [CORRUPTED] ${item.error ?? "Unknown error"}\n`);
      }
    }
  } finally {
    zeroize(masterKey);
  }
}

async function cmdChangePassword(args: string[]): Promise<void> {
  rejectExtraArgs(args, 0, "vaultnest change-password");
  const vaultPaths = getVaultPaths();
  const vault = await readVaultRecord(vaultPaths);

  const currentPassword = await promptHidden("Current vault password: ");
  let masterKey: Uint8Array | undefined;
  try {
    masterKey = unlockMasterKeyWithPassword(vault, currentPassword);
    const newPassword = await promptNewPassword("New vault password (min 12 chars): ");
    validateNewPassword(newPassword);

    const updatedVault = rewrapVaultForPasswordChange(vault, masterKey, newPassword);
    // Replaces existing vault.json atomically via rename().
    await replaceVaultRecord(vaultPaths, updatedVault);
    process.stdout.write("Password changed successfully. Existing files remain readable.\n");
    process.stdout.write(
      "Note: Any old backup copy of vault.json still works with the old password.\n"
    );
  } finally {
    zeroize(masterKey);
  }
}

async function cmdRecover(args: string[]): Promise<void> {
  rejectExtraArgs(args, 0, "vaultnest recover");
  const vaultPaths = getVaultPaths();
  const vault = await readVaultRecord(vaultPaths);

  const oldRecoveryKey = await promptHidden("Current recovery key: ");
  let masterKey: Uint8Array | undefined;
  try {
    masterKey = unlockMasterKeyWithRecoveryKey(vault, oldRecoveryKey);
    const newPassword = await promptNewPassword("New vault password (min 12 chars): ");
    validateNewPassword(newPassword);

    const { vault: updatedVault, recoveryKeyFormatted } = rewrapVaultForRecovery(
      vault,
      masterKey,
      newPassword
    );

    // Confirm the user saved the NEW rotated recovery key BEFORE replacing vault.json.
    await confirmRecoveryKeySaved(recoveryKeyFormatted);

    // Replaces existing vault.json atomically via rename().
    await replaceVaultRecord(vaultPaths, updatedVault);
    process.stdout.write(
      "Vault recovered, password updated, and recovery key rotated. Existing files remain readable.\n"
    );
    process.stdout.write(
      "Note: Old copies of vault.json still work with the old password or old recovery key.\n"
    );
  } finally {
    zeroize(masterKey);
  }
}

async function cmdInspect(args: string[]): Promise<void> {
  rejectExtraArgs(args, 1, "vaultnest inspect <file-id>");
  const vaultPaths = getVaultPaths();
  const info = await inspectFileInVault(args[0], vaultPaths);

  process.stdout.write(`File ID:                 ${info.fileId}\n`);
  process.stdout.write(`Format Version:          ${info.version}\n`);
  process.stdout.write(`Cipher:                  ${info.cipher}\n`);
  process.stdout.write(`Chunk Size:              ${formatBytes(info.chunkSize)}\n`);
  process.stdout.write(`Created At:              ${info.createdAt}\n`);
  process.stdout.write(`Encrypted File Key:\n`);
  process.stdout.write(`  Nonce (${info.encryptedFileKey.nonceBytes} B):         ${info.encryptedFileKey.nonceHex}\n`);
  process.stdout.write(`  Ciphertext:            ${info.encryptedFileKey.ciphertextBytes} B (incl. ${info.encryptedFileKey.tagBytes} B tag)\n`);
  process.stdout.write(`Encrypted Filename:\n`);
  process.stdout.write(`  Nonce (${info.encryptedFilename.nonceBytes} B):         ${info.encryptedFilename.nonceHex}\n`);
  process.stdout.write(`  Ciphertext:            ${info.encryptedFilename.ciphertextBytes} B (incl. ${info.encryptedFilename.tagBytes} B tag)\n`);
  process.stdout.write(`Blob Exists:             ${info.blobExists}\n`);
  process.stdout.write(`Stored Blob Size:        ${formatBytes(info.storedBytes)}\n`);
  process.stdout.write(`Container Header Valid:  ${info.containerHeaderValid}\n`);
  process.stdout.write(`Chunk Count:             ${info.chunkCount}\n`);
  process.stdout.write(`Computed Plaintext Size: ${formatBytes(info.computedPlaintextBytes)}\n`);

  const maxPrinted = 16;
  if (info.chunks.length > 0) {
    process.stdout.write(`Chunks:\n`);
    const shown = info.chunks.slice(0, maxPrinted);
    for (const ch of shown) {
      process.stdout.write(
        `  #${String(ch.index).padEnd(4)} flags=0x${ch.flags.toString(16).padStart(2, "0")}${ch.isLast ? " (LAST)" : "       "}  pt=${ch.plaintextBytes} B  ct=${ch.ciphertextBytes} B  nonce=${ch.nonceHex}\n`
      );
    }
    if (info.chunks.length > maxPrinted) {
      process.stdout.write(`  ... (${info.chunks.length - maxPrinted} more chunk(s) omitted)\n`);
    }
  }

  if (info.anomalies.length > 0) {
    process.stdout.write(`Anomalies:\n`);
    for (const anomaly of info.anomalies) {
      process.stdout.write(`  - ${anomaly}\n`);
    }
    process.exitCode = 1;
  }
}

async function main(): Promise<void> {
  installTempFileSignalHandlers();
  const [, , command, ...args] = process.argv;

  if (!command || command === "-h" || command === "--help" || command === "help") {
    printUsage();
    return;
  }

  await initCrypto();

  switch (command) {
    case "init":
      await cmdInit(args);
      break;
    case "encrypt":
      await cmdEncrypt(args);
      break;
    case "decrypt":
      await cmdDecrypt(args);
      break;
    case "list":
      await cmdList(args);
      break;
    case "change-password":
      await cmdChangePassword(args);
      break;
    case "recover":
      await cmdRecover(args);
      break;
    case "inspect":
      await cmdInspect(args);
      break;
    default:
      throw new Error(`Unknown command "${command}". Run with --help for usage.`);
  }
}

main().catch((err: unknown) => {
  if (err instanceof PromptCancelledError) {
    process.stderr.write(`${err.message}\n`);
    process.exit(130);
  }
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
});

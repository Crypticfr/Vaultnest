/**
 * Hidden terminal input for passwords and recovery keys.
 *
 * Security notes:
 * - Passwords are never accepted as CLI arguments or environment variables.
 * - Echo is suppressed using raw mode on TTY stdin; non-TTY stdin is refused
 *   so secrets are never echoed accidentally.
 * - Terminal mode is always restored in a finally block so Ctrl+C or errors
 *   never leave the user's shell stuck in raw mode.
 */

import {
  constantTimeEqual,
  parseRecoveryKey,
  VaultCryptoError,
  zeroize,
} from "../crypto/index.js";

export class PromptCancelledError extends Error {
  constructor(message = "Input cancelled.") {
    super(message);
    this.name = "PromptCancelledError";
  }
}

/**
 * Prompt for a secret line without echoing characters to the terminal.
 */
export function promptHidden(label: string): Promise<string> {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    throw new Error(
      "Hidden password input requires an interactive TTY terminal. Refusing to read secrets insecurely."
    );
  }

  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    let value = "";
    let settled = false;

    const cleanup = (): void => {
      stdin.off("data", onData);
      if (stdin.isTTY && typeof stdin.setRawMode === "function") {
        stdin.setRawMode(Boolean(wasRaw));
      }
      stdin.pause();
    };

    const finish = (err?: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      process.stderr.write("\n");
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };

    const onData = (chunk: Buffer | string): void => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      for (const ch of text) {
        if (ch === "\r" || ch === "\n") {
          finish();
          return;
        }
        if (ch === "\x03" || ch === "\x04") {
          // Ctrl+C or Ctrl+D: cancel cleanly without leaking partial input.
          value = "";
          finish(new PromptCancelledError());
          return;
        }
        if (ch === "\x7f" || ch === "\x08") {
          // Backspace: remove last Unicode code point safely.
          const points = [...value];
          points.pop();
          value = points.join("");
          continue;
        }
        if (ch.charCodeAt(0) >= 0x20 || ch.length > 1) {
          value += ch;
        }
      }
    };

    process.stderr.write(label);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    stdin.on("data", onData);
  });
}

/**
 * Prompt for a new password twice and verify both entries match.
 */
export async function promptNewPassword(label = "New password: "): Promise<string> {
  const first = await promptHidden(label);
  const second = await promptHidden("Confirm password: ");
  if (first !== second) {
    throw new VaultCryptoError("PASSWORD_MISMATCH", "Passwords do not match.");
  }
  return first;
}

/**
 * Show a newly generated recovery key and require the user to confirm they
 * saved it by re-entering it BEFORE vault.json is written.
 *
 * Compares decoded 32-byte keys in constant time (case-insensitive, ignores
 * hyphens and spaces). Allows up to maxAttempts tries; throws on cancellation
 * or repeated mismatch so the caller leaves disk state unchanged.
 */
export async function confirmRecoveryKeySaved(
  recoveryKeyFormatted: string,
  maxAttempts = 3
): Promise<void> {
  process.stderr.write("\n");
  process.stderr.write("=== SAVE THIS RECOVERY KEY OFFLINE ===\n");
  process.stderr.write("It will NOT be stored on disk and will NOT be shown again.\n");
  process.stderr.write(`\n  ${recoveryKeyFormatted}\n\n`);
  process.stderr.write("Re-enter the recovery key below to confirm you saved it (Ctrl+C to cancel).\n");

  const expectedBytes = parseRecoveryKey(recoveryKeyFormatted);
  try {
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const entered = await promptHidden(
        `Confirm recovery key (attempt ${attempt}/${maxAttempts}): `
      );
      let enteredBytes: Uint8Array | undefined;
      try {
        enteredBytes = parseRecoveryKey(entered);
        if (constantTimeEqual(expectedBytes, enteredBytes)) {
          return;
        }
      } catch {
        // Treat malformed input as mismatch and retry.
      } finally {
        zeroize(enteredBytes);
      }

      if (attempt < maxAttempts) {
        process.stderr.write("Recovery key did not match. Please try again.\n");
      }
    }
    throw new Error(
      "Recovery key confirmation failed. Vault was NOT written or modified."
    );
  } finally {
    zeroize(expectedBytes);
  }
}

/**
 * Browser-safe encoding and normalization helpers (no Node.js APIs).
 */

import sodium from "libsodium-wrappers-sumo";
import { MIN_PASSWORD_LENGTH, VaultCryptoError } from "./constants.js";

const textEncoder = new TextEncoder();
const textDecoderFatal = new TextDecoder("utf-8", { fatal: true });

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_LOOKUP[BASE32_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Normalize passwords using Unicode NFC (not NFKC) so accented characters
 * typed identically across macOS/Windows/Linux derive the same key without
 * collapsing distinct characters such as superscript "²" and "2".
 */
export function normalizePassword(password: string): string {
  return password.normalize("NFC");
}

/**
 * Encode a password as UTF-8 bytes after NFC normalization.
 * Callers must wipe the returned Uint8Array with sodium.memzero() after use.
 */
export function encodePassword(password: string): Uint8Array {
  return textEncoder.encode(normalizePassword(password));
}

/**
 * Count Unicode code points (after NFC normalization) so non-BMP characters
 * count as one character rather than two UTF-16 code units.
 */
export function validateNewPassword(password: string): void {
  const normalized = normalizePassword(password);
  const codePointLength = [...normalized].length;
  if (codePointLength < MIN_PASSWORD_LENGTH) {
    throw new VaultCryptoError(
      "PASSWORD_TOO_SHORT",
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`
    );
  }
}

export function encodeUtf8(value: string): Uint8Array {
  return textEncoder.encode(value);
}

/**
 * Strict UTF-8 decoder rejects malformed byte sequences instead of silently
 * substituting U+FFFD replacement characters.
 */
export function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return textDecoderFatal.decode(bytes);
  } catch {
    throw new VaultCryptoError("INVALID_UTF8", "Decoded bytes are not valid UTF-8.");
  }
}

export function toHex(bytes: Uint8Array): string {
  return sodium.to_hex(bytes);
}

export function fromHexStrict(hex: string, expectedBytes?: number): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    throw new VaultCryptoError("INVALID_HEX", "Expected lowercase hexadecimal string.");
  }
  const bytes = sodium.from_hex(hex);
  if (expectedBytes !== undefined && bytes.length !== expectedBytes) {
    throw new VaultCryptoError(
      "INVALID_HEX_LENGTH",
      `Expected ${expectedBytes} bytes of hex data, got ${bytes.length}.`
    );
  }
  return bytes;
}

export function toBase64(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL);
}

export function fromBase64Strict(b64: string, expectedBytes?: number): Uint8Array {
  if (b64.length === 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new VaultCryptoError("INVALID_BASE64", "Malformed base64 value.");
  }
  let bytes: Uint8Array;
  try {
    bytes = sodium.from_base64(b64, sodium.base64_variants.ORIGINAL);
  } catch {
    throw new VaultCryptoError("INVALID_BASE64", "Failed to decode base64 value.");
  }
  if (expectedBytes !== undefined && bytes.length !== expectedBytes) {
    throw new VaultCryptoError(
      "INVALID_BASE64_LENGTH",
      `Expected ${expectedBytes} bytes of base64 data, got ${bytes.length}.`
    );
  }
  return bytes;
}

/**
 * RFC 4648 Base32 (no padding) for human-transcribed recovery keys.
 * This is strictly a text encoding, not a cryptographic primitive.
 * Grouped into 4-character blocks separated by hyphens for readability.
 */
export function encodeBase32Grouped(bytes: Uint8Array, groupSize = 4): string {
  let bits = 0;
  let value = 0;
  let out = "";

  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }

  if (groupSize <= 0) {
    return out;
  }

  let grouped = "";
  for (let i = 0; i < out.length; i += groupSize) {
    if (i > 0) grouped += "-";
    grouped += out.slice(i, i + groupSize);
  }
  return grouped;
}

/**
 * Decode a grouped RFC 4648 Base32 string (case-insensitive, ignores spaces/hyphens).
 * Rejects invalid characters and non-zero leftover padding bits to catch transcription errors early.
 */
export function decodeBase32Strict(input: string, expectedBytes?: number): Uint8Array {
  const cleaned = input.replace(/[\s-]+/g, "").toUpperCase();
  if (cleaned.length === 0) {
    throw new VaultCryptoError("INVALID_RECOVERY_KEY", "Recovery key cannot be empty.");
  }

  const outLen = Math.floor((cleaned.length * 5) / 8);
  const out = new Uint8Array(outLen);
  let bits = 0;
  let value = 0;
  let offset = 0;

  for (let i = 0; i < cleaned.length; i++) {
    const code = cleaned.charCodeAt(i);
    const digit = code < 128 ? BASE32_LOOKUP[code] : -1;
    if (digit === -1) {
      throw new VaultCryptoError(
        "INVALID_RECOVERY_KEY",
        "Recovery key contains invalid Base32 characters."
      );
    }
    value = (value << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[offset++] = (value >>> bits) & 0xff;
    }
  }

  // RFC 4648 requires unused trailing bits to be zero.
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) {
    sodium.memzero(out);
    throw new VaultCryptoError("INVALID_RECOVERY_KEY", "Recovery key encoding is invalid.");
  }

  if (expectedBytes !== undefined && out.length !== expectedBytes) {
    sodium.memzero(out);
    throw new VaultCryptoError(
      "INVALID_RECOVERY_KEY",
      `Recovery key must decode to exactly ${expectedBytes} bytes.`
    );
  }

  return out;
}

/**
 * Best-effort constant-time equality check for secret byte arrays using libsodium.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return sodium.memcmp(a, b);
}

/**
 * Wipe multiple secret buffers safely, tolerating undefined entries.
 * Note: In JavaScript, immutable strings cannot be wiped from V8's heap.
 */
export function zeroize(...buffers: Array<Uint8Array | undefined | null>): void {
  for (const buf of buffers) {
    if (buf && buf.byteLength > 0) {
      sodium.memzero(buf);
    }
  }
}

/**
 * Public entry point for VaultNest's pure, browser-ready cryptographic module.
 *
 * Strictly zero Node.js imports (no fs, path, crypto, Buffer, or process).
 */

import sodium from "libsodium-wrappers-sumo";

let readyPromise: Promise<void> | undefined;

/**
 * Initialize libsodium's WebAssembly module once and reuse the resolved promise.
 */
export function initCrypto(): Promise<void> {
  if (!readyPromise) {
    readyPromise = sodium.ready.then(() => undefined);
  }
  return readyPromise;
}

export * from "./constants.js";
export * from "./encoding.js";
export * from "./aad.js";
export * from "./filename.js";
export * from "./keys.js";
export * from "./chunks.js";

# Testing & Manual Tampering Guide

## 1. Running the Automated Test Suite

Requires Node.js >= 20 and installed dependencies (`npm install`).

```bash
npm run build
npm test
```

> **Windows PowerShell note:** If script execution policy blocks `npm.ps1`, use `npm.cmd run build` and `npm.cmd test`.

### What the Automated Tests Cover (`node:test`)
- **`tests/crypto.test.ts`**
  - Password 12-code-point minimum (including non-BMP emoji counting as 1 code point)
  - Unicode NFC normalization producing identical `authKey` and `wrapKey` (and ensuring `authKey !== wrapKey`)
  - Argon2id KDF lower/upper bounds rejection
  - Domain separation between `passwordWrappedMasterKey` (`VNPW`) and `recoveryWrappedMasterKey` (`VNRW`)
  - Binding wrapped master keys to `accountId`
  - Recovery key Base32 strict decoding errors
  - Shared `validateFilename()` acceptance (including 255 UTF-8 bytes) and rejection (separators, NUL/control chars, drive prefixes, trailing spaces/dots, Windows reserved names, 256 UTF-8 bytes)
  - 64-byte filename bucket padding and rejection of non-zero tampered padding
  - Binding `encryptedFileKey` and `encryptedFilename` to `fileId`
  - Fixed 4 MiB chunk size enforcement in format version 1
  - Reused chunk AAD buffer mutation (`chunkIndex` and `isLast` only)
- **`tests/vault.test.ts`**
  - Round-trip SHA-256 verification for empty (0 B), small, exact 4 MiB (1 chunk), 4 MiB + 1 B (2 chunks), and 8 MiB + 1234 B (3 chunks) files
  - Random-only filenames inside `./vault/files/` and zero leftover `.tmp` files
  - Wrong password rejection
  - Atomic hard-link publishing refusing to overwrite existing `vault.json` or existing decrypt output files
  - Atomic `rename()` replacing `vault.json` during `change-password` and `recover`
  - Password change and recovery (including recovery key rotation) still opening existing files
  - Documented snapshot behavior: old `vault.json` snapshots still open with the old password / old recovery key
  - `list` flagging corrupted metadata without crashing, and path-traversal rejection in `fileId`
- **`tests/tamper.test.ts`**
  - Modified container magic, version, chunk nonce, ciphertext byte, and last-chunk flag
  - Missing middle chunk, truncated final chunk, zero-chunk container
  - Reordered chunks (0 ↔ 1), duplicated chunk (0, 0, 2)
  - Swapped chunk spliced from another file
  - Trailing byte appended after the final authenticated chunk
  - Swapped `encryptedFilename` and swapped `encryptedFileKey` from another file
  - `inspect` anomaly detection without decrypting
  - Every failed decrypt leaves an **empty** output directory (zero partial files, zero `.tmp` files)

---

## 2. How to Tamper With Stored Data by Hand

Always work on a **copy** of `./vault` (or a throwaway test vault) so you do not lose real files.

### Setup: Create a Copy to Tamper With
1. Initialize a test vault and encrypt a multi-chunk file (at least > 4 MiB, e.g., 9 MiB) so you have multiple chunks to reorder/remove.
2. Note the `<fileId>` printed by `encrypt`.
3. Inspect it first (no password needed):
   ```bash
   node dist/src/cli/index.js inspect <fileId>
   ```

### Tamper 1: Flip a Single Ciphertext Byte
```bash
node -e "
const fs = require('fs');
const p = 'vault/files/<fileId>.enc';
const b = fs.readFileSync(p);
b[100] ^= 0x01;
fs.writeFileSync(p, b);
"
```
Run:
```bash
node dist/src/cli/index.js decrypt <fileId> --out ./tmp-out
```
Expected: fails with `Chunk authentication failed`, and `./tmp-out` contains **no output file and no `.tmp` file**.

### Tamper 2: Truncate the File (Remove Final Chunk)
For a file with at least 2 chunks, keep only the 25-byte header + chunk 0 (`25 + 5 + 24 + 4194304 + 16 = 4194374` bytes):
```bash
node -e "
const fs = require('fs');
const p = 'vault/files/<fileId>.enc';
const b = fs.readFileSync(p);
fs.writeFileSync(p, b.subarray(0, 25 + 5 + 24 + 4194304 + 16));
"
```
Expected:
- `inspect <fileId>` reports `Missing final chunk flag (0x01) before EOF.`
- `decrypt <fileId> --out ./tmp-out` fails with `Unexpected end of file before final authenticated chunk.` and leaves `./tmp-out` empty.

### Tamper 3: Append a Trailing Byte
```bash
node -e "
const fs = require('fs');
fs.appendFileSync('vault/files/<fileId>.enc', Buffer.from([0x00]));
"
```
Expected:
- `inspect <fileId>` reports `Trailing data: 1 unexpected byte(s) after final chunk.`
- `decrypt <fileId> --out ./tmp-out` fails with `Unexpected trailing bytes found after the final authenticated chunk.` and leaves `./tmp-out` empty.

### Tamper 4: Swap Two Chunks (Chunk 0 ↔ Chunk 1)
On a file with >= 2 full 4 MiB chunks (record size `4194349` bytes):
```bash
node -e "
const fs = require('fs');
const p = 'vault/files/<fileId>.enc';
const b = fs.readFileSync(p);
const H = 25, R = 5 + 24 + 4194304 + 16;
const out = Buffer.from(b);
b.subarray(H + R, H + 2 * R).copy(out, H);
b.subarray(H, H + R).copy(out, H + R);
fs.writeFileSync(p, out);
"
```
Expected: `decrypt` fails immediately on chunk 0 due to `chunkIndex` AAD mismatch and leaves `./tmp-out` empty.

### Tamper 5: Swap Metadata Envelope Between Two Files
Copy `encryptedFilename` (or `encryptedFileKey`) from `<fileB>.meta.json` into `<fileA>.meta.json`.
Expected:
- `list` marks `<fileA>` as `[CORRUPTED]` without crashing.
- `decrypt <fileA>` fails because both the key and `fileId` AAD do not match.

### Tamper 6: Rename a File Pair to a Different ID
Rename `<fileA>.meta.json` and `<fileA>.enc` to `<fake32hex>.meta.json` and `<fake32hex>.enc`.
Expected: `list` marks it `[CORRUPTED]` and `decrypt` fails with `FILE_ID_MISMATCH`.

### Tamper 7: Verify Snapshot Rollback Behavior (Documented v1 Limitation)
1. Copy `vault/vault.json` to `vault.old.json`.
2. Run `change-password` (or `recover`).
3. Confirm the old password/recovery key fails against `vault/vault.json`.
4. Note that restoring `vault.old.json` back to `vault/vault.json` lets the old password/recovery key work again, because `masterKey` itself is not rotated.

### Tamper 8: Verify Safe Ctrl+C / SIGINT Cleanup
While decrypting a large file, press `Ctrl+C`. Any active `.<random>.tmp` file in the output directory is removed synchronously before the process exits with code `130`. (Hard kills like `SIGKILL` or power loss cannot be caught and may leave a `.tmp` file behind.)

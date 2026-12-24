# VaultNest Cryptographic & System Design

**Status:** Approved & implemented (v0.1.0 prototype)  
**Format Version:** `1` (`0x01`)  
**Scope:** Client-side cryptography and local CLI prototype (`./vault`). No server, database, or web UI yet.

---

## 1. Goals & Non-Goals

### Goals
- End-to-end encryption where any future storage server (or anyone with a full copy of `./vault`) cannot read file contents, filenames, or keys.
- Clean separation between pure cryptography (`src/crypto/`, zero Node.js APIs — browser-ready), filesystem/streaming I/O (`src/storage/`), and CLI UX (`src/cli/`).
- Standard, audited primitives via `libsodium-wrappers-sumo`. No custom cryptographic primitives.
- Tamper-evident chunked streaming encryption using 4 MiB chunks, failing closed with no partial output files.
- Password change and account recovery without re-encrypting existing files.
- Low CPU and bounded memory usage through streaming, single-shot key derivation per command, and buffer reuse — without weakening Argon2id parameters or encryption.

### Non-Goals (Out of Scope for Prototype)
- Network transport, authentication server, database, multi-device sync, and sharing workflows (future milestones).
- Defending against a compromised client OS, malicious binary/JS, keylogger, or live memory extraction while the vault is unlocked.
- Hiding access patterns, IP addresses, or timing metadata (relevant only once a server exists).
- Exact file-size hiding or convergent deduplication (intentionally omitted; deduplication leaks whether a file already exists).

---

## 2. Cryptographic Primitives & Library

All cryptography uses `libsodium-wrappers-sumo` (WebAssembly/JS build of libsodium) so the exact same crypto module can run in Node.js now and in browsers later.

| Purpose | libsodium Primitive | Parameters |
| --- | --- | --- |
| Password KDF | `crypto_pwhash` (Argon2id v1.3) | `ALG_ARGON2ID13`, 16-byte random salt, `OPSLIMIT_INTERACTIVE` (2), `MEMLIMIT_INTERACTIVE` (64 MiB), 32-byte output |
| Subkey Derivation | `crypto_kdf_derive_from_key` (BLAKE2b) | 32-byte `rootKey`, 8-byte context `"VNESTKDF"`, distinct 64-bit `subkey_id`, 32-byte outputs |
| AEAD Encryption | `crypto_aead_xchacha20poly1305_ietf` | 32-byte key, 24-byte fresh random nonce, 16-byte Poly1305 tag |
| CSPRNG | `randombytes_buf` | Used for salts, IDs, master/recovery/file keys, and every AEAD nonce |
| Memory Wiping | `memzero` | Best-effort clearing of sensitive `Uint8Array` buffers in `finally` blocks |

### Password Normalization & Minimum Length
Before UTF-8 encoding and passing to Argon2id, passwords are normalized with Unicode **NFC** (never NFKC, which collapses distinct characters such as `²` and `2`). NFC prevents cross-platform composition mismatches (e.g., accented characters typed on macOS vs Windows/Linux). Passwords are never passed via CLI arguments, logged, or stored on disk.

When **setting** a new password (`init`, `change-password`, `recover`), the CLI requires at least **12 Unicode characters** (measured in code points after NFC normalization, so non-BMP characters count as one character). Unlock prompts do not apply length checks beyond reading input and verifying via Argon2id + AEAD decryption.

### Why XChaCha20-Poly1305?
- Fast in software on both CPUs without AES-NI and in WebAssembly (great for browser portability and low CPU).
- 192-bit (24-byte) random nonces eliminate practical nonce-collision risk without needing stateful nonce counters across devices or crashes.
- Strong authenticated encryption (AEAD) with a 128-bit authentication tag that binds arbitrary Associated Data (AAD).

### Why Argon2id Interactive (and Bounds Validation)?
- `OPSLIMIT_INTERACTIVE` and `MEMLIMIT_INTERACTIVE` (64 MiB) are libsodium's recommended baseline for interactive user logins.
- Parameters are persisted in `vault.json` so future versions can increase them transparently on password change.
- On load, the client validates that `opslimit` and `memlimit` are **at least** libsodium's interactive minimums (blocking downgrade tampering) and below sane upper bounds (e.g., `opslimit <= 16`, `memlimit <= 1 GiB`) to prevent OOM/CPU denial-of-service from a maliciously edited vault file.

---

## 3. Key Hierarchy

```mermaid
flowchart TD
    PW["User Password (UTF-8 NFC)"] --> ARGON["Argon2id (16B random salt, Interactive)"]
    ARGON --> ROOT["rootKey (32B, ephemeral)"]
    ROOT -->|"KDF ctx='VNESTKDF', id=1"| AUTH["authKey (32B, future server login)"]
    ROOT -->|"KDF ctx='VNESTKDF', id=2"| WRAP["wrapKey (32B, client-only)"]
    REC["recoveryKey (32B random, shown once)"]

    WRAP -->|"XChaCha20-Poly1305 + AAD('VNPW')"| MK_PW["passwordWrappedMasterKey"]
    REC -->|"XChaCha20-Poly1305 + AAD('VNRW')"| MK_REC["recoveryWrappedMasterKey"]

    MK_PW -. decrypts .-> MK["masterKey (32B random)"]
    MK_REC -. decrypts .-> MK

    MK -->|"XChaCha20-Poly1305 + AAD('VNFK')"| EFK["encryptedFileKey (per file)"]
    EFK -. decrypts .-> FK["fileKey (32B random, per file)"]

    FK -->|"XChaCha20-Poly1305 + AAD('VNFN')"| EFN["encryptedFilename (padded basename)"]
    FK -->|"XChaCha20-Poly1305 + AAD('VNCH')"| CHK["4 MiB File Chunks (0..N-1)"]
```

### Key Properties
1. **`rootKey` (32 bytes):** Derived directly from `(password, salt)` via Argon2id. Immediately wiped after deriving `authKey` and `wrapKey`. Never stored.
2. **`authKey` (32 bytes):** Derived with `subkey_id = 1`. Reserved for future server authentication. Because it is cryptographically independent from `wrapKey`, a server that receives (or leaks) `authKey` cannot derive `wrapKey` or `rootKey`. In the future server design, the server must still store a salted Argon2id hash of `authKey` (never raw `authKey`). In this local prototype, `authKey` is derived only as part of the spec and immediately discarded/wiped — never saved to disk.
3. **`wrapKey` (32 bytes):** Derived with `subkey_id = 2`. Never leaves the client. Encrypts `masterKey`.
4. **`recoveryKey` (32 bytes):** Randomly generated once during `init`, displayed to the user as grouped uppercase RFC 4648 Base32 (no padding: 52 characters, 13 groups of 4, e.g., `XXXX-XXXX-...`). Never saved to disk. Input parsing strips spaces/hyphens and is case-insensitive. The 128-bit Poly1305 tag rejects any typo automatically.
5. **`masterKey` (32 bytes):** Random key decoupled from both password and recovery key. Decoupling allows `change-password` and `recover` to re-wrap only 32 bytes instead of re-encrypting every file.
6. **`fileKey` (32 bytes, per file):** Fresh random key for every encrypted file. Ensures identical files produce unrelated ciphertexts and isolates compromise if per-file sharing is added later.
7. **IDs (16 bytes each):**
   - `accountId`: Random 128-bit identifier binding wrapped master keys to a specific vault.
   - `fileId`: Random 128-bit identifier (32 lowercase hex chars) used for random on-disk storage names and authenticated in every file envelope and chunk.

---

## 4. Domain Separation & AAD Layouts

All AEAD Associated Data (AAD) uses **fixed-length binary layouts** (big-endian integers, raw bytes — no JSON serialization) to prevent canonicalization bugs, cross-purpose ciphertext transplantation, and unnecessary heap allocations.

| Purpose | Key | Domain Tag (4B ASCII) | Exact Binary AAD Layout | Length |
| --- | --- | --- | --- | --- |
| Password-wrapped master key | `wrapKey` | `VNPW` | `tag(4) \|\| version(1) \|\| accountId(16)` | 21 B |
| Recovery-wrapped master key | `recoveryKey` | `VNRW` | `tag(4) \|\| version(1) \|\| accountId(16)` | 21 B |
| Encrypted file key | `masterKey` | `VNFK` | `tag(4) \|\| version(1) \|\| fileId(16)` | 21 B |
| Encrypted filename | `fileKey` | `VNFN` | `tag(4) \|\| version(1) \|\| fileId(16)` | 21 B |
| Encrypted file chunk | `fileKey` | `VNCH` | `tag(4) \|\| version(1) \|\| fileId(16) \|\| chunkIndex(8 BE) \|\| isLast(1)` | 30 B |

Why encrypt filenames with `fileKey` instead of `masterKey`?
- Both `encryptedFileKey` and `encryptedFilename` are cryptographically bound to `fileId`.
- Using `fileKey` keeps all file-specific payload data (name + content) under one per-file key, which cleanly supports future single-file sharing without exposing `masterKey`.
- Swapping `encryptedFilename` or `encryptedFileKey` between two files fails immediately because both the key and `fileId` AAD differ.

### What Each Binding Prevents
- Copying a wrapped master key from vault A to vault B → rejected (`accountId` mismatch + different `wrapKey`/`recoveryKey`).
- Swapping `passwordWrappedMasterKey` and `recoveryWrappedMasterKey` → rejected (`VNPW` vs `VNRW` domain tag).
- Renaming `<fileId>.meta.json` or swapping metadata between files → rejected (`fileId` in `VNFK`, `VNFN`, `VNCH` AAD and filename stem check).
- Transplanting `encryptedFilename` or `encryptedFileKey` across files → rejected (`fileId` mismatch).
- Removing a middle chunk → rejected (subsequent chunk's stream index shifts, breaking `chunkIndex` AAD).
- Reordering or duplicating chunks → rejected (`chunkIndex` mismatch).
- Swapping a chunk from file B into file A → rejected (`fileId` and `fileKey` mismatch).
- Truncating the end of a file → rejected (previous non-last chunk has authenticated `isLast = 0`, contradicting EOF).
- Appending extra chunks/bytes after the end → rejected (last chunk has authenticated `isLast = 1`, contradicting remaining bytes).

### What Format Version 1 Does NOT Detect
- **Deleting an entire file** (removing both `<fileId>.meta.json` and `<fileId>.enc`) is **not detected**, because there is no authenticated directory manifest or Merkle root in v1.
- **Restoring (rolling back) an entire previously deleted file** (or replacing the entire vault with an older snapshot of `vault.json` and file pairs) is **not detected**.

---

## 5. On-Disk Data Formats (`./vault`)

All stored filenames inside `./vault/files/` use the random 32-character lowercase hex `fileId`. Original filenames never appear in paths or unencrypted metadata.

```text
./vault/
├── vault.json                  # Account parameters & wrapped master keys (no plaintext secrets)
└── files/
    ├── <fileId>.meta.json      # File envelope: encrypted file key & encrypted padded filename
    └── <fileId>.enc            # Binary container: header + sequence of encrypted chunk records
```

Temporary files created during atomic writes are named `.<randomHex>.tmp` in the target directory. Every active temporary file is tracked in a cleanup registry; `SIGINT` and `SIGTERM` handlers synchronously unlink all tracked temporary files before exiting (`130` / `143`). `SIGKILL`, OS crashes, or sudden power loss cannot be intercepted in user space and can still leave stale `.<randomHex>.tmp` files behind (they contain no plaintext keys and can be removed manually).

To **never overwrite** brand-new output files without a check-then-rename (TOCTOU) race, new files (`init`'s `vault.json`, `<fileId>.enc`, `<fileId>.meta.json`, and `decrypt`'s output file) are published using an atomic hard link (`link(tmpPath, destPath)`) followed by `unlink(tmpPath)`. Because `link()` fails atomically with `EEXIST` if `destPath` already exists, two concurrent processes cannot clobber each other's output. If the destination filesystem does not support hard links, the operation fails safely rather than falling back to an overwriting `rename()`.

For **replacing an already-existing `vault.json`** (`change-password` and `recover`), atomic `rename(tmpPath, destPath)` is used because the file intentionally already exists.

### 5.1 `vault.json`
```json
{
  "version": 1,
  "accountId": "<32 lowercase hex chars>",
  "cipher": "xchacha20-poly1305-ietf",
  "kdf": {
    "algorithm": "argon2id13",
    "opslimit": 2,
    "memlimit": 67108864,
    "salt": "<base64 of 16 bytes>"
  },
  "passwordWrappedMasterKey": {
    "nonce": "<base64 of 24 bytes>",
    "ciphertext": "<base64 of 48 bytes (32B key + 16B tag)>"
  },
  "recoveryWrappedMasterKey": {
    "nonce": "<base64 of 24 bytes>",
    "ciphertext": "<base64 of 48 bytes (32B key + 16B tag)>"
  },
  "createdAt": "2026-12-23T17:30:00.000Z",
  "updatedAt": "2026-12-23T17:30:00.000Z"
}
```
Notice: No password verifier, `rootKey`, `authKey`, `wrapKey`, `masterKey`, or `recoveryKey` is stored. Password correctness is verified by successfully authenticating and decrypting `passwordWrappedMasterKey`.

### 5.2 `<fileId>.meta.json`
```json
{
  "version": 1,
  "fileId": "<32 lowercase hex chars>",
  "cipher": "xchacha20-poly1305-ietf",
  "chunkSize": 4194304,
  "createdAt": "2026-12-23T17:31:00.000Z",
  "encryptedFileKey": {
    "nonce": "<base64 of 24 bytes>",
    "ciphertext": "<base64 of 48 bytes (32B key + 16B tag)>"
  },
  "encryptedFilename": {
    "nonce": "<base64 of 24 bytes>",
    "ciphertext": "<base64 of paddedLen + 16 bytes>"
  }
}
```

#### Filename Payload Format & Shared Validation (before encrypt & after decrypt)
Both `encrypt` and `decrypt` call the **exact same `validateFilename()` function** so nothing can be encrypted that cannot be decrypted.

1. During `encrypt`, extract the **basename only** (prevents leaking local paths like `/home/alice/taxes/`).
2. Normalize Unicode with NFC and pass through `validateFilename()`:
   - Reject empty names, `.`, and `..`.
   - Reject path separators (`/`, `\`), NUL bytes (`\0`), and ASCII control characters (`0x00–0x1F`, `0x7F`).
   - Reject Windows drive prefixes (e.g., `C:`), trailing spaces or dots (cross-platform Windows hazard), and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, case-insensitive, with or without an extension).
   - Cap UTF-8 encoded length at **255 bytes** (matches standard POSIX/NTFS single-component filename limits).
3. Frame as `[len: uint16BE][utf8Bytes: len][zeroPadding]`, padded up to the next multiple of **64 bytes** (minimum padded length: `64` bytes; maximum padded length: `320` bytes since `2 + 255 = 257`, rounded up to `5 × 64`).
   - Example: a 9-byte filename (`notes.txt`) becomes `2 + 9 = 11` bytes, padded to 64 bytes of plaintext (`80` bytes ciphertext+tag).
   - Hides exact filename length while adding negligible overhead.
4. On `decrypt`, verify `len <= 255` and fits inside the decrypted buffer, verify all padding bytes are `0x00`, decode UTF-8 strictly (`fatal: true`), and run the **exact same `validateFilename()`** check so a tampered/malicious payload can never cause path traversal or write an unsafe filename.

### 5.3 `<fileId>.enc` (Binary Chunk Container)

#### Container Header (25 bytes, unencrypted metadata)
| Offset | Size | Field | Value / Notes |
| --- | --- | --- | --- |
| `0` | 4 B | `magic` | ASCII `"VNST"` |
| `4` | 1 B | `version` | `uint8` (`0x01`) |
| `5` | 16 B | `fileId` | Raw 16-byte `fileId` (must match `.meta.json` and CLI arg) |
| `21` | 4 B | `chunkSize` | `uint32BE` (`4194304` = 4 MiB; **only** `4 MiB` is accepted in format version 1, and must match `.meta.json`) |

#### Chunk Record (repeated 1 or more times)
| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| `0` | 1 B | `flags` | `uint8`: `0x00` = intermediate chunk, `0x01` = final chunk. All other values rejected. |
| `1` | 4 B | `ciphertextLen` | `uint32BE`: length of `ciphertext + tag` (`plaintextLen + 16`) |
| `5` | 24 B | `nonce` | Fresh CSPRNG nonce (`randombytes_buf(24)`) |
| `29` | `ciphertextLen` B | `ciphertext` | XChaCha20-Poly1305 output (`plaintextLen` bytes + 16-byte tag) |

- Overhead: `25` bytes per file + `45` bytes per 4 MiB chunk (~`0.001%`).
- `chunkIndex` is **not** duplicated in the wire record; it is the 0-based sequential position (`0, 1, 2, ...`) passed directly into AAD. This saves 8 bytes/chunk and eliminates desynced header state.
- **Empty file (0 bytes):** Emits exactly **1 chunk** (`chunkIndex = 0`, `flags = 0x01`, `ciphertextLen = 16`, 0 bytes of plaintext). Zero-chunk containers are invalid and rejected on decrypt (blocking truncation-to-empty attacks).
- **Exact-chunk-size file (e.g., 4,194,304 bytes):** Emits exactly **1 chunk** (`chunkIndex = 0`, `flags = 0x01`, `ciphertextLen = 4194320`), using a 1-byte lookahead during streaming so no spurious trailing empty chunk is written.
- **Intermediate-chunk size rule:** Every chunk with `flags = 0x00` must have `ciphertextLen === chunkSize + 16`. The final chunk (`flags = 0x01`) must satisfy `16 <= ciphertextLen <= chunkSize + 16`.

---

## 6. Operational Flows

All password prompts disable terminal echo (hidden input). If input is not a TTY and cannot hide echo, the CLI refuses to proceed safely rather than echoing passwords.

### 6.1 `init`
1. Verify `./vault/vault.json` does not already exist (fast-fail check).
2. Prompt for password (minimum 12 Unicode characters after NFC) and confirmation (hidden input).
3. Generate random `accountId` (16B), `salt` (16B), `masterKey` (32B), `recoveryKey` (32B).
4. Run Argon2id → `rootKey` → derive `authKey` (discarded) and `wrapKey`.
5. Wrap `masterKey` with `wrapKey` (AAD `VNPW`) and separately with `recoveryKey` (AAD `VNRW`), each using a fresh 24-byte nonce.
6. Display the grouped Base32 `recoveryKey` and require the user to **confirm they saved it by re-entering it** (hidden input, up to 3 attempts; Ctrl+C cancels) **BEFORE** writing `vault.json`. If cancelled or confirmation fails, nothing is written.
7. Write `./vault/vault.json` via temp file + race-free atomic hard link (`link()` + `unlink()`, failing with `EEXIST` if created concurrently) and ensure `./vault/files/` exists.
8. Wipe all key buffers.

### 6.2 `encrypt <file>`
1. Verify `<file>` exists and is a regular readable file. Extract basename and validate it immediately with the shared `validateFilename()` validator (so nothing can be encrypted that cannot be decrypted).
2. Prompt for password (hidden input). Load and validate `vault.json`.
3. Derive `rootKey` → `wrapKey`, unwrap `masterKey` once. Wipe `rootKey`, `authKey`, `wrapKey`.
4. Generate random `fileId` (16B) and `fileKey` (32B).
5. Encrypt padded, validated basename under `fileKey` (AAD `VNFN`). Encrypt `fileKey` under `masterKey` (AAD `VNFK`).
6. Open `<file>` for sequential reading and a temp file in `./vault/files/` (registered for `SIGINT`/`SIGTERM` cleanup). Write 25-byte container header with `chunkSize = 4194304`.
7. Stream chunks using a **reused** `4 MiB` plaintext buffer, 1-byte lookahead to determine `isLast` accurately (handling empty and exact-multiple files), reused 30-byte AAD buffer (updating only `chunkIndex` and `isLast`), reused 5-byte record header buffer, and fresh 24-byte random nonce per chunk.
8. Sync/close and publish temp blob → `./vault/files/<fileId>.enc` via atomic `link()` + `unlink()`.
9. Publish `./vault/files/<fileId>.meta.json` via atomic `link()` + `unlink()` (written **after** `.enc` so a crash never leaves metadata pointing to an incomplete blob).
10. Wipe `masterKey`, `fileKey`, and plaintext buffers. Print `fileId` and summary.

### 6.3 `decrypt <file-id> [--out <dir>]`
1. Validate `<file-id>` matches `/^[0-9a-f]{32}$/`. Locate `<fileId>.meta.json` and `<fileId>.enc`.
2. Prompt for password (hidden input). Load `vault.json`, derive `wrapKey`, unwrap `masterKey` once. Wipe `rootKey`, `authKey`, `wrapKey`.
3. Parse `<fileId>.meta.json`; verify `version === 1`, `fileId` matches argument, and `chunkSize === 4194304` (only 4 MiB is accepted in format version 1).
4. Unwrap `fileKey` using `masterKey` (AAD `VNFK`). Decrypt & validate basename using `fileKey` (AAD `VNFN`) with the shared `validateFilename()` validator.
5. Determine final output path in `--out` directory (default: current directory). Perform a quick existence check for fast-fail UX only (do not rely on it for race safety).
6. Open `<fileId>.enc`, verify 25-byte header (`magic`, `version`, `fileId`, `chunkSize === 4194304`).
7. Create temp file `.<randomHex>.tmp` in the **destination directory** (same filesystem for atomic hard-link publish) and register it for `SIGINT`/`SIGTERM` cleanup.
8. Stream chunks starting at `chunkIndex = 0`:
   - Read 5-byte record header + 24-byte nonce + `ciphertextLen` bytes.
   - Reject unknown `flags`, invalid `ciphertextLen`, or truncated reads.
   - Compute `isLast = record.flags`.
   - If `flags === 0x00`, require `ciphertextLen === chunkSize + 16`.
   - Decrypt with `fileKey`, `nonce`, and AAD `VNCH || version || fileId || chunkIndex || isLast`.
   - Write plaintext to temp file.
   - If `flags === 0x01`, stop loop and confirm **exact EOF** (zero trailing bytes).
   - If `flags === 0x00`, increment `chunkIndex` and continue; hitting EOF before a `flags === 0x01` chunk fails.
   - Also reject if zero chunks were read.
9. Close temp file and publish to the final destination path with race-free atomic `link(tmpPath, destPath)` followed by `unlink(tmpPath)`. If `destPath` already exists (`EEXIST`), fail without overwriting and remove `tmpPath`.
10. **On any error** (wrong password, tampered metadata, bad chunk, trailing garbage, existing output file, I/O error): close and unlink the temp file inside `catch`/`finally`, wipe all key and plaintext buffers, leave no partial output file, and exit non-zero.

### 6.4 `list`
1. Prompt for password (hidden input), unwrap `masterKey` once.
2. Scan `./vault/files/*.meta.json` (sorted by `fileId` or creation time).
3. For each file, validate `fileId` matches filename stem, unwrap `fileKey`, decrypt filename, and stat `.enc` for stored byte size (without reading file chunks into memory).
4. Print a concise table (`fileId`, filename, stored size, created timestamp). Mark any corrupted/tampered entry explicitly as `[CORRUPTED]` instead of silently hiding it.
5. Wipe all keys.

### 6.5 `change-password`
1. Prompt for current password (hidden input). Load `vault.json`, derive `wrapKey`, unwrap `masterKey`.
2. Prompt for new password (minimum 12 Unicode characters after NFC) and confirmation (hidden input).
3. Generate a **new random 16-byte salt** and fresh 24-byte nonce.
4. Derive new `rootKey` → new `authKey` (discarded) and new `wrapKey`.
5. Re-wrap `masterKey` under new `wrapKey` (AAD `VNPW`). Update `updatedAt`. Keep `recoveryWrappedMasterKey` intact.
6. Atomically overwrite `vault.json` (temp file + `rename()`). Existing files remain readable without re-encryption.
7. Note: old copies of `vault.json` still unwrap `masterKey` with the old password (see Section 7).
8. Wipe all keys.

### 6.6 `recover`
1. Prompt for current recovery key (hidden input). Strip whitespace/hyphens and Base32-decode to 32 bytes.
2. Load `vault.json`, unwrap `masterKey` from `recoveryWrappedMasterKey` (AAD `VNRW`).
3. Prompt for new password (minimum 12 Unicode characters after NFC) and confirmation (hidden input).
4. Generate a **new random 16-byte salt**, a fresh 24-byte password-wrap nonce, a **new random 32-byte recovery key**, and a fresh 24-byte recovery-wrap nonce.
5. Derive new `rootKey` → new `authKey` (discarded) and new `wrapKey`.
6. Re-wrap `masterKey` under the new `wrapKey` (AAD `VNPW`) **and** separately under the **new** `recoveryKey` (AAD `VNRW`). Update `updatedAt`.
7. Display the **new** grouped Base32 recovery key and require the user to **confirm they saved it by re-entering it** (hidden input, up to 3 attempts; Ctrl+C cancels) **BEFORE** replacing `vault.json`. If cancelled or confirmation fails, the existing `vault.json` stays completely unchanged.
8. Atomically replace `vault.json` (temp file + `rename()`). Existing files remain readable without re-encryption.
9. Note: old copies of `vault.json` still unwrap `masterKey` with the old recovery key (and old password) because `masterKey` itself is not rotated (see Section 7).
10. Wipe all keys.

### 6.7 `inspect <file-id>` (No Password, No Secrets)
1. Validate `<file-id>` matches `/^[0-9a-f]{32}$/`.
2. Read `<fileId>.meta.json` and report public metadata: `version`, `fileId`, `cipher`, `chunkSize`, `createdAt`, nonce lengths, ciphertext/tag lengths (never printing keys or decrypting anything).
3. Stream-skip through `<fileId>.enc` reading only the 25-byte container header and each 29-byte chunk header (`flags`, `ciphertextLen`, `nonce`) — never reading full ciphertexts into memory.
4. Report container header validity, chunk count, total stored bytes, exact computed plaintext size (`sum(ciphertextLen - 16)`), framing anomalies (missing final chunk, trailing bytes, unexpected flags), and per-chunk summary (indices, flags, nonce hex, ciphertext length; summarized if many chunks).

---

## 7. Threat Model

### Assets
1. Plaintext file contents.
2. Original filenames and local directory paths.
3. User password and recovery key.
4. Cryptographic keys (`rootKey`, `authKey`, `wrapKey`, `masterKey`, `fileKey`).
5. Integrity and completeness of stored files (no silent corruption, truncation, reordering, or cross-file splicing).

### Adversaries & Defenses

| Adversary | Attack | Mitigation |
| --- | --- | --- |
| **Passive storage / server owner** | Reads full copy of `./vault` to inspect files or filenames | All file content encrypted with XChaCha20-Poly1305 under per-file random `fileKey`; filenames stripped to basename, padded to 64B buckets, and encrypted; random `fileId` storage names. |
| **Active storage attacker** | Flips bytes, truncates file, appends bytes, deletes/reorders/duplicates chunks, swaps chunks/metadata/envelopes across files | Every chunk authenticates `(VNCH, version, fileId, chunkIndex, isLast)`. `fileKey` and `filename` authenticate `fileId`. Wrapped master keys authenticate `accountId` and purpose tag. Failed decrypt deletes temp file and produces no output. |
| **Offline password cracker** | Steals `vault.json` and brute-forces password offline | Argon2id (`OPSLIMIT_INTERACTIVE`, 64 MiB RAM, 16B random salt) makes every guess memory-hard and expensive on GPUs/ASICs. Strong user password remains essential. |
| **KDF downgrade / DoS attacker** | Edits `vault.json` to set tiny `opslimit`/`memlimit` or huge values | Client rejects KDF parameters below libsodium interactive minimums or above safe upper bounds. |
| **Future compromised auth server** | Steals `authKey` database | `authKey` and `wrapKey` are independent BLAKE2b subkeys derived from `rootKey` with distinct IDs. Knowing `authKey` does not help derive `wrapKey` or unwrap `masterKey`. |
| **Rollback snapshot + old password or old recovery key** | Attacker saves old `vault.json` *before* `change-password` or `recover` and later learns the old password or old recovery key | **Residual risk (accepted for decoupled-master-key design):** Because `change-password` and `recover` re-wrap the same `masterKey` without rotating it, an old `vault.json` + old password or old recovery key can still unwrap `masterKey` and decrypt files encrypted with it. Full revocation requires rotating `masterKey` and re-encrypting files (future feature). |
| **Whole-file deletion or restore** | Active storage attacker deletes an entire `<fileId>.meta.json` + `<fileId>.enc` pair, or restores a previously deleted file / old vault snapshot | **Residual risk (not detected in v1):** There is no authenticated directory manifest, Merkle tree, or monotonic version counter in format version 1. Detecting whole-file deletion/rollback requires a signed/encrypted manifest (future feature). |
| **Path traversal via tampered metadata** | Replaces encrypted filename (if attacker had keys) with `../../evil` | Filenames are authenticated by `fileKey` + `fileId` **and** pass the shared `validateFilename()` validator (basename only, ≤255 UTF-8 bytes, no separators/NUL/control chars/drive letters/reserved names/trailing dots or spaces). |
| **Output overwrite race (TOCTOU)** | Existing output file or concurrent `decrypt` races to overwrite a user's file | Output files are committed with atomic `link(tmp, dest)` + `unlink(tmp)` rather than `access()` + `rename()`; `EEXIST` aborts cleanly without overwriting. |
| **CLI shoulder-surfing / history leak** | Reads password from shell history, `ps`, or logs | Hidden terminal input only; passwords never accepted as CLI arguments or logged; 12-character minimum enforced when setting passwords. |

### Residual Limitations (Documented Honestly)
- **JavaScript memory wiping:** `libsodium.memzero()` wipes `Uint8Array` buffers, but JS strings (such as the password string returned by readline before UTF-8 encoding, or base64 strings) are immutable and managed by the V8 garbage collector; complete zeroization cannot be guaranteed in a JS runtime.
- **No forward secrecy on password change or recovery:** Old copies of `vault.json` still work with the old password or old recovery key because `masterKey` is not rotated.
- **Whole-file deletion/restore undetected:** Format version 1 cannot detect deletion or restoration of complete file pairs (`.meta.json` + `.enc`).
- **Stale temp files after `SIGKILL`/power loss:** `SIGINT` and `SIGTERM` clean up active temp files, but `SIGKILL`, hard crashes, or power loss cannot be caught and may leave `.<randomHex>.tmp` files behind.
- **Weak passwords above minimum length:** Argon2id and the 12-character minimum raise the bar, but cannot protect easily guessed passphrases (e.g., `password1234`).

---

## 8. What an Attacker with a Full Copy of `./vault` Could Learn

| Observable? | Information | Notes |
| --- | --- | --- |
| **Yes** | Existence of a vault, format version, `accountId`, Argon2id `opslimit`/`memlimit`/salt | Required for client KDF derivation. |
| **Yes** | `createdAt` and `updatedAt` timestamps of vault and each file | Reveals when vault was initialized, when password was changed/recovered, and when files were encrypted. |
| **Yes** | Number of stored files and each file's random `fileId` | Changes over time reveal file additions/deletions across snapshots. |
| **Yes** | Exact plaintext file size (and chunk count / 4 MiB boundaries) | XChaCha20 does not pad file contents; `plaintextSize = sum(ciphertextLen - 16)`. |
| **Yes** | Bucketed filename length (multiples of 64 bytes) | Due to 64-byte padding; exact character count is hidden within the bucket. |
| **Yes** | Public nonces and cipher algorithm IDs | Random, unlinkable nonces reveal nothing about plaintext. |
| **No** | Any byte or pattern of file contents | Protected by XChaCha20-Poly1305 with unique `fileKey` and fresh nonces. |
| **No** | Whether two encrypted files have identical contents | No deduplication; random `fileKey` and nonces make identical files indistinguishable from unrelated files. |
| **No** | Original filenames or local directory paths | Only basename is stored, padded and encrypted. |
| **No** | Password, `rootKey`, `authKey`, `wrapKey`, `masterKey`, `recoveryKey`, or any `fileKey` | Never stored in plaintext. |

---

## 9. CPU & Memory Optimisation Strategy

1. **Streaming I/O:** Files are read and written one fixed `4 MiB` chunk at a time; peak memory stays bounded (~8–12 MiB for chunk buffers + 64 MiB during the single Argon2id call) regardless of file size.
2. **Single KDF & unwrap per command:** `rootKey`, `wrapKey`, and `masterKey` are derived/unwrapped once per CLI invocation — never repeated per file or per chunk.
3. **Buffer reuse & minimal copies:** Pre-allocated reusable buffers for chunk plaintext (`4 MiB`), AAD (`30 B`), record header (`5 B`), and nonce (`24 B`). Only `chunkIndex` and `isLast` bytes are mutated in the AAD buffer per chunk. Record header, nonce, and ciphertext are written sequentially (avoiding allocating a combined chunk-record copy). Note: crossing the `libsodium-wrappers-sumo` WebAssembly boundary inherently copies each chunk inside WASM memory, which is unavoidable without replacing the library.
4. **Zero base64 for file payloads:** Binary `.enc` container avoids the ~33% CPU and storage overhead of base64 encoding.
5. **No busy loops:** Pure async Node.js file I/O (`fs/promises` file handles with explicit `read`/`write`) feeding the synchronous pure-crypto module.
6. **Header-only `inspect`:** Uses positional reads/seeks to skip ciphertext payloads, inspecting multi-GB files in milliseconds with minimal CPU and I/O.
7. **Uncompromised security:** Argon2id remains strictly at libsodium's recommended interactive level (`OPSLIMIT_INTERACTIVE`, `MEMLIMIT_INTERACTIVE`) with full 256-bit keys and fresh nonces.

---

## 10. Planned Module Layout (Steps 2 & 3)

```text
VaultNest/
├── docs/
│   ├── DESIGN.md              # This document (kept in sync with implementation)
│   └── TESTING.md             # Test instructions & manual tampering guide
├── src/
│   ├── crypto/                # Pure TS crypto module — NO Node.js APIs (browser-ready)
│   │   ├── constants.ts       # Format versions, chunk size, domain tags, limits
│   │   ├── encoding.ts        # Hex, Base64, Base32 (RFC 4648), UTF-8, NFC helpers
│   │   ├── aad.ts             # Fixed-length binary AAD builders
│   │   ├── keys.ts            # Argon2id, KDF subkeys, key wrapping, recovery key
│   │   ├── filename.ts        # Filename padding, framing, encryption & validation
│   │   ├── chunks.ts          # Container header, chunk record encrypt/decrypt/parse
│   │   └── index.ts           # Public browser-safe exports & sodium initialization
│   ├── storage/               # Node.js filesystem & streaming vault layer
│   │   ├── atomic.ts          # Temp-file creation, fsync, atomic rename, safe cleanup
│   │   ├── vault-store.ts     # vault.json & <fileId>.meta.json I/O and validation
│   │   └── stream.ts          # Chunked file encrypt, decrypt, and header-only inspect
│   └── cli/                   # CLI interface
│       ├── prompt.ts          # Hidden password/recovery-key terminal input
│       └── index.ts           # Commands: init, encrypt, decrypt, list, change-password, recover, inspect
├── tests/                     # Automated test suite (Node test runner / Vitest)
│   ├── crypto.test.ts         # Primitives, AAD binding, filename validation, KDF bounds
│   ├── vault.test.ts          # Round trips (empty/small/exact/multi), wrong password, change-password, recover
│   └── tamper.test.ts         # Modified bytes, missing/reordered/duplicated/swapped chunks, truncation, trailing bytes
├── package.json
├── tsconfig.json
└── README.md
```

---

## 11. Confirmed Design Decisions

1. **Filename validation & padding:** Shared `validateFilename()` on both `encrypt` and `decrypt`; basename-only, capped at 255 UTF-8 bytes, padded to 64-byte buckets (Section 5.2).
2. **`encryptedFilename` key:** Encrypted under `fileKey` (bound to `fileId`) rather than `masterKey`.
3. **Recovery key rotation & confirmation:** `init` and `recover` display the recovery key and require re-entering it to confirm before writing `vault.json` (leaving existing vault unchanged on cancel). `recover` rotates the recovery key; old `vault.json` snapshots still work with the old recovery key (and old password) because `masterKey` is unchanged.
4. **Decryption output path & overwrite safety:** Defaults to `./<filename>` (or `--out <dir>`); new files use race-free atomic `link(tmp, dest)` + `unlink(tmp)` so existing files are never overwritten. Existing `vault.json` updates (`change-password`, `recover`) use atomic `rename()`.
5. **Password policy:** Minimum 12 Unicode characters (NFC code points) when setting a password (`init`, `change-password`, `recover`).
6. **Chunk size (format v1):** Fixed strictly at `4 MiB` (`4194304` bytes); all other values rejected.
7. **Test runner:** Node.js built-in `node:test` (zero extra test dependencies).

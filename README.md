# VaultNest (CLI Prototype)

Self-hosted, end-to-end encrypted cloud storage prototype where the server owner cannot read users' files or filenames. This repository currently contains **only** the cryptographic design, browser-ready crypto module, local streaming storage layer, and CLI prototype (no server, database, or web UI yet).

For the full cryptographic specification, data formats, key hierarchy, threat model, and leakage analysis, see [docs/DESIGN.md](docs/DESIGN.md).  
For automated tests and manual tampering exercises, see [docs/TESTING.md](docs/TESTING.md).

---

## Requirements
- Node.js `>= 20`
- An interactive TTY terminal for commands that prompt for passwords or recovery keys (hidden input is enforced; non-TTY stdin is refused).

## Setup

```bash
npm install
npm run build
```

> **Windows PowerShell:** If execution policy blocks `npm.ps1`, use `npm.cmd install`, `npm.cmd run build`, and `npm.cmd test`.

## Project Layout

```text
src/
├── crypto/     # Pure TypeScript crypto module (libsodium-wrappers-sumo only; ZERO Node.js APIs — browser-ready)
├── storage/    # Local ./vault filesystem, atomic hard-link/rename writes, signal cleanup, streaming I/O
└── cli/        # Interactive CLI with hidden password/recovery-key prompts
tests/          # Automated node:test suite (crypto, round trips, tamper resistance)
docs/
├── DESIGN.md   # Specification kept in sync with the code
└── TESTING.md  # Test suite overview & manual tampering guide
```

## CLI Commands

All vault data is stored under `./vault` using random 32-character hex file IDs. Original filenames are never stored in plaintext.

| Command | Password Required? | Description |
| --- | --- | --- |
| `node dist/src/cli/index.js init` | Yes (new, ≥12 chars) | Initialize `./vault`, display the one-time Base32 recovery key, and require re-entering it **before** writing `vault.json`. |
| `node dist/src/cli/index.js encrypt <file>` | Yes | Stream-encrypt `<file>` in 4 MiB chunks into `./vault/files/` and print the random `fileId`. |
| `node dist/src/cli/index.js decrypt <file-id> [--out <dir>]` | Yes | Stream-decrypt `<file-id>` to `--out` (default: current directory). Never overwrites existing files; leaves no partial file on failure. |
| `node dist/src/cli/index.js list` | Yes | List stored files by decrypting filenames only (flags corrupted entries as `[CORRUPTED]`). |
| `node dist/src/cli/index.js change-password` | Yes (current + new ≥12 chars) | Re-wrap `masterKey` with a new random salt/nonce and atomically replace `vault.json`. Existing files stay readable. |
| `node dist/src/cli/index.js recover` | Recovery key + new password (≥12 chars) | Recover `masterKey`, rotate the recovery key, confirm the new recovery key by re-entering it **before** replacing `vault.json`, and atomically update `vault.json`. |
| `node dist/src/cli/index.js inspect <file-id>` | **No** | Show non-secret stored metadata, nonce lengths, chunk headers, and framing anomalies without decrypting. |

### Security Notes
- **Passwords are never accepted as CLI arguments**, logged, or saved on disk.
- Minimum password length is **12 Unicode characters** (NFC code points) when creating, changing, or recovering a password.
- Filenames are validated identically on `encrypt` and `decrypt` (basename only, max 255 UTF-8 bytes, padded to 64-byte buckets).
- **Never-overwrite safety:** New files (`init`'s `vault.json`, `.enc`, `.meta.json`, and decrypted outputs) use atomic hard-link publishing (`link` + `unlink`). Existing `vault.json` updates (`change-password`, `recover`) use atomic `rename()`.
- **Known v1 limitations:** Whole-file deletion/restoration is not detected, old `vault.json` snapshots still work with the old password/recovery key after `change-password`/`recover`, and `SIGKILL`/power loss may leave stale `.<random>.tmp` files behind.

---

## Walkthrough: Testing With Your Own Sample Files

1. **Initialize a vault**
   ```bash
   node dist/src/cli/index.js init
   ```
   Enter a password of at least 12 characters twice. Write down the displayed recovery key, then re-enter it when prompted (pressing `Ctrl+C` cancels without creating `./vault/vault.json`).

2. **Create a sample file and encrypt it**
   ```bash
   node dist/src/cli/index.js encrypt ./example.txt
   ```
   Save the printed 32-character `File ID`. Notice `./vault/files/` contains only `<fileId>.enc` and `<fileId>.meta.json` — no original filename.

3. **Inspect what is stored (without a password)**
   ```bash
   node dist/src/cli/index.js inspect <fileId>
   ```
   Verify you see format version `1`, `4.00 MiB` chunk size, public nonces, chunk count, and zero secrets.

4. **List stored files**
   ```bash
   node dist/src/cli/index.js list
   ```
   Your decrypted filename appears alongside its random `fileId`.

5. **Decrypt to a separate folder and compare hashes**
   ```bash
   node dist/src/cli/index.js decrypt <fileId> --out ./restored
   ```
   On PowerShell, compare SHA-256 hashes:
   ```powershell
   Get-FileHash ./example.txt -Algorithm SHA256
   Get-FileHash ./restored/example.txt -Algorithm SHA256
   ```
   Try running the same `decrypt` command again — it refuses to overwrite `./restored/example.txt`.

6. **Test password change**
   ```bash
   node dist/src/cli/index.js change-password
   node dist/src/cli/index.js list
   ```
   Confirm the old password fails and the new password still opens your encrypted file.

7. **Test recovery (and recovery key rotation)**
   ```bash
   node dist/src/cli/index.js recover
   ```
   Enter the original recovery key, set a new password, save and re-enter the **new rotated** recovery key, then run `list` with your new password.

8. **Run the automated test suite**
   ```bash
   npm test
   ```

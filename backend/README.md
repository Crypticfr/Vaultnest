# VaultNest Python Storage Layer (`backend/`)

Opaque, server-side storage layer, CLI, and FastAPI backend support for VaultNest. It stores, lists, verifies, retrieves, and deletes client-encrypted `.enc` and `.meta.json` pairs **without ever decrypting anything or receiving passwords, keys, or plaintext**.

The core storage and SQLite metadata functions live in `vaultnest_storage/` (standard library only). The FastAPI auth and HTTP layer lives in `vaultnest_api/` — see [docs/API.md](docs/API.md). There is no web UI yet.

---

## Requirements

- **Minimum Python version:** **Python 3.11+** (standard library only — zero third-party packages).
- Tested on Linux. Uses POSIX atomic hard links (`os.link`), `fcntl.flock`, directory `fsync`, and built-in `sqlite3` (`vaultnest.db`, mode `0600`, WAL + `FULL` sync).

## Setup

No installation or virtual environment is required. Run commands from `backend/`:

```bash
cd backend
python3 -m vaultnest_storage --help
```

All commands default to `./storage` (i.e. `backend/storage/`, which is ignored by git). Pass `--storage-dir <dir>` to use a different location.

## Commands

| Command | Description |
| --- | --- |
| `python3 -m vaultnest_storage add <enc-file> <meta-file> --owner <user-id> [--storage-dir <dir>]` | Validate non-secret headers, copy `.enc` (1 MiB streaming buffer + inline SHA-256) and verbatim `.meta.json`, enforce owner quota inside a short `BEGIN IMMEDIATE` transaction, and commit the SQLite row last. Never overwrites existing or incomplete entries. |
| `python3 -m vaultnest_storage list [--storage-dir <dir>]` | Show `fileId`, stored `.enc` byte size, and upload timestamp for all valid committed entries in `vaultnest.db`. Skips invalid rows, prints each on `stderr`, and exits non-zero if any were skipped. |
| `python3 -m vaultnest_storage get <file-id> --out <dir> [--storage-dir <dir>]` | Verify `.meta.json` and `.enc` sizes and SHA-256 digests, then atomically publish both into `<dir>`. Never overwrites existing output files and leaves no partial output on failure. |
| `python3 -m vaultnest_storage delete <file-id> [--storage-dir <dir>]` | Remove the SQLite row, `.meta.json`, and `.enc`. Also cleans up leftover incomplete files that have no DB row. |
| `python3 -m vaultnest_storage migrate [--owner <user-id>] [--storage-dir <dir>]` | Initialize `vaultnest.db` or migrate a pre-versioned v1 DB to schema v2 (`PRAGMA user_version = 2`). Non-empty v1 DBs require explicit `--owner <user-id>`. |
| `python3 -m vaultnest_storage import-legacy --owner <user-id> [--storage-dir <dir>]` | Verify and import legacy `records/*.server.json` entries into SQLite for `--owner`, enforcing quota atomically. Preserves original `.server.json` files. |

## Examples

### Store a client-encrypted file pair

```bash
python3 -m vaultnest_storage add \
  ../vault/files/<file-id>.enc \
  ../vault/files/<file-id>.meta.json \
  --owner <user-id>
```

### List stored files

```bash
python3 -m vaultnest_storage list
```

### Retrieve and verify a file pair

```bash
python3 -m vaultnest_storage get <file-id> --out ./retrieved
```

### Delete a stored file (or clean up an incomplete entry)

```bash
python3 -m vaultnest_storage delete <file-id>
```

### Using a custom storage directory

```bash
python3 -m vaultnest_storage list --storage-dir /path/to/storage
```

## Programmatic Reuse (for Future FastAPI)

The storage module does not install signal handlers (so Uvicorn can manage signals itself) and exposes plain functions returning frozen dataclasses:

```python
from vaultnest_storage import add_file, delete_file, get_file, list_files, scan_files, StorageError

record = add_file("path/to/id.enc", "path/to/id.meta.json", storage_dir="storage", owner_id="<user-id>")
records = list_files(storage_dir="storage")        # skips invalid/corrupt records
records, errors = scan_files(storage_dir="storage") # also returns skipped RecordError items
result = get_file(record.file_id, "out_dir", storage_dir="storage")
deleted = delete_file(record.file_id, storage_dir="storage")
```

For full design details, folder layout, server record format, and failure handling, see [docs/STORAGE.md](docs/STORAGE.md).

---

## Verifying That a Retrieved File Still Decrypts With the TypeScript CLI

The TypeScript CLI (`dist/src/cli/index.js`) always reads from `./vault` relative to the current working directory. To confirm end-to-end compatibility without touching your original `./vault/files/` pair:

1. From the repo root, initialize a vault and encrypt a sample file (if you have not already done so):

   ```bash
   npm run build
   node dist/src/cli/index.js init
   node dist/src/cli/index.js encrypt ./example.txt
   # Note the printed 32-char lowercase hex <file-id>
   ```

2. Add the encrypted pair to the Python storage layer:

   ```bash
   python3 -m vaultnest_storage add \
     ../vault/files/<file-id>.enc \
     ../vault/files/<file-id>.meta.json \
     --storage-dir ./storage
   ```

   (Run from `backend/`, or adjust paths accordingly.)

3. Create a clean temporary verification directory with only your client `vault.json` (never uploaded to the server) and retrieve the pair from Python storage into its `vault/files/` directory:

   ```bash
   mkdir -p /tmp/vn-verify/vault/files /tmp/vn-verify/restored
   cp /path/to/VaultNest/vault/vault.json /tmp/vn-verify/vault/vault.json

   python3 -m vaultnest_storage get <file-id> \
     --storage-dir /path/to/VaultNest/backend/storage \
     --out /tmp/vn-verify/vault/files
   ```

4. Decrypt using the existing TypeScript CLI from `/tmp/vn-verify` and compare SHA-256 digests:

   ```bash
   cd /tmp/vn-verify
   node /path/to/VaultNest/dist/src/cli/index.js decrypt <file-id> --out ./restored

   sha256sum /path/to/VaultNest/example.txt ./restored/example.txt
   ```

   Both SHA-256 checksums should match identically.

## Running Tests & Benchmarks

From the repository root:

```bash
# Backend unit & regression tests (with ResourceWarning detection)
backend/.venv/bin/python3 -B -W error::ResourceWarning -m unittest discover -s backend/tests -v

# Real TypeScript-crypto <-> FastAPI end-to-end integration tests (after npm run build)
node --test backend/tests/integration_e2e.mjs

# Optional CPU, memory, throughput, SQLite & client-crypto benchmark
backend/.venv/bin/python3 -B backend/bench.py --max-upload-mib 100 --runs 2
```

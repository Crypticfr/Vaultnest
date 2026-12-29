# VaultNest Python Storage Design

**Scope:** Opaque server-side file storage layer (`backend/vaultnest_storage/`).  
**Minimum Python:** `3.11+` (standard library only; shared by the CLI and `backend/vaultnest_api/`).  
**Security boundary:** Never decrypts, never accepts passwords/keys/plaintext, treats wrapped keys, encrypted filenames, and chunk payloads as opaque data.

---

## 1. Folder Layout

By default, storage lives in `./storage` (configurable via `--storage-dir` or the `storage_dir` function argument). `backend/storage/` is ignored in `.gitignore`.

```text
storage/
├── .locks/
│   └── <00..ff>.lock           # Fixed 256-bucket flock files (0 bytes, never unlinked)
├── files/
│   ├── <fileId>.enc            # Exact client binary container (copied verbatim in 1 MiB chunks)
│   └── <fileId>.meta.json      # Exact client metadata JSON (copied verbatim, <= 64 KiB)
└── vaultnest.db                # SQLite metadata database (mode 0600, WAL mode, FULL sync)
    ├── vaultnest.db-wal        # Write-ahead log sidecar (mode 0600, created by SQLite)
    └── vaultnest.db-shm        # Shared-memory index sidecar (mode 0600, created by SQLite)
```

All directories are created with mode `0o700`. Active temporary files are created inside their target directory as `.<32-random-hex>.tmp` with mode `0o600` (`O_CREAT | O_EXCL`).

### Why server metadata is separate from `files/`
1. Client metadata (`<fileId>.meta.json`) is stored **bit-for-bit intact** — never re-serialized or augmented with server fields.
2. `list_files()` / `scan_files()` query only the `files` table in `vaultnest.db`, so uncommitted `.enc`/`.meta.json` pairs left by a crash or stale `.tmp` files never appear in listings.

*(Legacy `records/*.server.json` helpers remain in the codebase temporarily until a one-time importer migrates existing records into SQLite.)*

---

## 2. Server Record Format (`vaultnest.db`)

`PRAGMA foreign_keys = ON;` is enabled on every connection alongside `PRAGMA journal_mode=WAL;` and `PRAGMA synchronous=FULL;`.

Tables in `vaultnest_storage/schema.sql`:
- `users`: stores `user_id` (client's 32-hex `accountId`), lowercase ASCII `username`, salted Argon2id `auth_verifier` of client `authKey` (never raw `authKey` or password), public `kdf_*` params, opaque wrapped master keys, `quota_bytes`, and `index_version` (for a future encrypted, versioned file index).
- `sessions`: stores only `token_hash` (`SHA-256` of random 256-bit cookie token), `user_id` (`ON DELETE CASCADE`), `created_at`, and `expires_at`.
- `server_meta`: stores the persisted random secret used to generate deterministic fake login KDF params for unknown usernames.
- `files`:

```sql
CREATE TABLE IF NOT EXISTS files (
    file_id     TEXT PRIMARY KEY CHECK (length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*'),
    owner_id    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    stored_size INTEGER NOT NULL CHECK (stored_size > 0),
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    meta_size   INTEGER NOT NULL CHECK (meta_size > 0),
    meta_sha256 TEXT NOT NULL CHECK (length(meta_sha256) = 64 AND meta_sha256 NOT GLOB '*[^0-9a-f]*'),
    uploaded_at TEXT NOT NULL
) STRICT;
```

All `files` operations accept `owner_id` for strict per-user isolation and quota enforcement inside `file_id_lock`. When `owner_id` is set, accessing another user's file or deleting unowned incomplete leftovers raises `FILE_NOT_FOUND` (no cross-user leakage).

Database settings in `vaultnest_storage/db.py`:
- **Separated initialization (`init_db()` vs `connect()`):**
  - `init_db(storage_dir, *, legacy_owner_id=None)` runs once at startup (or via `vaultnest-storage migrate`): creates `storage_dir` (`0o700`), pre-creates `vaultnest.db` (`0o600`, `O_CREAT | O_RDWR | O_NOFOLLOW` + `fchmod`), enables `PRAGMA journal_mode=WAL;`, runs schema creation / `PRAGMA user_version` migrations (currently `SCHEMA_VERSION = 2`), and chmods `-wal`/`-shm` sidecars to `0o600`.
  - `connect(storage_dir)` opens the already-initialized DB in `mode=rw` URI mode (refusing uninitialized paths so a stray `0644` file is never created) and applies only per-connection settings (`row_factory = sqlite3.Row`, `PRAGMA foreign_keys = ON;`, `PRAGMA synchronous = FULL;`, `timeout=5.0`).
- **Schema versioning & migration:**
  - Pre-versioned v1 databases (`files` table without `owner_id`) with 0 rows upgrade automatically to v2.
  - Non-empty v1 databases refuse migration unless an explicit existing `legacy_owner_id` is passed (`migrate --owner <user-id>`), preventing silent ownership guessing or data loss.
  - Newer `user_version` values are rejected with `MigrationError`.
- `schema.sql` is cached once at import time instead of being re-read on disk.
- All fields are also re-validated in Python (`_row_to_server_record`) when read, catching corrupted or pre-CHECK databases.
- **Atomic quota enforcement:** `commit_staged_enc()` wraps duplicate re-check, owner lookup, quota check (`SUM(stored_size + meta_size)`), local `.enc`/`.meta.json` publish, and `INSERT INTO files` inside a short SQLite `BEGIN IMMEDIATE` write transaction (`db.write_transaction`), never held during network streaming. This guarantees concurrent uploads for different file IDs cannot exceed quota.

| Field | Purpose |
| --- | --- |
| `fileId` | Client's authenticated 128-bit ID (`^[0-9a-f]{32}\Z`). Never regenerated by the server. |
| `storedSize` | Exact byte length of `<fileId>.enc`. Checked alongside `sha256` on `get`. |
| `sha256` | Lowercase hex SHA-256 of `<fileId>.enc`, computed inline while streaming during `add` and verified inline during `get`. |
| `metaSize` | Exact byte length of `<fileId>.meta.json` (must be `<= 65536` bytes). |
| `metaSha256` | Lowercase hex SHA-256 of `<fileId>.meta.json`. Verified on `get` because losing or corrupting the wrapped file key makes the file permanently unrecoverable. |
| `uploadedAt` | UTC ISO-8601 timestamp recorded by the server at commit time. |

---

## 3. Validation (Without Decryption)

1. **`fileId` validation:** Every ID must match `^[0-9a-f]{32}\Z` (`\Z` rather than `$` so a trailing newline cannot slip through). Checked before constructing any filesystem path, blocking path traversal (`../`, `/`, `\`, NUL bytes) and uppercase duplicates.
2. **Metadata size cap:** `.meta.json` is opened with `O_NOFOLLOW | O_NONBLOCK`, verified to be a regular file via `fstat`, checked against `64 KiB` (`65,536` bytes), and read with `read(65537)` so a file growing during read cannot bypass the limit.
3. **Opaque metadata schema check:** Confirms UTF-8, JSON object, exact integer `version == 1` (rejecting booleans), valid `fileId`, `cipher == "xchacha20-poly1305-ietf"`, exact integer `chunkSize == 4194304`, non-empty string `createdAt`, and non-empty string `nonce`/`ciphertext` inside `encryptedFileKey` and `encryptedFilename`. The contents of wrapped keys and encrypted filenames are never decoded or decrypted.
4. **Container header check (first 25 bytes of `.enc`):** Confirms `magic == b"VNST"`, `version == 1`, 16-byte `fileId` matches `.meta.json`, and big-endian `uint32 chunkSize == 4194304`. Any other chunk size is rejected.
5. **Server record cap:** Server records are read with a `16 KiB` cap and validated strictly before use.
6. **Symlink & special-file refusal:** Opens client inputs and stored files with `O_NOFOLLOW | O_NONBLOCK` and checks `stat.S_ISREG`.

---

## 4. Atomic Publishing, Durability & Failure Handling

### No-overwrite publishing
All brand-new files (`.enc`, `.meta.json`, and `get` outputs) are written to a unique `0600` temp file in the destination directory, flushed, file-`fsync`ed, closed, and published using:

```text
os.link(tmp_path, dest_path)  ->  os.unlink(tmp_path)  ->  fsync_dir(dest_dir)
```

`os.link()` fails atomically with `EEXIST` if `dest_path` already exists, eliminating the TOCTOU race in check-then-rename. If the filesystem does not support hard links (`EXDEV`, `ENOTSUP`, `EOPNOTSUPP`, `EPERM`), the operation fails with `HARDLINK_UNSUPPORTED` rather than falling back to an overwriting `os.replace()`.

### Commit order and failure rollback on `add`
Files are published in strict order inside `file_id_lock` and a short SQLite `BEGIN IMMEDIATE` transaction:

1. Re-check duplicates, verify owner, and verify `used_bytes + stored_size + meta_size <= quota_bytes`
2. Publish `files/<fileId>.enc` (`sync_dir=False`)
3. Publish `files/<fileId>.meta.json` (`sync_dir=False`)
4. Single `fsync_dir(files/)` covering both published directory entries
5. `INSERT` into `vaultnest.db` (`files` table, `autocommit=False`) and `COMMIT` (commit point)

- Network streaming finishes completely **before** acquiring `file_id_lock` or `BEGIN IMMEDIATE`.
- Batching both directory entries into a single `fsync_dir(files/)` reduces two directory fsync calls to one inside the write transaction while keeping full POSIX durability (`PRAGMA synchronous=FULL;`).
- If any step fails before `COMMIT` (including `SystemExit` raised by CLI signal handlers or `KeyboardInterrupt`, caught via `BaseException` and re-raised), `db.write_transaction` rolls back the uncommitted DB insert and any active temp file is closed and unlinked — all while holding `file_id_lock`.
- **Three-state post-failure commit verification (`_verify_commit_state`):**
  - `CONFIRMED_COMMITTED`: The row exists in SQLite (checked on the original connection, or a fresh read connection if the original failed/closed). Published `.enc` and `.meta.json` are **preserved**.
  - `CONFIRMED_NOT_COMMITTED`: A working database lookup confirms the row does not exist. Published files created by this call are rolled back in reverse order with directory `fsync`.
  - `UNKNOWN`: Neither the original nor a fresh connection can verify commit state (e.g., DB outage after publish). Published files are **preserved**, a `CRITICAL` log entry records only non-secret identifiers (`file_id`, `owner_id`, exception type), and the original exception is re-raised. Recoverable leftover files are always preferred over irreversible data loss.
- **Manual recovery for an `UNKNOWN` outcome:** Once SQLite is healthy again, check `GET /files` (or `vaultnest-storage list`) for `<fileId>`. If the record exists, the file is intact and no action is needed. If no record exists, remove the leftover files with admin `vaultnest-storage delete <fileId>` and ask the client to re-upload.
- Lock timeout (`database is locked` / `busy`) raises `StorageError("DB_BUSY")` (`503 Service Unavailable` in the API) without leaving temp or published files.
- **Why keep `BEGIN IMMEDIATE` across local publish + insert:** Splitting them would risk orphan committed rows visible to `list_files()` or require a two-phase `pending` DB state and crash reaper. On the development SSD, 4 concurrent users committing simultaneously measured `5.78 ms` median vs `5.73 ms` sequential — negligible contention compared to the simplicity and safety gained.
- Lock ordering invariant: always `file_id_lock` first, then SQLite write lock (`BEGIN IMMEDIATE`), preventing lock-order deadlocks.
- Because the SQLite row is committed last, an interrupted or failed `add` never appears in `list`.
- `list_files()` / `scan_files()` query only the `files` table in `vaultnest.db` (preserving SQL `ORDER BY uploaded_at, file_id` without re-sorting in Python), skip invalid rows (e.g., from a corrupted or pre-CHECK database) so one bad row cannot break the whole listing, and return valid records. `scan_files()` returns `(records, errors)` so callers such as the CLI can report each skipped entry on `stderr` and exit non-zero.

### Incomplete entries (leftover files without a server record)
If the process is killed with `SIGKILL` or power is lost between publishing `.enc`/`.meta.json` and committing the SQLite row, leftover files remain in `files/` without a row in `vaultnest.db`:
- `list` does **not** include them.
- `add` detects them and fails clearly with `INCOMPLETE_ENTRY` (never overwriting them), instructing you to run `delete <file-id>` first.
- `get` detects them and fails clearly with `INCOMPLETE_ENTRY`.
- `delete <file-id>` (admin mode, `owner_id=None`) removes leftover `.enc`/`.meta.json` files cleanly and reports `was_incomplete = True`. User-scoped deletes reject unowned leftovers with `FILE_NOT_FOUND`.

### Legacy `.server.json` import & DB migration
- `vaultnest-storage migrate [--owner <user-id>]`: initializes `vaultnest.db` or migrates a pre-versioned v1 DB to schema v2 (requiring explicit `--owner` if unowned rows exist).
- `vaultnest-storage import-legacy --owner <user-id>`: scans `records/*.server.json`, validates record fields, verifies `.meta.json` and `.enc` integrity (size, SHA-256, container header), checks owner quota atomically via `BEGIN IMMEDIATE`, and inserts into `files` without deleting the original `.server.json` files.

### Verified retrieval with no partial output on `get`
1. Validates `fileId`, loads and validates the row from `vaultnest.db` (`files` table).
2. Checks destination paths in `--out` do not already exist (fast-fail; race safety via `os.link()`).
3. Reads stored `.meta.json` (<= 64 KiB), verifies `metaSize`, `metaSha256` (constant-time `hmac.compare_digest`), and structural fields matching `fileId`.
4. Streams stored `.enc` to a temp file in `--out` using a reused 1 MiB buffer, computing SHA-256 and exact byte count in one pass.
5. Fails with `CORRUPTED_FILE` if size or SHA-256 mismatches (removing the temp file).
6. Stages `.meta.json` into a temp file in `--out`, then publishes `.enc` and `.meta.json` with `os.link()` + `unlink()`, followed by a single `fsync_dir(out_dir)`.
7. On any error (including `SystemExit` from CLI signal handlers or `KeyboardInterrupt`, caught via `BaseException` and re-raised), all temp files and any file published by this call are removed so `--out` contains no partial output.

### Cross-process per-file-ID locking
`commit_staged_enc()` (used by `add_file()`, `add_file_stream()`, and `POST /files`) and `delete_file()` serialise access per `fileId` using a fixed **256-bucket `fcntl.flock()` pool** (`storage/.locks/<00..ff>.lock`, keyed by the first two hex characters of `fileId`):
- Lock files are **never unlinked**, avoiding the POSIX unlink/inode race and capping disk usage at 256 zero-byte files.
- Uses `fcntl.flock()` on a fresh `fd` per operation (not `lockf()`), so it is safe across both **processes** (CLI + API) and **threads**.
- Blocks in the kernel with zero busy-waiting or polling. In FastAPI, both commit and delete run in worker threads (`asyncio.to_thread()` / normal `def` handler) so the event loop never blocks.
- The lock covers only the local duplicate re-check, commit, rollback, and delete steps — never network upload streaming.
- Each operation acquires at most one bucket lock (no deadlocks). On exception, `SystemExit`, or `SIGKILL`, closing the `fd` releases the lock automatically.
- `delete_file()` still works if `.locks/` does not exist yet (creating it only when at least one file for `fileId` is present).

### Clean deletion order on `delete`
Removes in reverse commit order: SQLite row in `vaultnest.db`, then `files/<fileId>.meta.json`, then `files/<fileId>.enc` (with `fsync_dir(files/)`), all inside `file_id_lock`. Deleting the DB row first guarantees the entry disappears from `list` immediately even if interrupted midway.

### Signal handling (library vs CLI)
- `vaultnest_storage.atomic` maintains a thread-safe registry of active temp files protected by `threading.RLock()` (so a signal handler interrupting the same thread while it already holds the lock cannot deadlock) and exposes `cleanup_active_temp_files()`, **without** installing signal handlers. This keeps the library safe to import inside FastAPI / Uvicorn (which manage signals themselves).
- `vaultnest_storage.cli` installs `SIGINT` (`130`) and `SIGTERM` (`143`) handlers that call `cleanup_active_temp_files()` and raise `SystemExit` (`add_file` and `get_file` catch `BaseException` to clean up and roll back already-published files before re-raising).
- `SIGKILL`, hard kernel crashes, and power loss cannot be intercepted in user space and may leave stale `.<random>.tmp` files behind (which contain no plaintext and are ignored by `list`).

---

## 5. Error Codes (`StorageError.code`)

| Code | Meaning |
| --- | --- |
| `INVALID_FILE_ID` | ID is not 32 lowercase hex characters. |
| `INVALID_FILE` | Path is a symlink, directory, FIFO, or non-regular file. |
| `FILE_TOO_LARGE` | `.meta.json` exceeds 64 KiB or `.server.json` exceeds 16 KiB. |
| `INVALID_JSON` | Metadata or server record is invalid UTF-8/JSON or not a JSON object. |
| `INVALID_METADATA` | Missing or invalid v1 metadata fields. |
| `INVALID_HEADER` | `.enc` header truncated, wrong magic (`VNST`), or unsupported version. |
| `INVALID_CHUNK_SIZE` | `chunkSize` in `.meta.json` or `.enc` header is not `4,194,304` bytes. |
| `FILE_ID_MISMATCH` | `.enc` header `fileId` does not match `.meta.json` `fileId` (or requested ID). |
| `FILE_NOT_FOUND` | Requested file ID or input file does not exist. |
| `DUPLICATE_FILE` | Committed entry already exists for this `fileId`. |
| `INCOMPLETE_ENTRY` | Leftover `.enc`/`.meta.json` exist without a server record. |
| `FILE_EXISTS` | Destination file already exists (refusing to overwrite). |
| `CORRUPT_RECORD` | Stored database row (or legacy `.server.json`) is malformed or inconsistent. |
| `CORRUPTED_METADATA` | Stored `.meta.json` is missing or failed size/SHA-256 verification. |
| `CORRUPTED_FILE` | Stored `.enc` is missing or failed size/SHA-256 verification. |
| `QUOTA_EXCEEDED` | Upload or legacy import would exceed the owner's `quota_bytes`. |
| `DB_BUSY` | SQLite write lock timed out (`database is locked` / `busy`). |
| `INVALID_OUTPUT_DIR` | `--out` exists and is not a directory. |
| `HARDLINK_UNSUPPORTED` | Filesystem does not support atomic `os.link()`. |
| `WRITE_FAILED` | Write call made zero progress. |
| `IO_ERROR` | Other OS I/O error. |

---

## 6. CPU & Memory Optimisation

- **Reused 1 MiB buffer:** A single `bytearray(1_048_576)` wrapped in `memoryview` is allocated per `add`/`get` and filled via `readinto()`, avoiding per-chunk allocations and extra copies.
- **Single-pass hash + copy:** `hashlib.sha256()` is updated inline with `view[:bytes_read]` while copying, so `.enc` is read only once on both `add` and `get`.
- **Single header read on `add`:** The first 25 bytes are read into the same buffer, validated, hashed, and written — never re-read from disk.
- **No busy loops or polling:** Uses blocking OS file I/O with explicit short-read/short-write loops only.
- **Batched directory `fsync`:** `get` and `delete` fsync each affected directory once per operation rather than once per file.
- **No safety checks removed:** Full SHA-256 verification (both `.enc` and `.meta.json`), strict size checks, header validation, `O_NOFOLLOW`, atomic `os.link()`, and directory `fsync` remain enabled.

---

## 7. Known Limitations

- Whole-file deletion or rollback of a complete (`enc` + `meta` + SQLite row) tuple is not detected in format v1 (same limitation as the TypeScript prototype).
- `SIGKILL` or sudden power loss may leave stale `.<random>.tmp` files or incomplete entries (`.enc`/`.meta.json` without a SQLite row). Incomplete entries are safely rejected by `add`/`get`, hidden from `list`, and removable with admin `delete <file-id>`.
- Requires a filesystem supporting POSIX hard links (`os.link`) and directory `fsync`.
- Account usage (`SUM(stored_size + meta_size)`) scans the user's rows; consider a transactional `used_bytes` counter in `users` once accounts exceed tens of thousands of files.
- `list_files()` / `GET /files` are not yet paginated.

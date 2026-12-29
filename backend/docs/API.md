# VaultNest Local Storage API (`backend/vaultnest_api/`)

Minimal FastAPI layer over `vaultnest_storage` for storing, listing, verifying, downloading, and deleting opaque client-encrypted `.enc` and `.meta.json` pairs.

**Security boundary:** The server never decrypts anything and never receives passwords, `wrapKey`, `masterKey`, recovery keys, file keys, or plaintext. SQLite stores only user auth verifiers (salted Argon2id of client `authKey`), hashed session tokens (`SHA-256`), opaque wrapped keys, and file integrity metadata. There is no web UI yet.

---

## 1. Requirements & Setup

- **Python:** `3.11+`
- **Dependencies:** pinned in [requirements.txt](../requirements.txt) (releases at least two weeks old as of 2026-12-29):
  - `fastapi==0.168.0`
  - `uvicorn==0.56.0`
  - `python-multipart==0.0.34`
  - `argon2-cffi==25.1.0`
  - `httpx==0.29.0` (used by `fastapi.testclient.TestClient` in tests)

From `backend/`:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Configuration

All settings are read from environment variables at startup:

| Variable | Default | Notes |
| --- | --- | --- |
| `VAULTNEST_STORAGE_DIR` | `storage` | Storage root directory (contains `files/`, `.locks/`, and `vaultnest.db`). |
| `VAULTNEST_MAX_UPLOAD_BYTES` | `104857600` (100 MiB) | Maximum allowed `.enc` upload size. Enforced before writing the full body to disk. |
| `VAULTNEST_PORT` | `8000` | TCP port (`1`–`65535`). |
| `VAULTNEST_ALLOW_SIGNUP` | `false` | Enables `POST /auth/register` when `true`. Keep `false` on personal servers when not adding users. |
| `VAULTNEST_SECURE_COOKIE` | `false` | Sets `Secure` on the session cookie. **Set `true` behind Caddy/HTTPS.** |
| `VAULTNEST_SESSION_TTL_SECONDS` | `604800` (7 days) | Session cookie and DB record lifetime. |
| `VAULTNEST_DEFAULT_QUOTA_BYTES` | `10737418240` (10 GiB) | Default per-user storage quota (`.enc` + `.meta.json`). |

## 3. Running the Server

From `backend/` (with `.venv` activated):

```bash
python3 -m vaultnest_api
```

With custom settings:

```bash
VAULTNEST_STORAGE_DIR=./storage \
VAULTNEST_MAX_UPLOAD_BYTES=104857600 \
VAULTNEST_PORT=8000 \
python3 -m vaultnest_api
```

The server binds only to `127.0.0.1` and does **not** install custom signal handlers (Uvicorn manages process signals).

---

## 4. Security Model (Local / Reverse-Proxy Mode)

1. **Loopback bind only:** The server always binds strictly to `127.0.0.1` (there is no host configuration option until authentication exists).
2. **Localhost `Host` header check:** Accepts only `localhost`, `127.0.0.1`, or `[::1]` (with optional valid port). Missing, duplicate, or external `Host` headers receive `400 Bad Request`.
3. **Exact same-origin protection for `POST` and `DELETE`:**
   - **No CORS** (`CORSMiddleware` is not enabled).
   - If `Origin` is present, it must match the request's **exact scheme, host, AND port** (e.g., `http://127.0.0.1:8000` rejects `http://127.0.0.1:8001`, `http://localhost:8000`, `https://127.0.0.1:8000`, `null`, malformed URLs like `http://[bad`, and external origins with `403 Forbidden`).
   - If `Origin` is absent and `Referer` is present, the same exact scheme/host/port check applies to `Referer`.
   - `Sec-Fetch-Site: cross-site` is rejected with `403 Forbidden`.
   - Non-browser clients that omit `Origin`/`Referer` (such as `curl`) are allowed.
4. **No leaked server paths:** Every `StorageError` maps to a fixed, path-free JSON message (`{"error": {"code": "...", "message": "..."}}`). Unexpected errors return a generic `500` while logging details server-side.
5. **Safe downloads:** All responses set `X-Content-Type-Options: nosniff`. Downloads validate the record and open the file **before** starting the streaming response, so missing files return a proper HTTP error status.

---

## 5. Authentication Endpoints

The server never receives passwords, `wrapKey`, or `masterKey`. Client `authKey` (32 bytes, base64) is hashed with salted Argon2id (`argon2-cffi`) before storing; session tokens are 256-bit CSPRNG strings with only `SHA-256(token)` stored in SQLite.

| Endpoint | Auth? | Description |
| --- | --- | --- |
| `POST /auth/register` | No (gated by `VAULTNEST_ALLOW_SIGNUP`) | Registers `{username, accountId, kdf, authKey, passwordWrappedMasterKey, recoveryWrappedMasterKey}`, sets `vn_session` cookie (`HttpOnly; SameSite=Strict`). Returns `403 SIGNUP_DISABLED` when closed, `409 ACCOUNT_EXISTS` on duplicates. |
| `POST /auth/login/params` | No (rate-limited) | Takes `{username}`, returns `{accountId, kdf}`. Unknown usernames receive deterministic fake params (HMAC using persisted `server_meta` secret). |
| `POST /auth/login` | No (rate-limited) | Takes `{username, authKey}`, verifies via Argon2id (with dummy verify on unknown user), sets `vn_session` cookie, returns wrapped master keys + quota + `indexVersion`. |
| `POST /auth/logout` | Optional | Deletes session row from SQLite and clears `vn_session` cookie. |
| `GET /auth/me` | Required | Returns `{accountId, username, quotaBytes, usedBytes, indexVersion}`. |

Every `/files` endpoint below requires a valid `vn_session` cookie and scopes queries strictly to `owner_id`. Requesting or deleting another user's `fileId` (or an unowned leftover) returns `404 Not Found`. At startup, `create_app()` calls `db.init_db()` once (creating `vaultnest.db`, enabling WAL + `0o600` permissions, and running migrations); quota enforcement during `POST /files` uses a short SQLite `BEGIN IMMEDIATE` transaction so concurrent uploads cannot exceed `quotaBytes`.

## 6. File Endpoints & `curl` Examples

### `POST /files` — Upload `.enc` and `.meta.json`

Accepts `multipart/form-data` with exactly two fields: `enc` and `meta`.

- Streams directly into `<storage_dir>/files/.<random>.tmp` (never spools to `/tmp`, written to disk **once**).
- Computes SHA-256 and validates the 25-byte `VNST` header in the same pass.
- Enforces `VAULTNEST_MAX_UPLOAD_BYTES` via both `Content-Length` pre-check and a live raw byte counter before writing the full body to disk.
- Requires the multipart parser's `on_end` callback before committing, rejecting truncated bodies with `400 INVALID_MULTIPART`.
- Caps `meta` at `64 KiB`.
- Removes the temp file on any error, limit violation, or client disconnect.
- Acquires the storage layer's per-file-ID bucket lock only during commit (never during network upload) so a concurrent `DELETE` cannot interleave.

```bash
curl -i -X POST http://127.0.0.1:8000/files \
  -F "enc=@/path/to/<file-id>.enc" \
  -F "meta=@/path/to/<file-id>.meta.json"
```

Response (`201 Created`):

```json
{
  "fileId": "0123456789abcdef0123456789abcdef",
  "storedSize": 4194374,
  "sha256": "<64 lowercase hex chars>",
  "metaSize": 392,
  "metaSha256": "<64 lowercase hex chars>",
  "uploadedAt": "2026-12-25T08:20:00.123456Z"
}
```

### `GET /files` — List stored files

Calls `scan_files()`, logs any skipped invalid/corrupt records server-side, and returns valid entries only:

```bash
curl -s http://127.0.0.1:8000/files
```

Response (`200 OK`):

```json
{
  "files": [
    {
      "fileId": "0123456789abcdef0123456789abcdef",
      "storedSize": 4194374,
      "sha256": "<64 lowercase hex chars>",
      "metaSize": 392,
      "metaSha256": "<64 lowercase hex chars>",
      "uploadedAt": "2026-12-25T08:20:00.123456Z"
    }
  ]
}
```

### `GET /files/{id}` — Download verified `.enc`

Validates the record and opens `.enc` **before** sending response headers. Streams chunks using a reused 1 MiB buffer while computing SHA-256 and checking `storedSize` in one pass, **holding back the final chunk** until the check passes. If verification fails, the generator raises before sending the final chunk so the response aborts short of `Content-Length`.

```bash
curl -fL http://127.0.0.1:8000/files/<file-id> -o <file-id>.enc
```

### `GET /files/{id}/meta` — Download verified `.meta.json`

Verifies `metaSize`, `metaSha256`, and opaque v1 schema before returning the exact stored `.meta.json` bytes:

```bash
curl -fL http://127.0.0.1:8000/files/<file-id>/meta -o <file-id>.meta.json
```

### `DELETE /files/{id}` — Delete stored or incomplete entry

Deletes the SQLite record in `vaultnest.db`, `.meta.json`, and `.enc` (including leftover incomplete entries with no DB row):

```bash
curl -i -X DELETE http://127.0.0.1:8000/files/<file-id>
```

Response (`200 OK`):

```json
{
  "fileId": "0123456789abcdef0123456789abcdef",
  "removedRecord": true,
  "removedMeta": true,
  "removedEnc": true,
  "wasIncomplete": false
}
```

---

## 6. Error Mapping

| `StorageError.code` | HTTP Status |
| --- | --- |
| `INVALID_FILE_ID`, `INVALID_FILE`, `INVALID_JSON`, `INVALID_METADATA`, `INVALID_HEADER`, `INVALID_CHUNK_SIZE`, `FILE_ID_MISMATCH`, `INVALID_OUTPUT_DIR` | `400 Bad Request` |
| `FILE_NOT_FOUND` | `404 Not Found` |
| `DUPLICATE_FILE`, `INCOMPLETE_ENTRY`, `FILE_EXISTS` | `409 Conflict` |
| `FILE_TOO_LARGE` | `413 Payload Too Large` |
| `QUOTA_EXCEEDED` | `507 Insufficient Storage` |
| `DB_BUSY` | `503 Service Unavailable` |
| `CORRUPT_RECORD`, `CORRUPTED_METADATA`, `CORRUPTED_FILE`, `HARDLINK_UNSUPPORTED`, `WRITE_FAILED`, `IO_ERROR` | `500 Internal Server Error` |

API-level errors:

- `INVALID_HOST`, `INVALID_SCHEME`, `INVALID_REQUEST`, `INVALID_MULTIPART`, `INVALID_USERNAME`, `INVALID_AUTH_PAYLOAD`, `INVALID_KDF_PARAMS`, `INVALID_JSON` → `400`
- `AUTH_REQUIRED`, `INVALID_CREDENTIALS` → `401`
- `CROSS_ORIGIN_FORBIDDEN`, `SIGNUP_DISABLED` → `403`
- `ACCOUNT_EXISTS` → `409`
- `PAYLOAD_TOO_LARGE` → `413`
- `RATE_LIMITED` → `429`
- `INTERNAL_ERROR` → `500`

---

## 7. CPU & Memory Optimisation

- **Single-write streaming upload:** `upload.py` uses `python-multipart`'s streaming `MultipartParser` directly into `<storage_dir>/files/.<random>.tmp` (no `/tmp` spooling, no second copy), coalescing network chunks into a `1 MiB` flush buffer to reduce `asyncio.to_thread()` hops.
- **Single-pass download hashing:** `iter_verified_enc_chunks()` uses one reused `1 MiB` `bytearray`/`memoryview` buffer, hashes inline, aborts immediately if a file exceeds `storedSize`, and holds back only the single final chunk until SHA-256 passes.
- **Pure ASGI security middleware:** Avoids `BaseHTTPMiddleware` stream wrapping overhead on uploads and downloads.
- **Normal `def` handlers:** `GET /files`, `GET /files/{id}`, `GET /files/{id}/meta`, and `DELETE /files/{id}` run in FastAPI's threadpool. `POST /files` is `async def` solely to iterate `request.stream()`, offloading all blocking disk calls via `asyncio.to_thread()`.
- **Bounded Argon2id concurrency:** `create_app()` guards `register_user` and `login_user` with `asyncio.Semaphore(max_concurrent_auth)` (default `2`, ~`128 MiB` peak Argon2id RAM per worker process) so bursts cannot starve worker threads or exhaust RAM on low-end hardware. Waiting requests stay on the event loop without occupying worker threads. Because `asyncio.to_thread()` cannot stop a running thread on client cancellation, the semaphore slot is released inside the worker thread's `finally` block (via `loop.call_soon_threadsafe`) only after Argon2id actually finishes. Note: running multiple Uvicorn workers gives each worker process its own independent limit (`workers × max_concurrent_auth`). `login_user()` also closes SQLite before running Argon2id verification.
- **No blocking DB calls in async callbacks:** `upload.py` defers the fast-fail duplicate check after parsing `meta` to `asyncio.to_thread()`.
- **No busy loops, no polling, no removed safety checks.**

---

## 8. End-to-End Check: Upload, Download, and Decrypt With the TypeScript CLI

1. **Build the TS CLI and encrypt a sample file (repo root):**

   ```bash
   npm run build
   node dist/src/cli/index.js init
   node dist/src/cli/index.js encrypt ./example.txt
   # Note the printed 32-char lowercase hex <file-id>
   ```

2. **Start the API (from `backend/`):**

   ```bash
   source .venv/bin/activate
   python3 -m vaultnest_api
   ```

3. **Upload the encrypted pair:**

   ```bash
   curl -f -X POST http://127.0.0.1:8000/files \
     -F "enc=@/path/to/VaultNest/vault/files/<file-id>.enc" \
     -F "meta=@/path/to/VaultNest/vault/files/<file-id>.meta.json"
   ```

4. **Download into a clean verification vault (keeping only your local `vault.json`):**

   ```bash
   mkdir -p /tmp/vn-api-verify/vault/files /tmp/vn-api-verify/restored
   cp /path/to/VaultNest/vault/vault.json /tmp/vn-api-verify/vault/vault.json

   curl -f http://127.0.0.1:8000/files/<file-id> \
     -o /tmp/vn-api-verify/vault/files/<file-id>.enc
   curl -f http://127.0.0.1:8000/files/<file-id>/meta \
     -o /tmp/vn-api-verify/vault/files/<file-id>.meta.json
   ```

5. **Decrypt with the TypeScript CLI and verify identical SHA-256:**

   ```bash
   cd /tmp/vn-api-verify
   node /path/to/VaultNest/dist/src/cli/index.js decrypt <file-id> --out ./restored
   sha256sum /path/to/VaultNest/example.txt ./restored/example.txt
   ```

   Both SHA-256 checksums should match identically.

---

## 9. Running Tests & Benchmarks

From the repository root (with `backend/.venv` installed):

```bash
# Unit & regression tests with ResourceWarning detection
backend/.venv/bin/python3 -B -W error::ResourceWarning -m unittest discover -s backend/tests -v

# Real TypeScript-crypto <-> FastAPI end-to-end integration tests
npm run build
node --test backend/tests/integration_e2e.mjs

# Optional CPU, memory, latency & contention benchmark
backend/.venv/bin/python3 -B backend/bench.py --max-upload-mib 100 --runs 2
```

> **Note:** The software has not undergone an independent security audit and is not claimed production-ready. Always place behind HTTPS (e.g., Caddy or Tailscale) and set `VAULTNEST_SECURE_COOKIE=true` outside localhost.

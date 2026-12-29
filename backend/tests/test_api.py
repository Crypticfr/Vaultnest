"""unittest suite for the VaultNest FastAPI auth & storage layer.

Run from backend/ with the virtualenv activated:
    python3 -B -W error::ResourceWarning -m unittest tests/test_api.py -v
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import struct
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from vaultnest_api import ApiSettings, create_app  # noqa: E402
from vaultnest_api.auth import SESSION_COOKIE_NAME, hash_session_token  # noqa: E402
from vaultnest_api.upload import MULTIPART_OVERHEAD_BYTES, handle_streaming_upload  # noqa: E402
from vaultnest_storage import (  # noqa: E402
    CHUNK_SIZE,
    CIPHER_NAME,
    FORMAT_VERSION,
    MAX_META_BYTES,
    db,
    get_storage_paths,
)


def make_enc(file_id: str, payload: bytes = b"opaque-ciphertext") -> bytes:
    header = (
        b"VNST"
        + bytes([FORMAT_VERSION])
        + bytes.fromhex(file_id)
        + struct.pack(">I", CHUNK_SIZE)
    )
    return header + payload


def make_meta(file_id: str, *, extra_padding: int = 0) -> bytes:
    obj = {
        "version": FORMAT_VERSION,
        "fileId": file_id,
        "cipher": CIPHER_NAME,
        "chunkSize": CHUNK_SIZE,
        "createdAt": "2026-12-25T08:00:00.000Z",
        "encryptedFileKey": {
            "nonce": base64.b64encode(b"k" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"c" * 48).decode("ascii"),
        },
        "encryptedFilename": {
            "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"f" * 80).decode("ascii"),
        },
    }
    raw = json.dumps(obj, separators=(" , ", " : ")).encode("utf-8")
    return raw + (b" " * extra_padding)


def make_register_payload(
    username: str = "alice",
    *,
    account_id: str | None = None,
    auth_key: bytes | None = None,
    opslimit: int = 2,
    memlimit: int = 67108864,
) -> tuple[dict[str, object], str, str]:
    aid = account_id or secrets.token_hex(16)
    ak_bytes = auth_key if auth_key is not None else secrets.token_bytes(32)
    ak_b64 = base64.b64encode(ak_bytes).decode("ascii")
    wrapped = {
        "nonce": base64.b64encode(b"w" * 24).decode("ascii"),
        "ciphertext": base64.b64encode(b"m" * 48).decode("ascii"),
    }
    return (
        {
            "username": username,
            "accountId": aid,
            "kdf": {
                "algorithm": "argon2id13",
                "opslimit": opslimit,
                "memlimit": memlimit,
                "salt": base64.b64encode(secrets.token_bytes(16)).decode("ascii"),
            },
            "authKey": ak_b64,
            "passwordWrappedMasterKey": wrapped,
            "recoveryWrappedMasterKey": wrapped,
        },
        aid,
        ak_b64,
    )


def build_multipart_body(
    parts: list[tuple[str, str, bytes]],
    boundary: str = "vaultnest-test-boundary",
) -> tuple[bytes, str]:
    """Build a raw multipart/form-data body in explicit part order."""
    chunks: list[bytes] = []
    for field_name, filename, data in parts:
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n".encode("ascii")
        )
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class VaultNestApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.storage_dir = self.root / "storage"
        self.max_upload_bytes = 2 * 1024 * 1024  # 2 MiB for fast limit testing
        self.settings = ApiSettings(
            storage_dir=self.storage_dir,
            max_upload_bytes=self.max_upload_bytes,
            port=8000,
            allow_signup=True,
            default_quota_bytes=10 * 1024 * 1024,
            login_rate_limit=5,
            ip_rate_limit=100,
        )
        self.app = create_app(self.settings)
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8000")
        payload, self.user_id, self.auth_key_b64 = make_register_payload("alice")
        reg = self.client.post("/auth/register", json=payload)
        self.assertEqual(reg.status_code, 201, reg.text)
        self.session_token = reg.cookies.get(SESSION_COOKIE_NAME)
        self.assertTrue(self.session_token)

    def tearDown(self) -> None:
        self.client.close()
        self._tmp.cleanup()

    def _assert_no_tmp_files(self) -> None:
        paths = get_storage_paths(self.storage_dir)
        for directory in (paths.files_dir, paths.records_dir):
            if directory.exists():
                tmps = [p for p in directory.iterdir() if p.name.endswith(".tmp")]
                self.assertEqual(tmps, [], f"Leftover temp files in {directory}: {tmps}")

    def _assert_no_server_path(self, text: str) -> None:
        self.assertNotIn(str(self.root), text)
        self.assertNotIn(str(self.storage_dir), text)

    def _upload(
        self,
        file_id: str | None = None,
        *,
        enc_bytes: bytes | None = None,
        meta_bytes: bytes | None = None,
        headers: dict[str, str] | None = None,
        meta_first: bool = False,
        client: TestClient | None = None,
    ) -> tuple[str, bytes, bytes, object]:
        fid = file_id or secrets.token_hex(16)
        eb = enc_bytes if enc_bytes is not None else make_enc(fid)
        mb = meta_bytes if meta_bytes is not None else make_meta(fid)
        parts = [
            ("enc", f"{fid}.enc", eb),
            ("meta", f"{fid}.meta.json", mb),
        ]
        if meta_first:
            parts.reverse()
        body, content_type = build_multipart_body(parts)
        req_headers = {"Content-Type": content_type}
        if headers:
            req_headers.update(headers)
        target = client or self.client
        resp = target.post("/files", content=body, headers=req_headers)
        return fid, eb, mb, resp

    # --- Auth, sessions, rate limiting & isolation ---

    def test_auth_required_on_all_file_routes_and_me(self) -> None:
        anon = TestClient(self.app, base_url="http://127.0.0.1:8000")
        try:
            fid = secrets.token_hex(16)
            self.assertEqual(anon.get("/auth/me").status_code, 401)
            self.assertEqual(anon.get("/files").status_code, 401)
            self.assertEqual(anon.get(f"/files/{fid}").status_code, 401)
            self.assertEqual(anon.get(f"/files/{fid}/meta").status_code, 401)
            self.assertEqual(anon.delete(f"/files/{fid}").status_code, 401)
            _, _, _, up = self._upload(fid, client=anon)
            self.assertEqual(up.status_code, 401)
        finally:
            anon.close()

    def test_signup_disabled_by_default(self) -> None:
        closed_app = create_app(ApiSettings(storage_dir=self.root / "closed"))
        closed = TestClient(closed_app, base_url="http://127.0.0.1:8000")
        try:
            payload, _, _ = make_register_payload("blockeduser")
            resp = closed.post("/auth/register", json=payload)
            self.assertEqual(resp.status_code, 403)
            self.assertEqual(resp.json()["error"]["code"], "SIGNUP_DISABLED")
        finally:
            closed.close()

    def test_register_logout_login_cookie_and_no_raw_secrets_stored(self) -> None:
        # Raw authKey and raw session token must NEVER appear in vaultnest.db.
        raw_db = (self.storage_dir / "vaultnest.db").read_bytes()
        assert self.session_token is not None
        self.assertNotIn(self.auth_key_b64.encode(), raw_db)
        self.assertNotIn(base64.b64decode(self.auth_key_b64), raw_db)
        self.assertNotIn(self.session_token.encode(), raw_db)

        me = self.client.get("/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["accountId"], self.user_id)

        # Duplicate username / accountId -> 409
        dup_payload, _, _ = make_register_payload("alice")
        self.assertEqual(self.client.post("/auth/register", json=dup_payload).status_code, 409)

        # KDF downgrade rejected -> 400
        bad_kdf, _, _ = make_register_payload("lowkdf", opslimit=1)
        self.assertEqual(self.client.post("/auth/register", json=bad_kdf).status_code, 400)

        # Logout revokes session
        self.assertEqual(self.client.post("/auth/logout").status_code, 200)
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

        # 2-step login succeeds and sets HttpOnly + SameSite=strict cookie
        params = self.client.post("/auth/login/params", json={"username": "ALICE"})
        self.assertEqual(params.status_code, 200)
        self.assertEqual(params.json()["accountId"], self.user_id)

        login = self.client.post(
            "/auth/login",
            json={"username": "alice", "authKey": self.auth_key_b64},
        )
        self.assertEqual(login.status_code, 200)
        set_cookie = login.headers.get("set-cookie", "").lower()
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=strict", set_cookie)
        self.assertEqual(self.client.get("/auth/me").status_code, 200)

        # Unknown user gets deterministic fake params and 401 on login
        fake1 = self.client.post("/auth/login/params", json={"username": "nobody"})
        fake2 = self.client.post("/auth/login/params", json={"username": "nobody"})
        self.assertEqual(fake1.status_code, 200)
        self.assertEqual(fake1.json(), fake2.json())
        bad_login = self.client.post(
            "/auth/login",
            json={"username": "nobody", "authKey": base64.b64encode(b"x" * 32).decode()},
        )
        self.assertEqual(bad_login.status_code, 401)

        # Wrong authKey for real user -> 401
        wrong_pw = self.client.post(
            "/auth/login",
            json={"username": "alice", "authKey": base64.b64encode(b"y" * 32).decode()},
        )
        self.assertEqual(wrong_pw.status_code, 401)

    def test_cross_user_isolation_and_quota(self) -> None:
        fid, enc_bytes, meta_bytes, resp = self._upload()
        self.assertEqual(resp.status_code, 201)

        bob = TestClient(self.app, base_url="http://127.0.0.1:8000")
        try:
            bob_payload, bob_id, _ = make_register_payload("bob")
            self.assertEqual(bob.post("/auth/register", json=bob_payload).status_code, 201)

            # Bob cannot see, download, or delete Alice's file (gets 404, never 403).
            self.assertEqual(bob.get("/files").json()["files"], [])
            self.assertEqual(bob.get(f"/files/{fid}").status_code, 404)
            self.assertEqual(bob.get(f"/files/{fid}/meta").status_code, 404)
            self.assertEqual(bob.delete(f"/files/{fid}").status_code, 404)

            # Shrink Bob's quota and confirm oversized upload fails with 507 and no temp files.
            with closing(db.connect(self.storage_dir)) as conn:
                with conn:
                    conn.execute("UPDATE users SET quota_bytes = 200 WHERE user_id = ?", (bob_id,))
            _, _, _, q_resp = self._upload(client=bob)
            self.assertEqual(q_resp.status_code, 507)
            self.assertEqual(q_resp.json()["error"]["code"], "QUOTA_EXCEEDED")
            self._assert_no_tmp_files()
        finally:
            bob.close()

        # Alice's file is still completely intact.
        self.assertEqual(self.client.get(f"/files/{fid}").content, enc_bytes)
        self.assertEqual(self.client.get(f"/files/{fid}/meta").content, meta_bytes)

    def test_concurrent_api_uploads_respect_quota(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        racer = TestClient(self.app, base_url="http://127.0.0.1:8000")
        try:
            racer_payload, racer_id, _ = make_register_payload("racer")
            self.assertEqual(racer.post("/auth/register", json=racer_payload).status_code, 201)
            racer_cookie = racer.cookies.get(SESSION_COOKIE_NAME)
            assert racer_cookie is not None

            with closing(db.connect(self.storage_dir)) as conn:
                with conn:
                    conn.execute(
                        "UPDATE users SET quota_bytes = 1500 WHERE user_id = ?",
                        (racer_id,),
                    )

            id1 = "00" + secrets.token_hex(15)
            id2 = "ff" + secrets.token_hex(15)
            meta1 = make_meta(id1)
            meta2 = make_meta(id2)
            payload_bytes = b"q" * (1069 - len(meta1) - 25)
            enc1 = make_enc(id1, payload=payload_bytes)
            enc2 = make_enc(id2, payload=payload_bytes)

            def _post_one(fid: str, enc_b: bytes, meta_b: bytes) -> int:
                with TestClient(self.app, base_url="http://127.0.0.1:8000") as c:
                    c.cookies.set(SESSION_COOKIE_NAME, racer_cookie)
                    body, ct = build_multipart_body(
                        [("enc", f"{fid}.enc", enc_b), ("meta", f"{fid}.meta.json", meta_b)]
                    )
                    resp = c.post("/files", content=body, headers={"Content-Type": ct})
                    return resp.status_code

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_post_one, id1, enc1, meta1)
                f2 = pool.submit(_post_one, id2, enc2, meta2)
                statuses = sorted([f1.result(timeout=10), f2.result(timeout=10)])

            self.assertEqual(statuses, [201, 507])
            with closing(db.connect(self.storage_dir)) as conn:
                self.assertEqual(db.get_user_used_bytes(conn, racer_id), 1069)
        finally:
            racer.close()

    def test_login_rate_limiting_and_expired_session(self) -> None:
        rl_app = create_app(
            ApiSettings(
                storage_dir=self.root / "rl_storage",
                allow_signup=True,
                login_rate_limit=2,
                ip_rate_limit=20,
            )
        )
        rl_client = TestClient(rl_app, base_url="http://127.0.0.1:8000")
        try:
            payload, _, ak_b64 = make_register_payload("carol")
            self.assertEqual(rl_client.post("/auth/register", json=payload).status_code, 201)

            wrong = base64.b64encode(b"z" * 32).decode()
            self.assertEqual(
                rl_client.post("/auth/login", json={"username": "carol", "authKey": wrong}).status_code,
                401,
            )
            self.assertEqual(
                rl_client.post("/auth/login", json={"username": "carol", "authKey": wrong}).status_code,
                401,
            )
            limited = rl_client.post("/auth/login", json={"username": "carol", "authKey": ak_b64})
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.json()["error"]["code"], "RATE_LIMITED")
        finally:
            rl_client.close()

        # Expired session rejected with 401.
        assert self.session_token is not None
        with closing(db.connect(self.storage_dir)) as conn:
            with conn:
                conn.execute(
                    "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z' WHERE token_hash = ?",
                    (hash_session_token(self.session_token),),
                )
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

    # --- Full CRUD round trips ---

    def test_upload_list_download_delete_round_trip(self) -> None:
        for meta_first in (False, True):
            with self.subTest(meta_first=meta_first):
                payload = os.urandom(128 * 1024)
                fid, enc_bytes, meta_bytes, resp = self._upload(
                    enc_bytes=make_enc(secrets.token_hex(16), payload=payload),
                    meta_first=meta_first,
                )
                # Mismatched fileId must fail with 400 and leave no temp files.
                self.assertEqual(resp.status_code, 400)
                self._assert_no_tmp_files()

                fid = secrets.token_hex(16)
                enc_bytes = make_enc(fid, payload=payload)
                meta_bytes = make_meta(fid)
                fid, enc_bytes, meta_bytes, resp = self._upload(
                    fid,
                    enc_bytes=enc_bytes,
                    meta_bytes=meta_bytes,
                    meta_first=meta_first,
                )
                self.assertEqual(resp.status_code, 201, resp.text)
                self.assertNotIn("access-control-allow-origin", resp.headers)
                rec = resp.json()
                self.assertEqual(rec["fileId"], fid)
                self.assertEqual(rec["storedSize"], len(enc_bytes))
                self.assertEqual(rec["sha256"], hashlib.sha256(enc_bytes).hexdigest())
                self.assertEqual(rec["metaSha256"], hashlib.sha256(meta_bytes).hexdigest())
                self._assert_no_server_path(resp.text)

                listed = self.client.get("/files")
                self.assertEqual(listed.status_code, 200)
                self.assertIn(fid, [item["fileId"] for item in listed.json()["files"]])

                dl_enc = self.client.get(f"/files/{fid}")
                self.assertEqual(dl_enc.status_code, 200)
                self.assertEqual(dl_enc.content, enc_bytes)
                self.assertEqual(dl_enc.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(dl_enc.headers.get("content-length"), str(len(enc_bytes)))

                dl_meta = self.client.get(f"/files/{fid}/meta")
                self.assertEqual(dl_meta.status_code, 200)
                self.assertEqual(dl_meta.content, meta_bytes)
                self.assertEqual(dl_meta.headers.get("x-content-type-options"), "nosniff")

                deleted = self.client.delete(f"/files/{fid}")
                self.assertEqual(deleted.status_code, 200)
                self.assertFalse(deleted.json()["wasIncomplete"])
                self._assert_no_tmp_files()

    # --- List skips bad records and logs them ---

    def test_list_logs_bad_records_and_returns_valid_ones(self) -> None:
        # Insert an invalid row into a pre-CHECK table alongside Alice's valid upload.
        with closing(sqlite3.connect(self.storage_dir / "vaultnest.db")) as conn:
            conn.execute("DROP TABLE files")
            conn.execute(
                """
                CREATE TABLE files (
                    file_id TEXT PRIMARY KEY,
                    owner_id TEXT,
                    stored_size INTEGER,
                    sha256 TEXT,
                    meta_size INTEGER,
                    meta_sha256 TEXT,
                    uploaded_at TEXT
                )
                """
            )
            conn.execute(
                "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("junk-id", self.user_id, 100, "a" * 64, 50, "b" * 64, "2026-12-25T10:00:00Z"),
            )
            conn.commit()

        fid, _, _, resp = self._upload()
        self.assertEqual(resp.status_code, 201)

        with self.assertLogs("vaultnest_api", level="WARNING") as logs:
            listed = self.client.get("/files")

        self.assertEqual(listed.status_code, 200)
        self.assertEqual([item["fileId"] for item in listed.json()["files"]], [fid])
        self.assertTrue(any("junk-id" in entry for entry in logs.output))

    # --- Duplicates, invalid IDs, missing & incomplete entries ---

    def test_duplicate_incomplete_missing_and_invalid_ids(self) -> None:
        fid, enc_bytes, meta_bytes, resp = self._upload()
        self.assertEqual(resp.status_code, 201)

        # Duplicate upload -> 409, no path leak, no leftover temp file
        _, _, _, dup = self._upload(fid, enc_bytes=enc_bytes, meta_bytes=meta_bytes)
        self.assertEqual(dup.status_code, 409)
        self.assertEqual(dup.json()["error"]["code"], "DUPLICATE_FILE")
        self._assert_no_server_path(dup.text)
        self._assert_no_tmp_files()

        # Missing file -> 404
        missing_id = secrets.token_hex(16)
        for endpoint in (f"/files/{missing_id}", f"/files/{missing_id}/meta"):
            r = self.client.get(endpoint)
            self.assertEqual(r.status_code, 404)
            self._assert_no_server_path(r.text)
        self.assertEqual(self.client.delete(f"/files/{missing_id}").status_code, 404)

        # Invalid IDs -> 400 (or 404 when the HTTP router rejects %2F traversal before the handler)
        for bad_id in ("UPPER" + "0" * 27, "not-a-hex-id", "g" * 32, secrets.token_hex(16) + "%0A"):
            r = self.client.get(f"/files/{bad_id}")
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad_id}, got {r.status_code}")
            self._assert_no_server_path(r.text)

        traversal = self.client.get("/files/..%2F..%2Fetc%2Fpasswd")
        self.assertIn(traversal.status_code, (400, 404))
        self._assert_no_server_path(traversal.text)

        # Incomplete entry -> 409 on upload; user-scoped GET/DELETE return 404 (no leak)
        orphan_id = secrets.token_hex(16)
        paths = get_storage_paths(self.storage_dir)
        (paths.files_dir / f"{orphan_id}.enc").write_bytes(b"orphan")

        _, _, _, inc_up = self._upload(orphan_id)
        self.assertEqual(inc_up.status_code, 409)
        self.assertEqual(inc_up.json()["error"]["code"], "INCOMPLETE_ENTRY")
        self.assertEqual(self.client.get(f"/files/{orphan_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/files/{orphan_id}/meta").status_code, 404)
        self.assertEqual(self.client.delete(f"/files/{orphan_id}").status_code, 404)
        self._assert_no_tmp_files()

    # --- Corruption & pre-stream open check ---

    def test_missing_or_corrupted_enc_and_meta(self) -> None:
        fid = secrets.token_hex(16)
        enc_bytes = make_enc(fid, payload=os.urandom(1500 * 1024))  # > 1 MiB (multi-chunk)
        meta_bytes = make_meta(fid)
        _, _, _, resp = self._upload(fid, enc_bytes=enc_bytes, meta_bytes=meta_bytes)
        self.assertEqual(resp.status_code, 201)

        paths = get_storage_paths(self.storage_dir)
        stored_enc = paths.files_dir / f"{fid}.enc"
        stored_meta = paths.files_dir / f"{fid}.meta.json"

        # Corrupt .meta.json -> 500 JSON
        stored_meta.write_bytes(meta_bytes[:-1] + b" ")
        meta_resp = self.client.get(f"/files/{fid}/meta")
        self.assertEqual(meta_resp.status_code, 500)
        self.assertEqual(meta_resp.json()["error"]["code"], "CORRUPTED_METADATA")
        self._assert_no_server_path(meta_resp.text)
        stored_meta.write_bytes(meta_bytes)

        # Corrupt last byte of multi-chunk .enc -> streaming aborts without final chunk
        corrupted = bytearray(enc_bytes)
        corrupted[-1] ^= 0x01
        stored_enc.write_bytes(bytes(corrupted))
        received_bytes = 0
        with self.assertRaises(Exception):
            with self.client.stream("GET", f"/files/{fid}") as stream_resp:
                for chunk in stream_resp.iter_bytes():
                    received_bytes += len(chunk)
        self.assertLess(received_bytes, len(enc_bytes))

        # Missing committed .enc -> 500 BEFORE streaming headers start
        stored_enc.unlink()
        missing_enc = self.client.get(f"/files/{fid}")
        self.assertEqual(missing_enc.status_code, 500)
        self.assertEqual(missing_enc.json()["error"]["code"], "CORRUPTED_FILE")
        self._assert_no_server_path(missing_enc.text)

    # --- Upload size limits, truncated bodies & temp cleanup ---

    def test_upload_size_limits_and_cleanup(self) -> None:
        fid = secrets.token_hex(16)
        oversized_enc = make_enc(fid, payload=b"x" * (self.max_upload_bytes + 10))
        _, _, _, resp = self._upload(fid, enc_bytes=oversized_enc)
        self.assertEqual(resp.status_code, 413)
        self._assert_no_tmp_files()

        # Oversized metadata (> 64 KiB)
        fid2 = secrets.token_hex(16)
        base_meta = make_meta(fid2)
        too_big_meta = make_meta(fid2, extra_padding=MAX_META_BYTES - len(base_meta) + 1)
        _, _, _, meta_resp = self._upload(fid2, meta_bytes=too_big_meta)
        self.assertEqual(meta_resp.status_code, 413)
        self._assert_no_tmp_files()

        # Chunked streaming body exceeding limit with NO Content-Length header
        fid3 = secrets.token_hex(16)
        big_body, ct = build_multipart_body(
            [
                ("enc", f"{fid3}.enc", make_enc(fid3, payload=b"y" * (self.max_upload_bytes + MULTIPART_OVERHEAD_BYTES + 1024))),
                ("meta", f"{fid3}.meta.json", make_meta(fid3)),
            ]
        )

        async def _run_chunked_overflow() -> None:
            class _FakeRequest:
                headers = {"content-type": ct}

                async def stream(self):
                    step = 256 * 1024
                    for idx in range(0, len(big_body), step):
                        yield big_body[idx : idx + step]

            with self.assertRaises(Exception) as ctx:
                await handle_streaming_upload(
                    _FakeRequest(), self.storage_dir, self.max_upload_bytes, owner_id=self.user_id
                )
            self.assertEqual(getattr(ctx.exception, "status_code", None), 413)

        asyncio.run(_run_chunked_overflow())
        self._assert_no_tmp_files()

        # Check truncated multipart bodies (both part orders, missing closing boundary) are rejected
        for meta_first in (False, True):
            for cut in (4, 28):
                with self.subTest(meta_first=meta_first, cut=cut):
                    fid_trunc = secrets.token_hex(16)
                    enc_trunc = make_enc(fid_trunc)
                    meta_trunc = make_meta(fid_trunc)
                    parts = [
                        ("enc", f"{fid_trunc}.enc", enc_trunc),
                        ("meta", f"{fid_trunc}.meta.json", meta_trunc),
                    ]
                    if meta_first:
                        parts.reverse()
                    full_body, ct_trunc = build_multipart_body(parts)
                    trunc_resp = self.client.post(
                        "/files",
                        content=full_body[:-cut],
                        headers={"Content-Type": ct_trunc},
                    )
                    self.assertEqual(trunc_resp.status_code, 400)
                    self.assertEqual(trunc_resp.json()["error"]["code"], "INVALID_MULTIPART")
                    self._assert_no_tmp_files()
                    paths = get_storage_paths(self.storage_dir)
                    self.assertFalse((paths.files_dir / f"{fid_trunc}.enc").exists())
                    self.assertFalse((paths.files_dir / f"{fid_trunc}.meta.json").exists())

                    # Uploading the same file ID again with a complete body must succeed.
                    _, _, _, retry_resp = self._upload(
                        fid_trunc, enc_bytes=enc_trunc, meta_bytes=meta_trunc
                    )
                    self.assertEqual(retry_resp.status_code, 201)

    def test_upload_disconnect_cleans_up_temp_file(self) -> None:
        fid = secrets.token_hex(16)
        enc_bytes = make_enc(fid, payload=b"z" * (1200 * 1024))
        body, ct = build_multipart_body(
            [
                ("enc", f"{fid}.enc", enc_bytes),
                ("meta", f"{fid}.meta.json", make_meta(fid)),
            ]
        )

        async def _run_disconnect() -> None:
            class _DisconnectingRequest:
                headers = {"content-type": ct}

                async def stream(self):
                    yield body[: 1100 * 1024]
                    raise asyncio.CancelledError("client disconnected")

            with self.assertRaises(asyncio.CancelledError):
                await handle_streaming_upload(
                    _DisconnectingRequest(),
                    self.storage_dir,
                    self.max_upload_bytes,
                    owner_id=self.user_id,
                )

        asyncio.run(_run_disconnect())
        self._assert_no_tmp_files()

    # --- Security: Host header, exact Origin/Referer, malformed URLs ---

    def test_malformed_origin_and_referer_return_403(self) -> None:
        fid = secrets.token_hex(16)
        enc_bytes = make_enc(fid)
        meta_bytes = make_meta(fid)
        for bad_url in ("http://[bad", "https://[::1:8000", "http://127.0.0.1:notaport"):
            with self.subTest(bad_url=bad_url):
                _, _, _, up_orig = self._upload(
                    fid,
                    enc_bytes=enc_bytes,
                    meta_bytes=meta_bytes,
                    headers={"Origin": bad_url},
                )
                self.assertEqual(up_orig.status_code, 403)
                del_orig = self.client.delete(
                    f"/files/{fid}", headers={"Origin": bad_url}
                )
                self.assertEqual(del_orig.status_code, 403)

                _, _, _, up_ref = self._upload(
                    fid,
                    enc_bytes=enc_bytes,
                    meta_bytes=meta_bytes,
                    headers={"Referer": bad_url + "/page"},
                )
                self.assertEqual(up_ref.status_code, 403)
                del_ref = self.client.delete(
                    f"/files/{fid}", headers={"Referer": bad_url + "/page"}
                )
                self.assertEqual(del_ref.status_code, 403)
        self._assert_no_tmp_files()

    def test_rejects_non_localhost_host_headers(self) -> None:
        for bad_host in ("evil.example", "testserver", "127.0.0.1:99999", "evil@127.0.0.1:8000"):
            resp = self.client.get("/files", headers={"Host": bad_host})
            self.assertEqual(resp.status_code, 400, f"Expected 400 for Host={bad_host!r}")
            self.assertEqual(resp.json()["error"]["code"], "INVALID_HOST")

        for good_host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000"):
            resp = self.client.get("/files", headers={"Host": good_host})
            self.assertEqual(resp.status_code, 200, f"Expected 200 for Host={good_host!r}")

    def test_post_and_delete_require_exact_matching_origin(self) -> None:
        fid, enc_bytes, meta_bytes, _ = self._upload(
            headers={"Origin": "http://127.0.0.1:8000"}
        )
        self.assertEqual(
            self.client.delete(
                f"/files/{fid}", headers={"Origin": "http://127.0.0.1:8000"}
            ).status_code,
            200,
        )

        bad_origins = (
            "http://127.0.0.1:8001",
            "http://localhost:8000",
            "https://127.0.0.1:8000",
            "https://evil.example",
            "null",
        )
        for origin in bad_origins:
            with self.subTest(origin=origin):
                _, _, _, up_resp = self._upload(
                    fid, enc_bytes=enc_bytes, meta_bytes=meta_bytes, headers={"Origin": origin}
                )
                self.assertEqual(up_resp.status_code, 403)
                del_resp = self.client.delete(f"/files/{fid}", headers={"Origin": origin})
                self.assertEqual(del_resp.status_code, 403)

        _, _, _, ref_resp = self._upload(
            fid,
            enc_bytes=enc_bytes,
            meta_bytes=meta_bytes,
            headers={"Referer": "http://127.0.0.1:8001/page"},
        )
        self.assertEqual(ref_resp.status_code, 403)

        del_cross = self.client.delete(
            f"/files/{fid}", headers={"Sec-Fetch-Site": "cross-site"}
        )
        self.assertEqual(del_cross.status_code, 403)

        self._assert_no_tmp_files()

    def test_db_busy_maps_to_503(self) -> None:
        from unittest import mock

        with mock.patch(
            "vaultnest_api.app.handle_streaming_upload",
            side_effect=db_busy_storage_error(),
        ):
            _, _, _, resp = self._upload()
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.json()["error"]["code"], "DB_BUSY")

    def test_auth_semaphore_not_released_early_on_cancel_and_recovers(self) -> None:
        """Cancelling an auth request must hold its slot until the worker exits."""
        import threading
        from unittest import mock

        async def _run() -> None:
            s_dir = self.root / "cancel_auth_storage"
            c_app = create_app(
                ApiSettings(
                    storage_dir=s_dir,
                    allow_signup=True,
                    max_concurrent_auth=1,
                    login_rate_limit=20,
                    ip_rate_limit=20,
                )
            )
            # Extract the /auth/login endpoint callable directly so we can cancel
            # deterministically while the worker thread is paused on an Event.
            login_route = next(r.endpoint for r in c_app.routes if getattr(r, "path", None) == "/auth/login")

            worker_started = threading.Event()
            allow_worker_exit = threading.Event()
            call_count = 0

            def _slow_login(*_args: object, **_kwargs: object) -> tuple[str, dict[str, object]]:
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    worker_started.set()
                    allow_worker_exit.wait(timeout=5.0)
                    raise RuntimeError("cancelled worker finished late")
                return "tok", {"accountId": "0" * 32, "username": "alice"}

            class _FakeReq:
                client = type("C", (), {"host": "127.0.0.1"})()
                headers: dict[str, str] = {}

                async def stream(self):
                    yield b'{"username":"alice","authKey":"' + b"A" * 44 + b'"}'

            with mock.patch("vaultnest_api.app.login_user", side_effect=_slow_login):
                task1 = asyncio.create_task(login_route(_FakeReq()))
                self.assertTrue(await asyncio.to_thread(worker_started.wait, 2.0))
                # Cancel HTTP coroutine while worker thread is still running.
                task1.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task1

                # Slot MUST still be held (locked) because worker thread has not exited.
                self.assertTrue(c_app.state.auth_semaphore.locked())

                # Start second request: it must wait instead of running concurrently.
                task2 = asyncio.create_task(login_route(_FakeReq()))
                await asyncio.sleep(0.05)
                self.assertEqual(call_count, 1)

                # Now let worker 1 finish -> slot releases -> request 2 succeeds.
                allow_worker_exit.set()
                resp2 = await asyncio.wait_for(task2, timeout=5.0)
                self.assertEqual(resp2.status_code, 200)
                self.assertEqual(call_count, 2)
                self.assertFalse(c_app.state.auth_semaphore.locked())

        asyncio.run(_run())

    def test_auth_semaphore_released_when_cancelled_while_queued(self) -> None:
        """Cancelling a queued auth worker before it starts must not leak the slot."""
        import concurrent.futures
        import threading
        from unittest import mock

        async def _run() -> None:
            loop = asyncio.get_running_loop()
            tiny_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            loop.set_default_executor(tiny_pool)
            s_dir = self.root / "queued_cancel_storage"
            c_app = create_app(
                ApiSettings(
                    storage_dir=s_dir,
                    allow_signup=True,
                    max_concurrent_auth=1,
                    login_rate_limit=20,
                    ip_rate_limit=20,
                )
            )
            login_route = next(
                r.endpoint for r in c_app.routes if getattr(r, "path", None) == "/auth/login"
            )

            blocker_started = threading.Event()
            release_blocker = threading.Event()
            worker_calls: list[str] = []

            def _blocker() -> None:
                blocker_started.set()
                release_blocker.wait(timeout=5.0)

            def _tracked_login(*_args: object, **_kwargs: object) -> tuple[str, dict[str, object]]:
                worker_calls.append("ran")
                return "tok", {"accountId": "0" * 32, "username": "alice"}

            class _FakeReq:
                client = type("C", (), {"host": "127.0.0.1"})()
                headers: dict[str, str] = {}

                async def stream(self):
                    yield b'{"username":"alice","authKey":"' + b"A" * 44 + b'"}'

            blocker_fut = loop.run_in_executor(None, _blocker)
            self.assertTrue(blocker_started.wait(timeout=2.0))

            try:
                with mock.patch("vaultnest_api.app.login_user", side_effect=_tracked_login):
                    # Task 1 acquires the semaphore and queues behind _blocker.
                    task1 = asyncio.create_task(login_route(_FakeReq()))
                    await asyncio.sleep(0.05)
                    self.assertTrue(c_app.state.auth_semaphore.locked())
                    self.assertEqual(worker_calls, [])

                    # Cancel while still queued (worker has NOT started).
                    task1.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task1

                    # Slot MUST be released immediately even while pool is still blocked.
                    self.assertFalse(c_app.state.auth_semaphore.locked())
                    self.assertEqual(c_app.state.auth_semaphore._value, 1)

                    # Unblock pool: cancelled task 1 must skip login_user cleanly.
                    release_blocker.set()
                    await blocker_fut
                    await asyncio.sleep(0.05)
                    self.assertEqual(worker_calls, [])
                    self.assertFalse(c_app.state.auth_semaphore.locked())
                    self.assertEqual(c_app.state.auth_semaphore._value, 1)

                    # Subsequent login succeeds and releases slot cleanly.
                    resp2 = await asyncio.wait_for(login_route(_FakeReq()), timeout=5.0)
                    self.assertEqual(resp2.status_code, 200)
                    self.assertEqual(worker_calls, ["ran"])
                    self.assertFalse(c_app.state.auth_semaphore.locked())
                    self.assertEqual(c_app.state.auth_semaphore._value, 1)
            finally:
                release_blocker.set()
                tiny_pool.shutdown(wait=True)

        asyncio.run(_run())


def db_busy_storage_error():
    from vaultnest_storage import StorageError

    return StorageError("DB_BUSY", "Database is temporarily busy; please retry.")


if __name__ == "__main__":
    unittest.main()

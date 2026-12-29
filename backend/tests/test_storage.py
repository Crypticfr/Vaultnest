"""unittest suite for the VaultNest Python opaque storage layer (Python 3.11+)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from vaultnest_storage import (  # noqa: E402
    CHUNK_SIZE,
    CIPHER_NAME,
    FORMAT_VERSION,
    MAX_META_BYTES,
    StorageError,
    add_file,
    add_file_stream,
    atomic,
    cleanup_active_temp_files,
    db,
    delete_file,
    get_file,
    get_storage_paths,
    import_legacy_records,
    iter_verified_enc_chunks,
    list_files,
    load_record_and_paths,
    open_verified_enc_file,
    read_verified_metadata,
    storage,
)


def make_enc_container(
    file_id: str,
    payload: bytes = b"opaque-ciphertext",
    *,
    magic: bytes = b"VNST",
    version: int = FORMAT_VERSION,
    chunk_size: int = CHUNK_SIZE,
) -> bytes:
    """Build a synthetic .enc container with valid framing header (opaque body)."""
    header = magic + bytes([version]) + bytes.fromhex(file_id) + struct.pack(">I", chunk_size)
    return header + payload


def make_meta_bytes(
    file_id: str,
    *,
    version: object = FORMAT_VERSION,
    cipher: object = CIPHER_NAME,
    chunk_size: object = CHUNK_SIZE,
    extra_padding: int = 0,
    created_at: str = "2026-12-24T12:00:00.000Z",
    preserve_unusual_format: bool = False,
) -> bytes:
    """Build a synthetic v1 .meta.json payload with opaque wrapped key and filename."""
    obj = {
        "version": version,
        "encryptedFilename": {
            "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"f" * 80).decode("ascii"),
        },
        "fileId": file_id,
        "cipher": cipher,
        "chunkSize": chunk_size,
        "createdAt": created_at,
        "encryptedFileKey": {
            "nonce": base64.b64encode(b"k" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"c" * 48).decode("ascii"),
        },
    }
    if preserve_unusual_format:
        # Deliberately keep non-canonical spacing and key order to prove verbatim copy.
        raw = json.dumps(obj, separators=(" , ", " : ")).encode("utf-8")
    else:
        raw = (json.dumps(obj, indent=2) + "\n").encode("utf-8")

    if extra_padding > 0:
        # Add trailing ASCII spaces (valid JSON whitespace) to reach exact byte sizes.
        raw = raw + (b" " * extra_padding)
    return raw


def create_test_owner(
    storage_dir: Path,
    owner_id: str | None = None,
    username: str = "alice",
    quota_bytes: int = 100 * 1024 * 1024,
) -> str:
    """Ensure a test user row exists in vaultnest.db and return its user_id."""
    uid = owner_id or secrets.token_hex(16)
    wrapped = json.dumps(
        {
            "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"c" * 48).decode("ascii"),
        }
    )
    db.init_db(storage_dir)
    with closing(db.connect(storage_dir)) as conn:
        if db.find_user_by_id(conn, uid) is None:
            db.create_user(
                conn,
                user_id=uid,
                username=username,
                auth_verifier="$argon2id$v=19$m=65536,t=3,p=4$fake$fake",
                kdf_algorithm="argon2id13",
                kdf_opslimit=2,
                kdf_memlimit=67108864,
                kdf_salt=base64.b64encode(b"s" * 16).decode("ascii"),
                pw_wrapped_master_key=wrapped,
                rec_wrapped_master_key=wrapped,
                quota_bytes=quota_bytes,
                created_at="2026-12-25T10:00:00Z",
                updated_at="2026-12-25T10:00:00Z",
            )
    return uid


class VaultNestStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.storage_dir = self.root / "storage"
        self.client_dir = self.root / "client"
        self.out_dir = self.root / "out"
        self.client_dir.mkdir()
        self.out_dir.mkdir()
        self.owner_id = create_test_owner(self.storage_dir, "0123456789abcdef0123456789abcdef")

    def tearDown(self) -> None:
        cleanup_active_temp_files()
        self._tmp.cleanup()

    def _write_pair(
        self,
        file_id: str | None = None,
        *,
        enc_bytes: bytes | None = None,
        meta_bytes: bytes | None = None,
        preserve_unusual_format: bool = False,
    ) -> tuple[str, Path, Path, bytes, bytes]:
        fid = file_id or secrets.token_hex(16)
        eb = enc_bytes if enc_bytes is not None else make_enc_container(fid)
        mb = (
            meta_bytes
            if meta_bytes is not None
            else make_meta_bytes(fid, preserve_unusual_format=preserve_unusual_format)
        )
        enc_path = self.client_dir / f"{fid}.enc"
        meta_path = self.client_dir / f"{fid}.meta.json"
        enc_path.write_bytes(eb)
        meta_path.write_bytes(mb)
        return fid, enc_path, meta_path, eb, mb

    def _assert_dir_empty(self, directory: Path) -> None:
        entries = list(directory.iterdir()) if directory.exists() else []
        self.assertEqual(entries, [], f"Expected {directory} to be empty, found {entries}")

    # --- Round trips & layout ---

    def test_add_list_get_round_trip_preserves_exact_bytes(self) -> None:
        fid, enc_src, meta_src, enc_bytes, meta_bytes = self._write_pair(
            preserve_unusual_format=True
        )
        rec = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        self.assertEqual(rec.file_id, fid)
        self.assertEqual(rec.stored_size, len(enc_bytes))
        self.assertEqual(rec.sha256, hashlib.sha256(enc_bytes).hexdigest())
        self.assertEqual(rec.meta_size, len(meta_bytes))
        self.assertEqual(rec.meta_sha256, hashlib.sha256(meta_bytes).hexdigest())
        self.assertTrue(rec.uploaded_at.endswith("Z"))

        paths = get_storage_paths(self.storage_dir)
        self.assertEqual((paths.files_dir / f"{fid}.meta.json").read_bytes(), meta_bytes)
        db_path = paths.root_dir / "vaultnest.db"
        self.assertTrue(db_path.exists())
        self.assertEqual(stat.S_IMODE(os.stat(db_path).st_mode), 0o600)
        self.assertFalse((paths.records_dir / f"{fid}.server.json").exists())

        with closing(db.connect(paths.root_dir)) as conn:
            row = db.find_file(conn, fid)
        self.assertIsNotNone(row)
        assert row is not None
        self.assertEqual(
            dict(row),
            {
                "file_id": rec.file_id,
                "owner_id": self.owner_id,
                "stored_size": rec.stored_size,
                "sha256": rec.sha256,
                "meta_size": rec.meta_size,
                "meta_sha256": rec.meta_sha256,
                "uploaded_at": rec.uploaded_at,
            },
        )

        listed = list_files(storage_dir=self.storage_dir)
        self.assertEqual(listed, [rec])

        result = get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(result.enc_path.read_bytes(), enc_bytes)
        self.assertEqual(result.meta_path.read_bytes(), meta_bytes)
        self.assertEqual(result.sha256, rec.sha256)
        self.assertEqual(result.meta_sha256, rec.meta_sha256)

    def test_empty_plaintext_container_round_trip(self) -> None:
        # Format v1 empty file: 25B header + 5B rec header + 24B nonce + 16B tag = 70 bytes.
        empty_record = bytes([0x01]) + struct.pack(">I", 16) + (b"\xaa" * 24) + (b"\xbb" * 16)
        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid, payload=empty_record)
        self.assertEqual(len(enc_bytes), 70)
        fid, enc_src, meta_src, enc_bytes, meta_bytes = self._write_pair(
            fid, enc_bytes=enc_bytes
        )
        rec = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(rec.stored_size, 70)

        result = get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(result.enc_path.read_bytes(), enc_bytes)
        self.assertEqual(result.meta_path.read_bytes(), meta_bytes)

    def test_large_multi_chunk_streaming_round_trip(self) -> None:
        # 5 MiB + 12345 bytes spans >5 passes of the 1 MiB reused buffer and >1 4 MiB chunk.
        fid = secrets.token_hex(16)
        enc_src = self.client_dir / f"{fid}.enc"
        meta_bytes = make_meta_bytes(fid)
        meta_src = self.client_dir / f"{fid}.meta.json"
        meta_src.write_bytes(meta_bytes)

        header = make_enc_container(fid, payload=b"")
        hasher = hashlib.sha256()
        total_size = 0
        block = os.urandom(1024 * 1024)
        tail = os.urandom(12345)

        with enc_src.open("wb") as fh:
            fh.write(header)
            hasher.update(header)
            total_size += len(header)
            for _ in range(5):
                fh.write(block)
                hasher.update(block)
                total_size += len(block)
            fh.write(tail)
            hasher.update(tail)
            total_size += len(tail)

        expected_sha = hasher.hexdigest()

        rec = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(rec.stored_size, total_size)
        self.assertEqual(rec.sha256, expected_sha)

        result = get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(result.stored_size, total_size)
        self.assertEqual(result.sha256, expected_sha)

        out_hasher = hashlib.sha256()
        with result.enc_path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                out_hasher.update(chunk)
        self.assertEqual(out_hasher.hexdigest(), expected_sha)
        self.assertEqual(result.meta_path.read_bytes(), meta_bytes)

    # --- Duplicates & no-overwrite guarantees ---

    def test_duplicate_add_refuses_overwrite(self) -> None:
        fid, enc_src, meta_src, enc_bytes, meta_bytes = self._write_pair()
        original = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        alt_enc = self.client_dir / "alt.enc"
        alt_enc.write_bytes(make_enc_container(fid, payload=b"different-bytes"))
        with self.assertRaises(StorageError) as ctx:
            add_file(alt_enc, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "DUPLICATE_FILE")

        # Original stored bytes and record must remain intact.
        paths = get_storage_paths(self.storage_dir)
        self.assertEqual((paths.files_dir / f"{fid}.enc").read_bytes(), enc_bytes)
        self.assertEqual((paths.files_dir / f"{fid}.meta.json").read_bytes(), meta_bytes)
        self.assertEqual(list_files(storage_dir=self.storage_dir), [original])

    def test_get_refuses_to_overwrite_existing_enc_or_meta(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        existing_enc = self.out_dir / f"{fid}.enc"
        existing_enc.write_bytes(b"preexisting-enc")
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "FILE_EXISTS")
        self.assertEqual(existing_enc.read_bytes(), b"preexisting-enc")
        self.assertFalse((self.out_dir / f"{fid}.meta.json").exists())

        existing_enc.unlink()
        existing_meta = self.out_dir / f"{fid}.meta.json"
        existing_meta.write_bytes(b"preexisting-meta")
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "FILE_EXISTS")
        self.assertEqual(existing_meta.read_bytes(), b"preexisting-meta")
        self.assertFalse((self.out_dir / f"{fid}.enc").exists())

    # --- Invalid IDs, headers, metadata & symlinks ---

    def test_invalid_file_ids_rejected(self) -> None:
        valid = secrets.token_hex(16)
        bad_ids = [
            "",
            "../" + valid,
            "../../etc/passwd",
            valid + "\n",
            valid.upper(),
            valid[:-1],
            valid + "a",
            "g" * 32,
            f"{valid[:16]}/{valid[16:]}",
            f"{valid[:16]}\x00{valid[16:]}",
        ]
        for bad in bad_ids:
            with self.subTest(bad_id=bad):
                with self.assertRaises(StorageError) as ctx:
                    get_file(bad, self.out_dir, storage_dir=self.storage_dir)
                self.assertEqual(ctx.exception.code, "INVALID_FILE_ID")

                with self.assertRaises(StorageError) as ctx:
                    delete_file(bad, storage_dir=self.storage_dir)
                self.assertEqual(ctx.exception.code, "INVALID_FILE_ID")

    def test_invalid_metadata_and_headers_rejected(self) -> None:
        fid = secrets.token_hex(16)
        other_fid = secrets.token_hex(16)

        # Mismatched fileId between .enc header and .meta.json
        _, enc_src, meta_src, _, _ = self._write_pair(
            fid, enc_bytes=make_enc_container(other_fid)
        )
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "FILE_ID_MISMATCH")

        # Wrong chunkSize in .meta.json
        _, enc_src, meta_src, _, _ = self._write_pair(
            fid, meta_bytes=make_meta_bytes(fid, chunk_size=1024 * 1024)
        )
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_CHUNK_SIZE")

        # Wrong chunkSize in .enc header
        _, enc_src, meta_src, _, _ = self._write_pair(
            fid, enc_bytes=make_enc_container(fid, chunk_size=8 * 1024 * 1024)
        )
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_CHUNK_SIZE")

        # Boolean True must not pass integer version == 1 check
        _, enc_src, meta_src, _, _ = self._write_pair(
            fid, meta_bytes=make_meta_bytes(fid, version=True)
        )
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_METADATA")

        # Bad magic bytes in .enc
        _, enc_src, meta_src, _, _ = self._write_pair(
            fid, enc_bytes=make_enc_container(fid, magic=b"NOPE")
        )
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_HEADER")

        # Truncated .enc header
        _, enc_src, meta_src, _, _ = self._write_pair(fid, enc_bytes=b"VNST\x01")
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_HEADER")

        # Invalid JSON in .meta.json
        _, enc_src, meta_src, _, _ = self._write_pair(fid, meta_bytes=b"{not-json")
        with self.assertRaises(StorageError) as ctx:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_JSON")

        # Nothing should have been stored or listed
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

    def test_symlink_source_refused(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        sym_enc = self.client_dir / "link.enc"
        sym_enc.symlink_to(enc_src)
        with self.assertRaises(StorageError) as ctx:
            add_file(sym_enc, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "INVALID_FILE")

    # --- Point 1: Incomplete entries (leftover files without server record) ---

    def test_incomplete_entries_detected_hidden_from_list_and_deletable(self) -> None:
        cases = ("enc_only", "meta_only", "both")
        for case in cases:
            with self.subTest(case=case):
                local_storage = self.root / f"storage_{case}"
                paths = get_storage_paths(local_storage)
                paths.files_dir.mkdir(parents=True)
                paths.records_dir.mkdir(parents=True)
                local_owner = create_test_owner(local_storage, self.owner_id)

                fid, enc_src, meta_src, enc_bytes, meta_bytes = self._write_pair()
                if case in ("enc_only", "both"):
                    (paths.files_dir / f"{fid}.enc").write_bytes(b"leftover-enc")
                if case in ("meta_only", "both"):
                    (paths.files_dir / f"{fid}.meta.json").write_bytes(b"leftover-meta")

                # Must NOT appear in list.
                self.assertEqual(list_files(storage_dir=local_storage), [])

                # add must report INCOMPLETE_ENTRY and must NOT overwrite leftovers.
                with self.assertRaises(StorageError) as ctx:
                    add_file(enc_src, meta_src, storage_dir=local_storage, owner_id=local_owner)
                self.assertEqual(ctx.exception.code, "INCOMPLETE_ENTRY")
                self.assertIn("delete", ctx.exception.message.lower())
                if case in ("enc_only", "both"):
                    self.assertEqual((paths.files_dir / f"{fid}.enc").read_bytes(), b"leftover-enc")
                if case in ("meta_only", "both"):
                    self.assertEqual(
                        (paths.files_dir / f"{fid}.meta.json").read_bytes(), b"leftover-meta"
                    )

                # get must report INCOMPLETE_ENTRY and leave no output.
                with self.assertRaises(StorageError) as ctx:
                    get_file(fid, self.out_dir, storage_dir=local_storage)
                self.assertEqual(ctx.exception.code, "INCOMPLETE_ENTRY")
                self._assert_dir_empty(self.out_dir)

                # delete must remove the leftover files and mark was_incomplete=True.
                deleted = delete_file(fid, storage_dir=local_storage)
                self.assertTrue(deleted.was_incomplete)
                self.assertFalse(deleted.removed_record)
                self._assert_dir_empty(paths.files_dir)

                # After cleanup, re-adding must succeed cleanly.
                rec = add_file(enc_src, meta_src, storage_dir=local_storage, owner_id=local_owner)
                self.assertEqual(rec.file_id, fid)
                self.assertEqual(rec.stored_size, len(enc_bytes))
                self.assertEqual(rec.meta_size, len(meta_bytes))

    # --- Point 3: Corruption of .enc, .meta.json (SHA-256), and .server.json ---

    def test_enc_corruption_and_truncation_fail_without_partial_output(self) -> None:
        fid, enc_src, meta_src, enc_bytes, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        stored_enc = get_storage_paths(self.storage_dir).files_dir / f"{fid}.enc"

        # Flip one byte in stored .enc
        corrupted = bytearray(enc_bytes)
        corrupted[-1] ^= 0x01
        stored_enc.write_bytes(bytes(corrupted))
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")
        self._assert_dir_empty(self.out_dir)

        # Truncate stored .enc
        stored_enc.write_bytes(enc_bytes[:-5])
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")
        self._assert_dir_empty(self.out_dir)

        # Remove stored .enc
        stored_enc.unlink()
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")
        self._assert_dir_empty(self.out_dir)

    def test_meta_corruption_detected_by_sha256_without_partial_output(self) -> None:
        fid, enc_src, meta_src, _, meta_bytes = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        stored_meta = get_storage_paths(self.storage_dir).files_dir / f"{fid}.meta.json"

        # Same length valid-JSON change (replace trailing newline with space) — caught by SHA-256!
        tampered = meta_bytes[:-1] + b" "
        self.assertEqual(len(tampered), len(meta_bytes))
        self.assertNotEqual(tampered, meta_bytes)
        stored_meta.write_bytes(tampered)
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_METADATA")
        self._assert_dir_empty(self.out_dir)

        # Extra whitespace (different size + hash)
        stored_meta.write_bytes(meta_bytes + b" ")
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_METADATA")
        self._assert_dir_empty(self.out_dir)

        # Missing stored .meta.json
        stored_meta.unlink()
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPTED_METADATA")
        self._assert_dir_empty(self.out_dir)

    def test_corrupt_server_record_rejected(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        paths = get_storage_paths(self.storage_dir)
        for suffix in ("", "-wal", "-shm"):
            p = paths.root_dir / f"vaultnest.db{suffix}"
            if p.exists():
                p.unlink()
        (paths.root_dir / "vaultnest.db").write_bytes(b"not-a-sqlite-db")

        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPT_RECORD")

        with self.assertRaises(StorageError) as ctx:
            list_files(storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "CORRUPT_RECORD")

    def test_list_skips_bad_records_and_cli_reports_them_nonzero(self) -> None:
        # Use a legacy table without CHECK constraints to simulate invalid rows
        # already sitting in SQLite alongside a valid record.
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        db_path = self.storage_dir / "vaultnest.db"
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("DROP TABLE IF EXISTS files")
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
            conn.commit()

        valid_fid, enc_src, meta_src, _, _ = self._write_pair()
        valid_rec = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        bad_name = "junk-id"
        corrupt_fid = secrets.token_hex(16)
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)",
                (bad_name, self.owner_id, 100, "a" * 64, 50, "b" * 64, "2026-12-25T10:00:00Z"),
            )
            conn.execute(
                "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)",
                (corrupt_fid, self.owner_id, 100, "not-a-hash", 50, "b" * 64, "2026-12-25T11:00:00Z"),
            )
            conn.commit()

        listed = list_files(storage_dir=self.storage_dir)
        self.assertEqual(listed, [valid_rec])

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-m", "vaultnest_storage", "list", "--storage-dir", str(self.storage_dir)],
            cwd=BACKEND_DIR,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(valid_fid, proc.stdout)
        self.assertIn(bad_name, proc.stderr)
        self.assertIn(corrupt_fid, proc.stderr)

    # --- Point 4: 64 KiB cap on .meta.json ---

    def test_meta_64kib_size_limit(self) -> None:
        fid = secrets.token_hex(16)
        base_meta = make_meta_bytes(fid)
        exact_pad = MAX_META_BYTES - len(base_meta)
        self.assertGreater(exact_pad, 0)

        # Exactly 64 KiB must succeed on add and get.
        exact_meta = make_meta_bytes(fid, extra_padding=exact_pad)
        self.assertEqual(len(exact_meta), MAX_META_BYTES)
        fid, enc_src, meta_src, _, _ = self._write_pair(fid, meta_bytes=exact_meta)
        rec = add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(rec.meta_size, MAX_META_BYTES)
        res = get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(res.meta_path.read_bytes(), exact_meta)

        # 64 KiB + 1 byte must be rejected before JSON parsing on add.
        fid2 = secrets.token_hex(16)
        oversized_meta = make_meta_bytes(fid2, extra_padding=MAX_META_BYTES - len(base_meta) + 1)
        self.assertEqual(len(oversized_meta), MAX_META_BYTES + 1)
        _, enc2, meta2, _, _ = self._write_pair(fid2, meta_bytes=oversized_meta)
        with self.assertRaises(StorageError) as ctx:
            add_file(enc2, meta2, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "FILE_TOO_LARGE")

        # Stored .meta.json inflated past 64 KiB must be rejected on get.
        stored_meta = get_storage_paths(self.storage_dir).files_dir / f"{fid}.meta.json"
        stored_meta.write_bytes(exact_meta + b" ")
        out2 = self.root / "out2"
        out2.mkdir()
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, out2, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "FILE_TOO_LARGE")
        self._assert_dir_empty(out2)

    # --- Point 5: Directory fsync called on publish and delete ---

    def test_directory_fsync_called_on_add_get_and_delete(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        paths = get_storage_paths(self.storage_dir)

        with mock.patch.object(storage, "fsync_dir", wraps=atomic.fsync_dir) as spy_storage, \
             mock.patch.object(atomic, "fsync_dir", wraps=atomic.fsync_dir) as spy_atomic:
            add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
            synced_add = [c.args[0] for c in spy_storage.call_args_list]
            self.assertEqual(synced_add, [paths.files_dir])
            self.assertEqual(spy_atomic.call_count, 0)

            spy_storage.reset_mock()
            spy_atomic.reset_mock()
            get_file(fid, self.out_dir, storage_dir=self.storage_dir)
            self.assertIn(self.out_dir, [c.args[0] for c in spy_storage.call_args_list])

            spy_storage.reset_mock()
            spy_atomic.reset_mock()
            delete_file(fid, storage_dir=self.storage_dir)
            self.assertIn(paths.files_dir, [c.args[0] for c in spy_storage.call_args_list])

    # --- Interrupted / failed writes ---

    def test_interrupted_add_mid_stream_leaves_no_files_or_list_entry(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()

        def boom(*_args: object, **_kwargs: object) -> int:
            raise OSError("simulated disk error")

        with mock.patch.object(storage, "copy_and_hash_stream", side_effect=boom):
            with self.assertRaises(OSError):
                add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        paths = get_storage_paths(self.storage_dir)
        self._assert_dir_empty(paths.files_dir)
        self._assert_dir_empty(paths.records_dir)
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

    def test_interrupted_add_rolls_back_enc_and_meta_on_record_publish_failure(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()

        def fail_on_insert(*_args: object, **_kwargs: object) -> None:
            raise OSError("simulated crash before DB commit")

        with mock.patch.object(db, "insert_file", side_effect=fail_on_insert):
            with self.assertRaises(OSError):
                add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        paths = get_storage_paths(self.storage_dir)
        self._assert_dir_empty(paths.files_dir)
        self._assert_dir_empty(paths.records_dir)
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

    def test_interrupted_get_rolls_back_enc_on_meta_publish_failure(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        real_publish = atomic.publish_new_file_no_overwrite

        def fail_on_meta(tmp_path: Path, dest_path: Path, *, sync_dir: bool = True) -> None:
            if str(dest_path).endswith(".meta.json"):
                raise OSError("simulated failure publishing meta")
            real_publish(tmp_path, dest_path, sync_dir=sync_dir)

        with mock.patch.object(storage, "publish_new_file_no_overwrite", side_effect=fail_on_meta):
            with self.assertRaises(OSError):
                get_file(fid, self.out_dir, storage_dir=self.storage_dir)

        self._assert_dir_empty(self.out_dir)

    def test_system_exit_after_enc_publish_rolls_back_add_and_get(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        paths = get_storage_paths(self.storage_dir)

        def interrupt_add_meta(dest_path: Path, data: bytes, *, sync_dir: bool = True) -> None:
            # Verify .enc was actually published before the simulated signal SystemExit.
            self.assertTrue((paths.files_dir / f"{fid}.enc").exists())
            raise SystemExit(130)

        with mock.patch.object(storage, "write_new_bytes_atomic", side_effect=interrupt_add_meta):
            with self.assertRaises(SystemExit) as ctx:
                add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, 130)
        self._assert_dir_empty(paths.files_dir)
        self._assert_dir_empty(paths.records_dir)
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

        # Re-add cleanly and verify get_file also rolls back on SystemExit after .enc publish.
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        real_publish = atomic.publish_new_file_no_overwrite

        def interrupt_get_meta(tmp_path: Path, dest_path: Path, *, sync_dir: bool = True) -> None:
            if str(dest_path).endswith(".meta.json"):
                self.assertTrue((self.out_dir / f"{fid}.enc").exists())
                raise SystemExit(143)
            real_publish(tmp_path, dest_path, sync_dir=sync_dir)

        with mock.patch.object(
            storage, "publish_new_file_no_overwrite", side_effect=interrupt_get_meta
        ):
            with self.assertRaises(SystemExit) as ctx:
                get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, 143)
        self._assert_dir_empty(self.out_dir)

    def test_cleanup_active_temp_files_reentrant_under_signal_no_deadlock(self) -> None:
        # Run in a child subprocess with a short timeout so a Lock deadlock fails
        # cleanly instead of hanging the unittest runner.
        script = f"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, {str(BACKEND_DIR)!r})
from vaultnest_storage import atomic

tmp_dir = Path({str(self.root)!r})
tmp_path, handle = atomic.create_temp_file(tmp_dir)
handle.close()

def handler(_signum, _frame):
    atomic.cleanup_active_temp_files()

signal.signal(signal.SIGUSR1, handler)
with atomic._active_temp_files_lock:
    os.kill(os.getpid(), signal.SIGUSR1)

assert not tmp_path.exists(), "temp file was not cleaned up by signal handler"
"""
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        try:
            proc = subprocess.run(
                [sys.executable, "-c", script],
                env=env,
                text=True,
                capture_output=True,
                timeout=3,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self.fail(
                "cleanup_active_temp_files() deadlocked when called from a signal "
                "handler while _active_temp_files_lock was already held"
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_stale_tmp_files_ignored_by_list_and_active_cleanup_works(self) -> None:
        paths = get_storage_paths(self.storage_dir)
        paths.files_dir.mkdir(parents=True)
        paths.records_dir.mkdir(parents=True)
        (paths.records_dir / f".{secrets.token_hex(16)}.tmp").write_bytes(b"stale")
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

        tmp_path, handle = atomic.create_temp_file(paths.files_dir)
        handle.close()
        self.assertTrue(tmp_path.exists())
        cleanup_active_temp_files()
        self.assertFalse(tmp_path.exists())

    # --- Point 2: Library must NOT install signal handlers ---

    def test_library_does_not_modify_signal_handlers(self) -> None:
        before_int = signal.getsignal(signal.SIGINT)
        before_term = signal.getsignal(signal.SIGTERM)
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)
        list_files(storage_dir=self.storage_dir)
        get_file(fid, self.out_dir, storage_dir=self.storage_dir)
        delete_file(fid, storage_dir=self.storage_dir)
        self.assertIs(signal.getsignal(signal.SIGINT), before_int)
        self.assertIs(signal.getsignal(signal.SIGTERM), before_term)

    # --- Delete ---

    def test_delete_removes_all_and_reports_missing(self) -> None:
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=self.owner_id)

        res = delete_file(fid, storage_dir=self.storage_dir)
        self.assertEqual(res.file_id, fid)
        self.assertTrue(res.removed_record)
        self.assertTrue(res.removed_meta)
        self.assertTrue(res.removed_enc)
        self.assertFalse(res.was_incomplete)

        paths = get_storage_paths(self.storage_dir)
        self._assert_dir_empty(paths.files_dir)
        self._assert_dir_empty(paths.records_dir)
        self.assertEqual(list_files(storage_dir=self.storage_dir), [])

        with self.assertRaises(StorageError) as ctx:
            delete_file(fid, storage_dir=self.storage_dir)
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")

    # --- CLI integration tests ---

    def test_cli_end_to_end_and_incomplete_cleanup(self) -> None:
        fid, enc_src, meta_src, enc_bytes, meta_bytes = self._write_pair()
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

        def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-m", "vaultnest_storage", *args],
                cwd=BACKEND_DIR,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )

        proc = run_cli(
            "add",
            str(enc_src),
            str(meta_src),
            "--owner",
            self.owner_id,
            "--storage-dir",
            str(self.storage_dir),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(fid, proc.stdout)

        # --storage-dir before subcommand also works.
        proc = run_cli("--storage-dir", str(self.storage_dir), "list")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(fid, proc.stdout)
        self.assertIn(str(len(enc_bytes)), proc.stdout)

        proc = run_cli(
            "get", fid, "--out", str(self.out_dir), "--storage-dir", str(self.storage_dir)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((self.out_dir / f"{fid}.enc").read_bytes(), enc_bytes)
        self.assertEqual((self.out_dir / f"{fid}.meta.json").read_bytes(), meta_bytes)

        # Duplicate add returns non-zero.
        proc = run_cli(
            "add",
            str(enc_src),
            str(meta_src),
            "--owner",
            self.owner_id,
            "--storage-dir",
            str(self.storage_dir),
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DUPLICATE_FILE", proc.stderr)

        proc = run_cli("delete", fid, "--storage-dir", str(self.storage_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Delete incomplete entry via CLI.
        paths = get_storage_paths(self.storage_dir)
        (paths.files_dir / f"{fid}.enc").write_bytes(b"orphan")
        proc = run_cli("delete", fid, "--storage-dir", str(self.storage_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("incomplete entry", proc.stdout.lower())

    def test_streaming_and_read_helpers_hold_back_final_chunk_on_corruption(self) -> None:
        import io

        fid = secrets.token_hex(16)
        payload = os.urandom(1500 * 1024)  # > 1 MiB so there are 2 streamed chunks
        enc_bytes = make_enc_container(fid, payload=payload)
        meta_bytes = make_meta_bytes(fid, preserve_unusual_format=True)

        rec = add_file_stream(
            io.BytesIO(enc_bytes), meta_bytes, storage_dir=self.storage_dir, owner_id=self.owner_id
        )
        loaded_rec, enc_path, _ = load_record_and_paths(fid, storage_dir=self.storage_dir)
        self.assertEqual(loaded_rec, rec)

        meta_rec, verified_meta = read_verified_metadata(fid, storage_dir=self.storage_dir)
        self.assertEqual(meta_rec, rec)
        self.assertEqual(verified_meta, meta_bytes)

        # Valid stream yields exact bytes across chunks.
        handle = open_verified_enc_file(loaded_rec, enc_path)
        chunks = list(iter_verified_enc_chunks(loaded_rec, handle, close_handle=True))
        self.assertEqual(len(chunks), 2)
        self.assertEqual(b"".join(chunks), enc_bytes)
        self.assertTrue(handle.closed)

        # Flip last byte of final chunk: first chunk may stream, final chunk MUST NOT be yielded.
        tampered = bytearray(enc_bytes)
        tampered[-1] ^= 0x01
        enc_path.write_bytes(bytes(tampered))
        yielded: list[bytes] = []
        handle = open_verified_enc_file(loaded_rec, enc_path)
        with self.assertRaises(StorageError) as ctx:
            for chunk in iter_verified_enc_chunks(loaded_rec, handle, close_handle=True):
                yielded.append(chunk)
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")
        self.assertEqual(len(yielded), 1)
        self.assertLess(sum(len(c) for c in yielded), len(enc_bytes))
        self.assertTrue(handle.closed)

        # Extra trailing byte exceeding recorded size aborts with CORRUPTED_FILE.
        enc_path.write_bytes(enc_bytes + b"\x00")
        handle = open_verified_enc_file(loaded_rec, enc_path)
        with self.assertRaises(StorageError) as ctx:
            list(iter_verified_enc_chunks(loaded_rec, handle, close_handle=True))
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")
        self.assertTrue(handle.closed)

        # Missing committed .enc fails at open_verified_enc_file before streaming begins.
        enc_path.unlink()
        with self.assertRaises(StorageError) as ctx:
            open_verified_enc_file(loaded_rec, enc_path)
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")

    def test_delete_mid_commit_serialised_across_threads_and_processes(self) -> None:
        """Delete racing with add/commit must never leave a record pointing to missing files."""
        import io
        import threading

        # --- Thread race: delete runs while commit_staged_enc is between .enc/.meta and DB insert ---
        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid)
        meta_bytes = make_meta_bytes(fid)
        paths = get_storage_paths(self.storage_dir)

        delete_errors: list[BaseException] = []
        delete_thread: threading.Thread | None = None
        real_insert = db.insert_file

        def trigger_delete_before_insert(
            conn: sqlite3.Connection,
            file_id: str,
            owner_id: str,
            stored_size: int,
            sha256: str,
            meta_size: int,
            meta_sha256: str,
            uploaded_at: str,
            **kwargs: object,
        ) -> None:
            nonlocal delete_thread
            if delete_thread is None:
                def _deleter() -> None:
                    try:
                        delete_file(fid, storage_dir=self.storage_dir)
                    except BaseException as exc:
                        delete_errors.append(exc)

                delete_thread = threading.Thread(target=_deleter, daemon=True)
                delete_thread.start()
                # Give the deleter a moment to either race ahead (bug) or block on flock (fix).
                delete_thread.join(timeout=0.15)
            real_insert(
                conn,
                file_id,
                owner_id,
                stored_size,
                sha256,
                meta_size,
                meta_sha256,
                uploaded_at,
                **kwargs,  # type: ignore[arg-type]
            )

        with mock.patch.object(db, "insert_file", side_effect=trigger_delete_before_insert):
            add_file_stream(
                io.BytesIO(enc_bytes), meta_bytes, storage_dir=self.storage_dir, owner_id=self.owner_id
            )

        self.assertIsNotNone(delete_thread)
        assert delete_thread is not None
        delete_thread.join(timeout=3)
        self.assertFalse(delete_thread.is_alive(), "delete thread hung waiting on lock")
        self.assertEqual(delete_errors, [])

        # Invariant: either DB row + both files exist or NONE exist.
        with closing(db.connect(paths.root_dir)) as conn:
            rec_exists = db.find_file(conn, fid) is not None
        enc_exists = (paths.files_dir / f"{fid}.enc").exists()
        meta_exists = (paths.files_dir / f"{fid}.meta.json").exists()
        self.assertEqual(rec_exists, enc_exists)
        self.assertEqual(rec_exists, meta_exists)
        self.assertFalse(rec_exists, "Expected delete to remove DB row and both files after commit")

        # --- Cross-process race: second process calls delete_file while commit holds lock ---
        fid2 = secrets.token_hex(16)
        enc2 = make_enc_container(fid2)
        meta2 = make_meta_bytes(fid2)
        del_proc: subprocess.Popen[str] | None = None
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        child_code = (
            f"import sys; sys.path.insert(0, {str(BACKEND_DIR)!r}); "
            "from vaultnest_storage import delete_file; "
            f"delete_file({fid2!r}, storage_dir={str(self.storage_dir)!r})"
        )

        def trigger_proc_delete_before_insert(
            conn: sqlite3.Connection,
            file_id: str,
            owner_id: str,
            stored_size: int,
            sha256: str,
            meta_size: int,
            meta_sha256: str,
            uploaded_at: str,
            **kwargs: object,
        ) -> None:
            nonlocal del_proc
            if del_proc is None:
                del_proc = subprocess.Popen(
                    [sys.executable, "-c", child_code],
                    env=env,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    # With the lock held, the child must stay blocked until commit finishes.
                    del_proc.wait(timeout=0.35)
                except subprocess.TimeoutExpired:
                    pass
            real_insert(
                conn,
                file_id,
                owner_id,
                stored_size,
                sha256,
                meta_size,
                meta_sha256,
                uploaded_at,
                **kwargs,  # type: ignore[arg-type]
            )

        with mock.patch.object(db, "insert_file", side_effect=trigger_proc_delete_before_insert):
            add_file_stream(
                io.BytesIO(enc2), meta2, storage_dir=self.storage_dir, owner_id=self.owner_id
            )

        self.assertIsNotNone(del_proc)
        assert del_proc is not None
        try:
            _, stderr = del_proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            del_proc.kill()
            del_proc.wait(timeout=2)
            self.fail("child delete process hung waiting on lock")
        self.assertEqual(del_proc.returncode, 0, stderr)

        with closing(db.connect(paths.root_dir)) as conn:
            self.assertIsNone(db.find_file(conn, fid2))
        self.assertFalse((paths.files_dir / f"{fid2}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid2}.meta.json").exists())

    def test_delete_works_when_locks_dir_missing(self) -> None:
        legacy_dir = self.root / "legacy_storage"
        paths = get_storage_paths(legacy_dir)
        paths.files_dir.mkdir(parents=True)
        paths.records_dir.mkdir(parents=True)
        self.assertFalse(paths.locks_dir.exists())

        # Non-existent ID raises FILE_NOT_FOUND without creating .locks/.
        missing_id = secrets.token_hex(16)
        with self.assertRaises(StorageError) as ctx:
            delete_file(missing_id, storage_dir=legacy_dir)
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")
        self.assertFalse(paths.locks_dir.exists())

        # Incomplete entry with no .locks/ directory is removed cleanly.
        orphan_id = secrets.token_hex(16)
        (paths.files_dir / f"{orphan_id}.enc").write_bytes(b"orphan")
        res = delete_file(orphan_id, storage_dir=legacy_dir)
        self.assertTrue(res.was_incomplete)
        self.assertFalse((paths.files_dir / f"{orphan_id}.enc").exists())

    def test_owner_isolation_and_quota_enforcement(self) -> None:
        small_owner = create_test_owner(
            self.storage_dir, username="smalluser", quota_bytes=700
        )
        fid, enc_src, meta_src, _, _ = self._write_pair()
        add_file(enc_src, meta_src, storage_dir=self.storage_dir, owner_id=small_owner)

        # Second file pushes past 700-byte quota -> QUOTA_EXCEEDED, nothing left on disk.
        fid2, enc2, meta2, _, _ = self._write_pair()
        with self.assertRaises(StorageError) as ctx:
            add_file(enc2, meta2, storage_dir=self.storage_dir, owner_id=small_owner)
        self.assertEqual(ctx.exception.code, "QUOTA_EXCEEDED")
        paths = get_storage_paths(self.storage_dir)
        self.assertFalse((paths.files_dir / f"{fid2}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid2}.meta.json").exists())

        # Another owner cannot see, read, or delete small_owner's file.
        self.assertEqual(list_files(storage_dir=self.storage_dir, owner_id=self.owner_id), [])
        with self.assertRaises(StorageError) as ctx:
            get_file(fid, self.out_dir, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")
        with self.assertRaises(StorageError) as ctx:
            delete_file(fid, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")

        # User-scoped delete refuses to remove unowned incomplete leftovers.
        orphan = secrets.token_hex(16)
        (paths.files_dir / f"{orphan}.enc").write_bytes(b"orphan")
        with self.assertRaises(StorageError) as ctx:
            delete_file(orphan, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")
        self.assertTrue((paths.files_dir / f"{orphan}.enc").exists())

    def test_concurrent_uploads_cannot_exceed_quota(self) -> None:
        import io
        import threading

        # Quota 1,500 B; each upload is 1,069 B (enc + meta) -> only 1 may succeed.
        quota_owner = create_test_owner(
            self.storage_dir, username="racer", quota_bytes=1500
        )
        # Pick two IDs guaranteed to hash to DIFFERENT flock buckets (00 vs ff).
        id1 = "00" + secrets.token_hex(15)
        id2 = "ff" + secrets.token_hex(15)
        meta1 = make_meta_bytes(id1)
        meta2 = make_meta_bytes(id2)
        self.assertEqual(len(meta1), len(meta2))
        enc_payload = b"x" * (1069 - len(meta1) - 25)
        enc1 = make_enc_container(id1, payload=enc_payload)
        enc2 = make_enc_container(id2, payload=enc_payload)
        self.assertEqual(len(enc1) + len(meta1), 1069)
        self.assertEqual(len(enc2) + len(meta2), 1069)

        barrier = threading.Barrier(2, timeout=5.0)
        outcomes: list[str] = []
        outcomes_lock = threading.Lock()

        def _worker(enc: bytes, meta: bytes) -> None:
            try:
                add_file_stream(
                    io.BytesIO(enc),
                    meta,
                    storage_dir=self.storage_dir,
                    owner_id=quota_owner,
                )
                result = "OK"
            except StorageError as exc:
                result = exc.code
            with outcomes_lock:
                outcomes.append(result)

        # NOTE: Do NOT stall both threads at the barrier inside BEGIN IMMEDIATE
        # (that would deadlock waiting for the other to release the SQLite lock).
        # Instead synchronize right BEFORE commit_staged_enc() so both race into
        # BEGIN IMMEDIATE simultaneously across different flock buckets.
        real_commit = storage.commit_staged_enc

        def sync_before_commit(*args: object, **kwargs: object) -> object:
            barrier.wait()
            return real_commit(*args, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(storage, "commit_staged_enc", side_effect=sync_before_commit):
            t1 = threading.Thread(target=_worker, args=(enc1, meta1))
            t2 = threading.Thread(target=_worker, args=(enc2, meta2))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
            self.assertFalse(t1.is_alive() or t2.is_alive(), "upload thread timed out")

        self.assertEqual(sorted(outcomes), ["OK", "QUOTA_EXCEEDED"])
        with closing(db.connect(self.storage_dir)) as conn:
            used = db.get_user_used_bytes(conn, quota_owner)
        self.assertEqual(used, 1069)
        paths = get_storage_paths(self.storage_dir)
        stored_encs = list(paths.files_dir.glob("*.enc"))
        stored_metas = list(paths.files_dir.glob("*.meta.json"))
        self.assertEqual(len(stored_encs), 1)
        self.assertEqual(len(stored_metas), 1)
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])

    def test_import_legacy_records(self) -> None:
        paths = get_storage_paths(self.storage_dir)
        paths.files_dir.mkdir(parents=True, exist_ok=True)
        paths.records_dir.mkdir(parents=True, exist_ok=True)

        # Valid legacy entry
        good_id = secrets.token_hex(16)
        good_enc = make_enc_container(good_id, payload=b"legacy-data")
        good_meta = make_meta_bytes(good_id)
        (paths.files_dir / f"{good_id}.enc").write_bytes(good_enc)
        (paths.files_dir / f"{good_id}.meta.json").write_bytes(good_meta)
        (paths.records_dir / f"{good_id}.server.json").write_bytes(
            json.dumps(
                {
                    "fileId": good_id,
                    "storedSize": len(good_enc),
                    "sha256": hashlib.sha256(good_enc).hexdigest(),
                    "metaSize": len(good_meta),
                    "metaSha256": hashlib.sha256(good_meta).hexdigest(),
                    "uploadedAt": "2026-12-20T00:00:00Z",
                }
            ).encode("utf-8")
        )

        # Corrupted legacy entry (bad sha256)
        bad_id = secrets.token_hex(16)
        bad_enc = make_enc_container(bad_id, payload=b"bad")
        bad_meta = make_meta_bytes(bad_id)
        (paths.files_dir / f"{bad_id}.enc").write_bytes(bad_enc)
        (paths.files_dir / f"{bad_id}.meta.json").write_bytes(bad_meta)
        (paths.records_dir / f"{bad_id}.server.json").write_bytes(
            json.dumps(
                {
                    "fileId": bad_id,
                    "storedSize": len(bad_enc),
                    "sha256": "0" * 64,
                    "metaSize": len(bad_meta),
                    "metaSha256": hashlib.sha256(bad_meta).hexdigest(),
                    "uploadedAt": "2026-12-20T00:00:01Z",
                }
            ).encode("utf-8")
        )

        # First import: 1 imported, 0 skipped, 1 error.
        res1 = import_legacy_records(self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(res1.imported, 1)
        self.assertEqual(res1.skipped_duplicates, 0)
        self.assertEqual(len(res1.errors), 1)
        self.assertEqual(res1.errors[0].code, "CORRUPTED_FILE")
        self.assertEqual(
            [r.file_id for r in list_files(self.storage_dir, owner_id=self.owner_id)],
            [good_id],
        )

        # Second import: valid entry skipped as duplicate, legacy file preserved.
        res2 = import_legacy_records(self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(res2.imported, 0)
        self.assertEqual(res2.skipped_duplicates, 1)
        self.assertEqual(len(res2.errors), 1)
        self.assertTrue((paths.records_dir / f"{good_id}.server.json").exists())

    def test_concurrent_uploads_different_users_and_same_user_within_quota(self) -> None:
        import io
        import threading

        bob = create_test_owner(self.storage_dir, username="bob_concurrent")
        alice_ids = [secrets.token_hex(16) for _ in range(3)]
        bob_ids = [secrets.token_hex(16) for _ in range(3)]
        barrier = threading.Barrier(6, timeout=10.0)
        errors: list[BaseException] = []
        err_lock = threading.Lock()

        def _upload(owner: str, fid: str) -> None:
            enc = make_enc_container(fid, payload=b"c" * 2048)
            meta = make_meta_bytes(fid)
            try:
                barrier.wait()
                add_file_stream(io.BytesIO(enc), meta, storage_dir=self.storage_dir, owner_id=owner)
            except BaseException as exc:
                with err_lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=_upload, args=(self.owner_id, fid)) for fid in alice_ids
        ] + [
            threading.Thread(target=_upload, args=(bob, fid)) for fid in bob_ids
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive(), "concurrent upload thread hung")

        self.assertEqual(errors, [])
        self.assertEqual(
            sorted(r.file_id for r in list_files(self.storage_dir, owner_id=self.owner_id)),
            sorted(alice_ids),
        )
        self.assertEqual(
            sorted(r.file_id for r in list_files(self.storage_dir, owner_id=bob)),
            sorted(bob_ids),
        )

    def test_commit_failure_fs_publish_failure_lock_timeout_and_post_commit_exception(self) -> None:
        import io
        from contextlib import contextmanager

        paths = get_storage_paths(self.storage_dir)

        # 1. Transaction commit failure -> rolls back DB row AND published files.
        fid_commit = secrets.token_hex(16)
        enc_commit = make_enc_container(fid_commit)
        meta_commit = make_meta_bytes(fid_commit)

        @contextmanager
        def failing_commit_tx(conn: sqlite3.Connection):
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                raise sqlite3.OperationalError("simulated disk full during COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise

        with mock.patch.object(db, "write_transaction", side_effect=failing_commit_tx):
            with self.assertRaises(sqlite3.OperationalError):
                add_file_stream(
                    io.BytesIO(enc_commit),
                    meta_commit,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )
        self.assertFalse((paths.files_dir / f"{fid_commit}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid_commit}.meta.json").exists())
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])
        self.assertEqual(list_files(self.storage_dir, owner_id=self.owner_id), [])

        # 2. Filesystem publish failure (.meta.json fails after .enc published) -> full rollback.
        fid_fs = secrets.token_hex(16)
        enc_fs = make_enc_container(fid_fs)
        meta_fs = make_meta_bytes(fid_fs)
        with mock.patch.object(
            storage, "write_new_bytes_atomic", side_effect=OSError("simulated ENOSPC on meta")
        ):
            with self.assertRaises(OSError):
                add_file_stream(
                    io.BytesIO(enc_fs),
                    meta_fs,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )
        self.assertFalse((paths.files_dir / f"{fid_fs}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid_fs}.meta.json").exists())
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])
        self.assertEqual(list_files(self.storage_dir, owner_id=self.owner_id), [])

        # 3. Database lock timeout -> raises StorageError("DB_BUSY"), no leftover files.
        fid_lock = secrets.token_hex(16)
        enc_lock = make_enc_container(fid_lock)
        meta_lock = make_meta_bytes(fid_lock)
        with mock.patch.object(
            db, "write_transaction", side_effect=sqlite3.OperationalError("database is locked")
        ):
            with self.assertRaises(StorageError) as ctx:
                add_file_stream(
                    io.BytesIO(enc_lock),
                    meta_lock,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )
        self.assertEqual(ctx.exception.code, "DB_BUSY")
        self.assertFalse((paths.files_dir / f"{fid_lock}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid_lock}.meta.json").exists())
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])

        # 4. Real SQLite lock contention timeout against another open write transaction.
        real_connect = db.connect

        def short_timeout_connect(storage_dir: Path) -> sqlite3.Connection:
            db_path = Path(os.path.abspath(storage_dir / "vaultnest.db"))
            c = sqlite3.connect(f"{db_path.as_uri()}?mode=rw", uri=True, timeout=0.05)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON;")
            c.execute("PRAGMA synchronous = FULL;")
            return c

        blocker = real_connect(self.storage_dir)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with mock.patch.object(db, "connect", side_effect=short_timeout_connect):
                with self.assertRaises(StorageError) as ctx:
                    add_file_stream(
                        io.BytesIO(enc_lock),
                        meta_lock,
                        storage_dir=self.storage_dir,
                        owner_id=self.owner_id,
                    )
            self.assertEqual(ctx.exception.code, "DB_BUSY")
        finally:
            blocker.rollback()
            blocker.close()
        self.assertFalse((paths.files_dir / f"{fid_lock}.enc").exists())
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])

        # 5. Exception AFTER successful DB commit must NOT roll back committed files.
        fid_after = secrets.token_hex(16)
        enc_after = make_enc_container(fid_after)
        meta_after = make_meta_bytes(fid_after)
        real_tx = db.write_transaction

        @contextmanager
        def raise_after_commit_tx(conn: sqlite3.Connection):
            with real_tx(conn):
                yield
            raise RuntimeError("simulated post-commit error")

        with mock.patch.object(db, "write_transaction", side_effect=raise_after_commit_tx):
            with self.assertRaises(RuntimeError):
                add_file_stream(
                    io.BytesIO(enc_after),
                    meta_after,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )
        # DB commit succeeded before the exception, so DB row AND both files MUST remain.
        with closing(real_connect(self.storage_dir)) as check:
            self.assertIsNotNone(db.find_file(check, fid_after, owner_id=self.owner_id))
        self.assertTrue((paths.files_dir / f"{fid_after}.enc").exists())
        self.assertTrue((paths.files_dir / f"{fid_after}.meta.json").exists())

    # --- P0 regression tests: 3-state post-commit verification ---

    def test_post_commit_connection_closed_preserves_committed_files(self) -> None:
        """Test A: Successful commit followed by closed connection must never delete files."""
        import io
        from contextlib import contextmanager

        paths = get_storage_paths(self.storage_dir)
        # Seed an unrelated file to confirm it stays untouched.
        other_id, other_enc, other_meta, other_eb, other_mb = self._write_pair()
        add_file(other_enc, other_meta, storage_dir=self.storage_dir, owner_id=self.owner_id)

        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid, payload=b"critical-user-data-123456")
        meta_bytes = make_meta_bytes(fid)
        real_tx = db.write_transaction

        @contextmanager
        def raise_after_commit_and_close(conn: sqlite3.Connection):
            with real_tx(conn):
                yield
            conn.close()
            raise RuntimeError("simulated post-commit connection failure")

        with mock.patch.object(db, "write_transaction", side_effect=raise_after_commit_and_close):
            with self.assertRaises(RuntimeError) as ctx:
                add_file_stream(
                    io.BytesIO(enc_bytes),
                    meta_bytes,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )
        self.assertIn("simulated post-commit connection failure", str(ctx.exception))

        enc_path = paths.files_dir / f"{fid}.enc"
        meta_path = paths.files_dir / f"{fid}.meta.json"
        self.assertTrue(enc_path.exists(), "Committed .enc was wrongly deleted!")
        self.assertTrue(meta_path.exists(), "Committed .meta.json was wrongly deleted!")
        self.assertEqual(enc_path.read_bytes(), enc_bytes)
        self.assertEqual(meta_path.read_bytes(), meta_bytes)
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])

        with closing(db.connect(self.storage_dir)) as fresh:
            row = db.find_file(fresh, fid, owner_id=self.owner_id)
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["sha256"], hashlib.sha256(enc_bytes).hexdigest())
            self.assertEqual(row["meta_sha256"], hashlib.sha256(meta_bytes).hexdigest())
            self.assertEqual(
                db.get_user_used_bytes(fresh, self.owner_id),
                len(enc_bytes) + len(meta_bytes) + len(other_eb) + len(other_mb),
            )

        # Retrieval succeeds and unrelated file is untouched.
        got = get_file(fid, self.out_dir, storage_dir=self.storage_dir, owner_id=self.owner_id)
        self.assertEqual(got.enc_path.read_bytes(), enc_bytes)
        self.assertEqual(got.meta_path.read_bytes(), meta_bytes)
        self.assertEqual((paths.files_dir / f"{other_id}.enc").read_bytes(), other_eb)
        self.assertEqual((paths.files_dir / f"{other_id}.meta.json").read_bytes(), other_mb)

    def test_post_commit_unverifiable_outcome_preserves_files_and_logs(self) -> None:
        """Test B: UNKNOWN commit state preserves files, surfaces error, and logs safely."""
        import io
        from contextlib import contextmanager

        paths = get_storage_paths(self.storage_dir)
        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid, payload=b"secret-plaintext-never-log")
        meta_bytes = make_meta_bytes(fid)
        real_tx = db.write_transaction
        real_find = db.find_file
        in_post_commit = False

        @contextmanager
        def raise_after_commit_and_close(conn: sqlite3.Connection):
            nonlocal in_post_commit
            with real_tx(conn):
                yield
            conn.close()
            in_post_commit = True
            raise RuntimeError("simulated post-commit failure with db outage")

        def fail_lookup(*args: object, **kwargs: object) -> object:
            if in_post_commit:
                raise sqlite3.OperationalError("database unavailable during verification")
            return real_find(*args, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(db, "write_transaction", side_effect=raise_after_commit_and_close), \
             mock.patch.object(db, "find_file", side_effect=fail_lookup), \
             self.assertLogs("vaultnest_storage.storage", level="CRITICAL") as log_ctx:
            with self.assertRaises(RuntimeError) as ctx:
                add_file_stream(
                    io.BytesIO(enc_bytes),
                    meta_bytes,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )

        self.assertIn("simulated post-commit failure with db outage", str(ctx.exception))
        # Published files must stay intact rather than risking data loss.
        self.assertTrue((paths.files_dir / f"{fid}.enc").exists())
        self.assertTrue((paths.files_dir / f"{fid}.meta.json").exists())
        self.assertEqual((paths.files_dir / f"{fid}.enc").read_bytes(), enc_bytes)
        self.assertEqual((paths.files_dir / f"{fid}.meta.json").read_bytes(), meta_bytes)
        joined = "\n".join(log_ctx.output)
        self.assertIn(fid, joined)
        self.assertIn("UNKNOWN", joined)
        self.assertNotIn("secret-plaintext-never-log", joined)

    def test_confirmed_rollback_cleans_up_published_files_and_keeps_accounting(self) -> None:
        """Test C: Confirmed pre-commit rollback removes published files and temp files."""
        import io
        from contextlib import contextmanager

        paths = get_storage_paths(self.storage_dir)
        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid, payload=b"rollback-data")
        meta_bytes = make_meta_bytes(fid)

        @contextmanager
        def fail_before_commit(conn: sqlite3.Connection):
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                raise RuntimeError("simulated failure before commit")
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise

        with mock.patch.object(db, "write_transaction", side_effect=fail_before_commit):
            with self.assertRaises(RuntimeError):
                add_file_stream(
                    io.BytesIO(enc_bytes),
                    meta_bytes,
                    storage_dir=self.storage_dir,
                    owner_id=self.owner_id,
                )

        self.assertFalse((paths.files_dir / f"{fid}.enc").exists())
        self.assertFalse((paths.files_dir / f"{fid}.meta.json").exists())
        self.assertEqual(list(paths.files_dir.glob("*.tmp")), [])
        with closing(db.connect(self.storage_dir)) as fresh:
            self.assertIsNone(db.find_file(fresh, fid))
            self.assertEqual(db.get_user_used_bytes(fresh, self.owner_id), 0)

    def test_normal_upload_does_not_run_fallback_verification_or_extra_connects(self) -> None:
        """Test D: Successful upload performs zero recovery lookups or extra DB connections."""
        import io

        fid = secrets.token_hex(16)
        enc_bytes = make_enc_container(fid, payload=b"happy-path")
        meta_bytes = make_meta_bytes(fid)
        real_connect = db.connect
        real_find = db.find_file

        with mock.patch.object(db, "connect", wraps=real_connect) as spy_connect, \
             mock.patch.object(db, "find_file", wraps=real_find) as spy_find:
            rec = add_file_stream(
                io.BytesIO(enc_bytes),
                meta_bytes,
                storage_dir=self.storage_dir,
                owner_id=self.owner_id,
            )

        self.assertEqual(rec.file_id, fid)
        # 1 connect in fast-fail pre-check + 1 connect in commit_staged_enc; no recovery connect.
        self.assertEqual(spy_connect.call_count, 2)
        # 1 find_file in fast-fail pre-check + 1 duplicate check inside commit_staged_enc; no recovery lookup.
        self.assertEqual(spy_find.call_count, 2)


if __name__ == "__main__":
    unittest.main()

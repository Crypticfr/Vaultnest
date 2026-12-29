"""unittest suite for vaultnest_storage/db.py (Python 3.11+, stdlib only)."""

from __future__ import annotations

import base64
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from vaultnest_storage import db  # noqa: E402
from vaultnest_storage.db import (  # noqa: E402
    SCHEMA_VERSION,
    MigrationError,
    connect,
    delete_file,
    find_file,
    init_db,
    insert_file,
    list_files,
)


def create_test_user(
    conn: sqlite3.Connection,
    user_id: str,
    username: str,
    quota_bytes: int = 10 * 1024 * 1024,
) -> None:
    wrapped = json.dumps(
        {
            "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
            "ciphertext": base64.b64encode(b"c" * 48).decode("ascii"),
        }
    )
    db.create_user(
        conn,
        user_id=user_id,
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


class VaultNestDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_dir = Path(self._tmp.name) / "nested" / "storage"
        init_db(self.db_dir)
        self.conn = connect(self.db_dir)
        self.owner_id = "0123456789abcdef0123456789abcdef"
        create_test_user(self.conn, self.owner_id, "alice")

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def test_connect_creates_db_and_empty_queries(self) -> None:
        db_path = self.db_dir / "vaultnest.db"
        self.assertTrue(db_path.exists())
        self.assertEqual(db_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.conn.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertEqual(self.conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(self.conn.execute("PRAGMA synchronous").fetchone()[0], 2)  # FULL
        self.assertEqual(list_files(self.conn), [])
        self.assertIsNone(find_file(self.conn, "a" * 32))
        self.assertFalse(delete_file(self.conn, "a" * 32))

        # connect() must refuse an uninitialized dir without creating a file.
        missing_dir = Path(self._tmp.name) / "uninit"
        missing_dir.mkdir()
        with self.assertRaises(sqlite3.OperationalError):
            connect(missing_dir)
        self.assertFalse((missing_dir / "vaultnest.db").exists())

    def test_migrations_and_schema_version_guards(self) -> None:
        def _make_v1_db(path: Path, with_row: bool) -> None:
            path.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(path / "vaultnest.db")) as legacy:
                with legacy:
                    legacy.execute(
                        """
                        CREATE TABLE files (
                            file_id     TEXT PRIMARY KEY CHECK (length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*'),
                            stored_size INTEGER NOT NULL CHECK (stored_size > 0),
                            sha256      TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                            meta_size   INTEGER NOT NULL CHECK (meta_size > 0),
                            meta_sha256 TEXT NOT NULL CHECK (length(meta_sha256) = 64 AND meta_sha256 NOT GLOB '*[^0-9a-f]*'),
                            uploaded_at TEXT NOT NULL
                        ) STRICT
                        """
                    )
                    if with_row:
                        legacy.execute(
                            "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?)",
                            ("1" * 32, 120, "a" * 64, 55, "b" * 64, "2026-12-20T00:00:00Z"),
                        )

        # 1. Empty v1 DB upgrades automatically to v2.
        empty_v1 = Path(self._tmp.name) / "empty_v1"
        _make_v1_db(empty_v1, with_row=False)
        init_db(empty_v1)
        c = connect(empty_v1)
        try:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            cols = {row[1] for row in c.execute("PRAGMA table_info(files)").fetchall()}
            self.assertIn("owner_id", cols)
        finally:
            c.close()

        # 2. Non-empty v1 DB refuses migration without explicit owner_id.
        data_v1 = Path(self._tmp.name) / "data_v1"
        _make_v1_db(data_v1, with_row=True)
        with self.assertRaises(MigrationError):
            init_db(data_v1)

        # 3. Non-empty v1 DB refuses nonexistent owner_id and leaves files intact.
        with self.assertRaises(MigrationError):
            init_db(data_v1, legacy_owner_id=self.owner_id)
        with closing(sqlite3.connect(data_v1 / "vaultnest.db")) as check:
            self.assertEqual(check.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)
            self.assertEqual(check.execute("PRAGMA user_version").fetchone()[0], 0)

        # 4. Creating the target user then migrating succeeds and assigns ownership.
        with closing(sqlite3.connect(data_v1 / "vaultnest.db")) as seed:
            seed.row_factory = sqlite3.Row
            create_test_user(seed, self.owner_id, "alice")
        init_db(data_v1, legacy_owner_id=self.owner_id)
        with closing(connect(data_v1)) as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            rows = list_files(c, owner_id=self.owner_id)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["file_id"], "1" * 32)
            self.assertEqual(rows[0]["owner_id"], self.owner_id)
            self.assertEqual(rows[0]["stored_size"], 120)

        # 5. Pre-versioned v2 DB (has owner_id, user_version=0) gets stamped to SCHEMA_VERSION.
        pre_v2 = Path(self._tmp.name) / "pre_v2"
        init_db(pre_v2)
        with closing(sqlite3.connect(pre_v2 / "vaultnest.db")) as stamp:
            with stamp:
                stamp.execute("PRAGMA user_version = 0")
        init_db(pre_v2)
        with closing(connect(pre_v2)) as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)

        # 6. Newer schema version is rejected instead of downgraded/corrupted.
        future_dir = Path(self._tmp.name) / "future_db"
        init_db(future_dir)
        with closing(sqlite3.connect(future_dir / "vaultnest.db")) as bump:
            with bump:
                bump.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 10}")
        with self.assertRaises(MigrationError):
            init_db(future_dir)

    def test_insert_list_ordering_and_find(self) -> None:
        id_early = "0" * 32
        id_mid = "a" * 32
        id_late = "f" * 32

        # Insert out of chronological order to verify ORDER BY uploaded_at.
        insert_file(self.conn, id_mid, self.owner_id, 200, "2" * 64, 60, "8" * 64, "2026-12-25T12:00:00Z")
        insert_file(self.conn, id_early, self.owner_id, 100, "1" * 64, 50, "7" * 64, "2026-12-25T10:00:00Z")
        insert_file(self.conn, id_late, self.owner_id, 300, "3" * 64, 70, "9" * 64, "2026-12-25T14:00:00Z")

        rows = list_files(self.conn, owner_id=self.owner_id)
        self.assertEqual([row["file_id"] for row in rows], [id_early, id_mid, id_late])
        self.assertEqual(db.get_user_used_bytes(self.conn, self.owner_id), 780)

        found = find_file(self.conn, id_mid, owner_id=self.owner_id)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(
            dict(found),
            {
                "file_id": id_mid,
                "owner_id": self.owner_id,
                "stored_size": 200,
                "sha256": "2" * 64,
                "meta_size": 60,
                "meta_sha256": "8" * 64,
                "uploaded_at": "2026-12-25T12:00:00Z",
            },
        )
        self.assertIsNone(find_file(self.conn, "9" * 32))

    def test_duplicate_id_rejected(self) -> None:
        fid = "0123456789abcdef0123456789abcdef"
        insert_file(self.conn, fid, self.owner_id, 100, "a" * 64, 50, "b" * 64, "2026-12-25T10:00:00Z")

        with self.assertRaises(sqlite3.IntegrityError):
            insert_file(self.conn, fid, self.owner_id, 999, "c" * 64, 99, "d" * 64, "2026-12-25T11:00:00Z")

        rows = list_files(self.conn)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["stored_size"], 100)

    def test_constraint_failures_including_uppercase_and_non_hex(self) -> None:
        valid_id = "0123456789abcdef0123456789abcdef"
        valid_owner = self.owner_id
        valid_sha = "a" * 64
        valid_meta_sha = "f" * 64
        valid_ts = "2026-12-25T10:00:00Z"

        bad_cases: list[tuple[str, tuple[object, ...]]] = [
            ("short file_id", ("a" * 31, valid_owner, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("long file_id", ("a" * 33, valid_owner, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("uppercase file_id", ("A" * 32, valid_owner, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("non-hex file_id", ("g" * 32, valid_owner, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("unknown owner FK", (valid_id, "b" * 32, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("stored_size zero", (valid_id, valid_owner, 0, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("stored_size negative", (valid_id, valid_owner, -1, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("short sha256", (valid_id, valid_owner, 100, "a" * 63, 50, valid_meta_sha, valid_ts)),
            ("long sha256", (valid_id, valid_owner, 100, "a" * 65, 50, valid_meta_sha, valid_ts)),
            ("uppercase sha256", (valid_id, valid_owner, 100, "A" * 64, 50, valid_meta_sha, valid_ts)),
            ("non-hex sha256", (valid_id, valid_owner, 100, "z" * 64, 50, valid_meta_sha, valid_ts)),
            ("meta_size zero", (valid_id, valid_owner, 100, valid_sha, 0, valid_meta_sha, valid_ts)),
            ("meta_size negative", (valid_id, valid_owner, 100, valid_sha, -5, valid_meta_sha, valid_ts)),
            ("short meta_sha256", (valid_id, valid_owner, 100, valid_sha, 50, "f" * 63, valid_ts)),
            ("long meta_sha256", (valid_id, valid_owner, 100, valid_sha, 50, "f" * 65, valid_ts)),
            ("uppercase meta_sha256", (valid_id, valid_owner, 100, valid_sha, 50, "F" * 64, valid_ts)),
            ("non-hex meta_sha256", (valid_id, valid_owner, 100, valid_sha, 50, "y" * 64, valid_ts)),
            ("null uploaded_at", (valid_id, valid_owner, 100, valid_sha, 50, valid_meta_sha, None)),
            ("strict int type", (valid_id, valid_owner, "not-int", valid_sha, 50, valid_meta_sha, valid_ts)),
            ("strict text type", (123, valid_owner, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
        ]

        for label, args in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(sqlite3.IntegrityError):
                    insert_file(self.conn, *args)  # type: ignore[arg-type]

        self.assertEqual(list_files(self.conn), [])

    def test_persistence_across_reconnect_and_delete(self) -> None:
        id1 = "1" * 32
        id2 = "2" * 32
        other_owner = "f" * 32
        create_test_user(self.conn, other_owner, "bob")

        insert_file(self.conn, id1, self.owner_id, 100, "a" * 64, 40, "b" * 64, "2026-12-25T10:00:00Z")
        insert_file(self.conn, id2, self.owner_id, 200, "c" * 64, 50, "d" * 64, "2026-12-25T11:00:00Z")

        self.conn.close()
        self.conn = connect(self.db_dir)
        self.assertEqual([row["file_id"] for row in list_files(self.conn)], [id1, id2])
        self.assertEqual(list_files(self.conn, owner_id=other_owner), [])
        self.assertIsNone(find_file(self.conn, id1, owner_id=other_owner))
        self.assertFalse(delete_file(self.conn, id1, owner_id=other_owner))

        self.assertTrue(delete_file(self.conn, id1, owner_id=self.owner_id))
        self.assertFalse(delete_file(self.conn, id1))
        self.assertFalse(delete_file(self.conn, "9" * 32))
        self.assertIsNone(find_file(self.conn, id1))

        self.conn.close()
        self.conn = connect(self.db_dir)
        self.assertEqual([row["file_id"] for row in list_files(self.conn)], [id2])

    def test_users_sessions_and_server_secret(self) -> None:
        # User lookup + constraints
        user = db.find_user_by_username(self.conn, "alice")
        self.assertIsNotNone(user)
        assert user is not None
        self.assertEqual(user["user_id"], self.owner_id)
        self.assertEqual(user["index_version"], 0)

        with self.assertRaises(sqlite3.IntegrityError):
            create_test_user(self.conn, "e" * 32, "alice")  # duplicate username
        with self.assertRaises(sqlite3.IntegrityError):
            create_test_user(self.conn, "e" * 32, "Alice")  # uppercase blocked

        # Session lifecycle + lazy expiration cleanup
        tok_live = "a" * 64
        tok_old = "b" * 64
        db.create_session(self.conn, tok_live, self.owner_id, "2026-12-25T10:00:00Z", "2026-12-30T10:00:00Z")
        db.create_session(self.conn, tok_old, self.owner_id, "2026-12-20T10:00:00Z", "2026-12-21T10:00:00Z")

        self.assertIsNotNone(db.find_active_session(self.conn, tok_live, "2026-12-25T12:00:00Z"))
        self.assertIsNone(db.find_active_session(self.conn, tok_old, "2026-12-25T12:00:00Z"))
        self.assertEqual(db.delete_expired_sessions(self.conn, "2026-12-25T12:00:00Z"), 1)
        self.assertTrue(db.delete_session(self.conn, tok_live))
        self.assertFalse(db.delete_session(self.conn, tok_live))

        # Persisted server secret is stable across calls
        s1 = db.get_or_create_server_secret(self.conn, "fake_kdf_secret")
        s2 = db.get_or_create_server_secret(self.conn, "fake_kdf_secret")
        self.assertEqual(len(s1), 32)
        self.assertEqual(s1, s2)

    def test_injection_style_inputs_treated_as_data(self) -> None:
        fid = "a" * 32
        insert_file(self.conn, fid, self.owner_id, 100, "1" * 64, 50, "2" * 64, "2026-12-25T10:00:00Z")
        payload = "' OR 1=1 --"

        self.assertIsNone(find_file(self.conn, payload))
        self.assertFalse(delete_file(self.conn, payload))
        with self.assertRaises(sqlite3.IntegrityError):
            insert_file(self.conn, payload, self.owner_id, 100, "1" * 64, 50, "2" * 64, "2026-12-25T11:00:00Z")

        # Existing row must remain completely unaffected.
        rows = list_files(self.conn)
        self.assertEqual([row["file_id"] for row in rows], [fid])


if __name__ == "__main__":
    unittest.main()

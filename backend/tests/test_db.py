"""unittest suite for vaultnest_storage/db.py (Python 3.11+, stdlib only)."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from vaultnest_storage.db import (  # noqa: E402
    connect,
    delete_file,
    find_file,
    insert_file,
    list_files,
)


class VaultNestDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_dir = Path(self._tmp.name) / "nested" / "storage"
        self.conn = connect(self.db_dir)

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def test_connect_creates_db_and_empty_queries(self) -> None:
        self.assertTrue((self.db_dir / "vaultnest.db").exists())
        self.assertEqual(list_files(self.conn), [])
        self.assertIsNone(find_file(self.conn, "a" * 32))
        self.assertFalse(delete_file(self.conn, "a" * 32))

    def test_insert_list_ordering_and_find(self) -> None:
        id_early = "0" * 32
        id_mid = "a" * 32
        id_late = "f" * 32

        # Insert out of chronological order to verify ORDER BY uploaded_at.
        insert_file(self.conn, id_mid, 200, "2" * 64, 60, "8" * 64, "2026-12-25T12:00:00Z")
        insert_file(self.conn, id_early, 100, "1" * 64, 50, "7" * 64, "2026-12-25T10:00:00Z")
        insert_file(self.conn, id_late, 300, "3" * 64, 70, "9" * 64, "2026-12-25T14:00:00Z")

        rows = list_files(self.conn)
        self.assertEqual([row["file_id"] for row in rows], [id_early, id_mid, id_late])

        found = find_file(self.conn, id_mid)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(
            dict(found),
            {
                "file_id": id_mid,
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
        insert_file(self.conn, fid, 100, "a" * 64, 50, "b" * 64, "2026-12-25T10:00:00Z")

        with self.assertRaises(sqlite3.IntegrityError):
            insert_file(self.conn, fid, 999, "c" * 64, 99, "d" * 64, "2026-12-25T11:00:00Z")

        rows = list_files(self.conn)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["stored_size"], 100)

    def test_constraint_failures_including_uppercase_and_non_hex(self) -> None:
        valid_id = "0123456789abcdef0123456789abcdef"
        valid_sha = "a" * 64
        valid_meta_sha = "f" * 64
        valid_ts = "2026-12-25T10:00:00Z"

        bad_cases: list[tuple[str, tuple[object, ...]]] = [
            ("short file_id", ("a" * 31, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("long file_id", ("a" * 33, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("uppercase file_id", ("A" * 32, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("non-hex file_id", ("g" * 32, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("stored_size zero", (valid_id, 0, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("stored_size negative", (valid_id, -1, valid_sha, 50, valid_meta_sha, valid_ts)),
            ("short sha256", (valid_id, 100, "a" * 63, 50, valid_meta_sha, valid_ts)),
            ("long sha256", (valid_id, 100, "a" * 65, 50, valid_meta_sha, valid_ts)),
            ("uppercase sha256", (valid_id, 100, "A" * 64, 50, valid_meta_sha, valid_ts)),
            ("non-hex sha256", (valid_id, 100, "z" * 64, 50, valid_meta_sha, valid_ts)),
            ("meta_size zero", (valid_id, 100, valid_sha, 0, valid_meta_sha, valid_ts)),
            ("meta_size negative", (valid_id, 100, valid_sha, -5, valid_meta_sha, valid_ts)),
            ("short meta_sha256", (valid_id, 100, valid_sha, 50, "f" * 63, valid_ts)),
            ("long meta_sha256", (valid_id, 100, valid_sha, 50, "f" * 65, valid_ts)),
            ("uppercase meta_sha256", (valid_id, 100, valid_sha, 50, "F" * 64, valid_ts)),
            ("non-hex meta_sha256", (valid_id, 100, valid_sha, 50, "y" * 64, valid_ts)),
            ("null uploaded_at", (valid_id, 100, valid_sha, 50, valid_meta_sha, None)),
            ("strict int type", (valid_id, "not-int", valid_sha, 50, valid_meta_sha, valid_ts)),
            ("strict text type", (123, 100, valid_sha, 50, valid_meta_sha, valid_ts)),
        ]

        for label, args in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(sqlite3.IntegrityError):
                    insert_file(self.conn, *args)  # type: ignore[arg-type]

        self.assertEqual(list_files(self.conn), [])

    def test_persistence_across_reconnect_and_delete(self) -> None:
        id1 = "1" * 32
        id2 = "2" * 32
        insert_file(self.conn, id1, 100, "a" * 64, 40, "b" * 64, "2026-12-25T10:00:00Z")
        insert_file(self.conn, id2, 200, "c" * 64, 50, "d" * 64, "2026-12-25T11:00:00Z")

        self.conn.close()
        self.conn = connect(self.db_dir)
        self.assertEqual([row["file_id"] for row in list_files(self.conn)], [id1, id2])

        self.assertTrue(delete_file(self.conn, id1))
        self.assertFalse(delete_file(self.conn, id1))
        self.assertFalse(delete_file(self.conn, "9" * 32))
        self.assertIsNone(find_file(self.conn, id1))

        self.conn.close()
        self.conn = connect(self.db_dir)
        self.assertEqual([row["file_id"] for row in list_files(self.conn)], [id2])

    def test_injection_style_inputs_treated_as_data(self) -> None:
        fid = "a" * 32
        insert_file(self.conn, fid, 100, "1" * 64, 50, "2" * 64, "2026-12-25T10:00:00Z")
        payload = "' OR 1=1 --"

        self.assertIsNone(find_file(self.conn, payload))
        self.assertFalse(delete_file(self.conn, payload))
        with self.assertRaises(sqlite3.IntegrityError):
            insert_file(self.conn, payload, 100, "1" * 64, 50, "2" * 64, "2026-12-25T11:00:00Z")

        # Existing row must remain completely unaffected.
        rows = list_files(self.conn)
        self.assertEqual([row["file_id"] for row in rows], [fid])


if __name__ == "__main__":
    unittest.main()

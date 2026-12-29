"""Thin command-line interface for the VaultNest storage layer.

Signal handlers (SIGINT/SIGTERM) are installed ONLY here so the reusable
storage library never overrides signal management in hosts such as Uvicorn.
Requires Python 3.11+.
"""

from __future__ import annotations

import argparse
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from types import FrameType

from . import db
from .atomic import StorageError, cleanup_active_temp_files
from .storage import (
    DEFAULT_STORAGE_DIR,
    add_file,
    delete_file,
    get_file,
    import_legacy_records,
    scan_files,
)


def _install_signal_handlers() -> None:
    """Install SIGINT/SIGTERM cleanup handlers for CLI invocations only."""

    def _handle_signal(signum: int, _frame: FrameType | None) -> None:
        cleanup_active_temp_files()
        exit_code = 130 if signum == signal.SIGINT else 143
        raise SystemExit(exit_code)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)


def _add_storage_dir_arg(parser: argparse.ArgumentParser, *, is_root: bool = False) -> None:
    """Define --storage-dir once so it works before or after the subcommand."""
    parser.add_argument(
        "--storage-dir",
        default=str(DEFAULT_STORAGE_DIR) if is_root else argparse.SUPPRESS,
        help=f"Storage root directory (default: ./{DEFAULT_STORAGE_DIR})",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultnest-storage",
        description="VaultNest opaque encrypted-file storage CLI (no decryption).",
    )
    _add_storage_dir_arg(parser, is_root=True)

    subparsers = parser.add_subparsers(dest="command", required=True)

    add_parser = subparsers.add_parser(
        "add",
        help="Store an encrypted .enc file and its .meta.json metadata.",
    )
    add_parser.add_argument("enc_file", metavar="enc-file", help="Path to the .enc file.")
    add_parser.add_argument("meta_file", metavar="meta-file", help="Path to the .meta.json file.")
    add_parser.add_argument(
        "--owner",
        required=True,
        metavar="user-id",
        help="Owner account ID (32-char lowercase hex).",
    )
    _add_storage_dir_arg(add_parser)

    list_parser = subparsers.add_parser(
        "list",
        help="List stored file IDs, stored sizes, and upload times.",
    )
    _add_storage_dir_arg(list_parser)

    get_parser = subparsers.add_parser(
        "get",
        help="Retrieve and SHA-256-verify a stored .enc and .meta.json pair.",
    )
    get_parser.add_argument("file_id", metavar="file-id", help="32-char lowercase hex file ID.")
    get_parser.add_argument("--out", required=True, help="Output directory.")
    _add_storage_dir_arg(get_parser)

    delete_parser = subparsers.add_parser(
        "delete",
        help="Delete a stored file (or clean up leftover incomplete files).",
    )
    delete_parser.add_argument("file_id", metavar="file-id", help="32-char lowercase hex file ID.")
    _add_storage_dir_arg(delete_parser)

    migrate_parser = subparsers.add_parser(
        "migrate",
        help="Initialize or migrate vaultnest.db to the current schema version.",
    )
    migrate_parser.add_argument(
        "--owner",
        default=None,
        metavar="user-id",
        help="Explicit owner account ID (32-char lowercase hex) for legacy unowned files.",
    )
    _add_storage_dir_arg(migrate_parser)

    import_parser = subparsers.add_parser(
        "import-legacy",
        help="Verify and import legacy records/*.server.json entries into SQLite.",
    )
    import_parser.add_argument(
        "--owner",
        required=True,
        metavar="user-id",
        help="Owner account ID (32-char lowercase hex) assigned to imported files.",
    )
    _add_storage_dir_arg(import_parser)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX process exit code."""
    _install_signal_handlers()
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "add":
            record = add_file(
                args.enc_file,
                args.meta_file,
                storage_dir=args.storage_dir,
                owner_id=args.owner,
            )
            print(f"Stored file ID: {record.file_id}")
            print(f"Stored size:    {record.stored_size} bytes")
            print(f"SHA-256 (.enc): {record.sha256}")
            print(f"SHA-256 (meta): {record.meta_sha256}")
            print(f"Uploaded at:    {record.uploaded_at}")
            return 0

        if args.command == "list":
            records, errors = scan_files(storage_dir=args.storage_dir)
            if records:
                print(f"{'FILE ID':<32}  {'SIZE (BYTES)':>12}  UPLOADED AT")
                for rec in records:
                    print(f"{rec.file_id:<32}  {rec.stored_size:>12}  {rec.uploaded_at}")
            elif not errors:
                print("No stored files.")
            for err in errors:
                print(
                    f"Error [{err.code}] {err.name}: {err.message}",
                    file=sys.stderr,
                )
            return 1 if errors else 0

        if args.command == "get":
            result = get_file(args.file_id, args.out, storage_dir=args.storage_dir)
            print(f"Verified and wrote: {result.enc_path}")
            print(f"Verified and wrote: {result.meta_path}")
            print(f"Stored size:        {result.stored_size} bytes")
            print(f"SHA-256 (.enc):     {result.sha256}")
            print(f"SHA-256 (meta):     {result.meta_sha256}")
            return 0

        if args.command == "delete":
            result = delete_file(args.file_id, storage_dir=args.storage_dir)
            if result.was_incomplete:
                print(f"Deleted incomplete entry for file ID: {result.file_id}")
            else:
                print(f"Deleted file ID: {result.file_id}")
            return 0

        if args.command == "migrate":
            db_path = db.init_db(Path(args.storage_dir), legacy_owner_id=args.owner)
            print(f"Database ready (schema v{db.SCHEMA_VERSION}): {db_path}")
            return 0

        if args.command == "import-legacy":
            result = import_legacy_records(args.storage_dir, owner_id=args.owner)
            print(f"Imported:           {result.imported}")
            print(f"Skipped duplicates: {result.skipped_duplicates}")
            for err in result.errors:
                print(
                    f"Error [{err.code}] {err.name}: {err.message}",
                    file=sys.stderr,
                )
            return 1 if result.errors else 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except db.MigrationError as exc:
        print(f"Error [MIGRATION_ERROR]: {exc}", file=sys.stderr)
        return 1
    except StorageError as exc:
        print(f"Error [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error [IO_ERROR]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Consistent online SQLite backup, including committed WAL content."""
import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    source = args.source.expanduser().resolve(strict=True)
    destination = args.destination.expanduser()
    os.umask(0o077)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10)) as source_db:
            with closing(sqlite3.connect(destination, timeout=10)) as target_db:
                source_db.backup(target_db)
                assert target_db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    print(f"备份已保存：{destination}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Apply the additive schema update to a private web SQLite database."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import audit


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("database", type=Path)
    parser.add_argument("--node", default="113")
    args = parser.parse_args()
    audit.migrate(args.database.expanduser(), args.node)
    print(f"迁移完成：{args.database}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3

import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys


PAGE_SIZE = 4096
DELETED_ROW = {"id": 2, "body": "DELETED-ROW-CONTROLLED-FIXTURE"}
VISIBLE_ROWS = [{"id": 1, "body": "KEEP-ROW-CONTROLLED-FIXTURE"}]
ALL_ROWS = VISIBLE_ROWS + [DELETED_ROW]


def create_delete_fixture(database: Path) -> None:
    connection = sqlite3.connect(database)
    connection.execute(f"PRAGMA page_size={PAGE_SIZE}")
    mode = connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
    if mode.lower() != "delete":
        raise RuntimeError(f"failed to set DELETE journal mode: {mode}")
    connection.execute(
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO messages (id, body) VALUES (?, ?)",
        [(row["id"], row["body"]) for row in ALL_ROWS],
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    connection.execute("DELETE FROM messages WHERE id=?", (DELETED_ROW["id"],))
    os._exit(0)


def create_wal_fixture(database: Path) -> None:
    connection = sqlite3.connect(database)
    connection.execute(f"PRAGMA page_size={PAGE_SIZE}")
    mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    if mode.lower() != "wal":
        raise RuntimeError(f"failed to set WAL journal mode: {mode}")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute(
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO messages (id, body) VALUES (?, ?)",
        [(row["id"], row["body"]) for row in ALL_ROWS],
    )
    connection.commit()

    connection.execute("DELETE FROM messages WHERE id=?", (DELETED_ROW["id"],))
    connection.commit()
    os._exit(0)


def run_helper(mode: str, database: Path) -> None:
    command = [sys.executable, str(Path(__file__).resolve()), "--helper", mode, str(database)]
    subprocess.run(command, check=True)


def find_offsets(data: bytes, needle: bytes) -> list[int]:
    offsets = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            return offsets
        offsets.append(offset)
        start = offset + 1


def payload_occurrences(output: Path, payload: str, file_names: list[str]) -> list[dict]:
    needle = payload.encode("utf-8")
    occurrences = []
    for file_name in sorted(file_names):
        path = output / file_name
        if not path.is_file():
            continue
        data = path.read_bytes()
        for offset in find_offsets(data, needle):
            occurrences.append(
                {
                    "file": path.name,
                    "offset": offset,
                    "length": len(needle),
                }
            )
    return occurrences


def parse_delete_journal(path: Path) -> list[dict]:
    data = path.read_bytes()
    if len(data) < 28:
        raise RuntimeError("rollback journal is shorter than its header")
    page_size = int.from_bytes(data[24:28], "big")
    if page_size == 0:
        page_size = PAGE_SIZE
    record_size = 4 + page_size + 4
    records = []
    offset = 28
    while offset + record_size <= len(data):
        page_number = int.from_bytes(data[offset : offset + 4], "big")
        records.append(
            {
                "page_number": page_number,
                "page_content_offset": offset + 4,
                "page_size": page_size,
                "record_offset": offset,
            }
        )
        offset += record_size
    return records


def parse_wal(path: Path) -> tuple[int, list[dict]]:
    data = path.read_bytes()
    if len(data) < 32:
        raise RuntimeError("WAL is shorter than its header")
    magic = int.from_bytes(data[:4], "big")
    if magic not in (0x377F0682, 0x377F0683):
        raise RuntimeError(f"invalid WAL magic: 0x{magic:x}")
    page_size = int.from_bytes(data[8:12], "big")
    if page_size == 0:
        page_size = 65536
    frame_size = 24 + page_size
    frames = []
    offset = 32
    frame_index = 0
    while offset + frame_size <= len(data):
        page_number = int.from_bytes(data[offset : offset + 4], "big")
        commit_database_pages = int.from_bytes(data[offset + 4 : offset + 8], "big")
        frames.append(
            {
                "frame_index": frame_index,
                "frame_offset": offset,
                "page_number": page_number,
                "commit_database_pages": commit_database_pages,
                "page_content_offset": offset + 24,
                "page_size": page_size,
            }
        )
        offset += frame_size
        frame_index += 1
    return page_size, frames


def build_ground_truth(output: Path) -> dict:
    delete_database = output / "delete.db"
    delete_journal = output / "delete.db-journal"
    wal_database = output / "wal.db"
    wal_file = output / "wal.db-wal"
    wal_shm = output / "wal.db-shm"

    required = [
        delete_database,
        delete_journal,
        wal_database,
        wal_file,
        wal_shm,
    ]
    missing = [path.name for path in required if not path.is_file()]
    if missing:
        raise RuntimeError(f"fixture files are missing: {', '.join(missing)}")

    delete_records = parse_delete_journal(delete_journal)
    if not delete_records:
        raise RuntimeError("rollback journal has no page records")
    wal_page_size, wal_frames = parse_wal(wal_file)
    if not wal_frames:
        raise RuntimeError("WAL has no frames")

    return {
        "schema_version": "1.0",
        "generator": "controlled-sqlite-fixtures",
        "fixtures": {
            "delete-journal": {
                "journal_mode": "DELETE",
                "rollback_journal_status": "DELETE",
                "database": delete_database.name,
                "sidecars": [delete_journal.name],
                "page_size": PAGE_SIZE,
                "journal_records": delete_records,
                "known_deleted_rows": [DELETED_ROW],
                "expected_visible_rows": VISIBLE_ROWS,
                "expected_recovered_rows": [DELETED_ROW],
                "payload_occurrences": payload_occurrences(
                    output,
                    DELETED_ROW["body"],
                    [delete_database.name, delete_journal.name],
                ),
            },
            "wal": {
                "journal_mode": "WAL",
                "database": wal_database.name,
                "sidecars": [wal_file.name, wal_shm.name],
                "page_size": wal_page_size,
                "wal_frames": wal_frames,
                "known_deleted_rows": [DELETED_ROW],
                "expected_visible_rows": VISIBLE_ROWS,
                "expected_recovered_rows": [DELETED_ROW],
                "payload_occurrences": payload_occurrences(
                    output,
                    DELETED_ROW["body"],
                    [wal_database.name, wal_file.name, wal_shm.name],
                ),
            },
        },
    }


def generate(output: Path) -> None:
    output = output.resolve()
    if output.exists():
        raise RuntimeError(f"output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir()

    try:
        run_helper("delete", output / "delete.db")
        run_helper("wal", output / "wal.db")
        ground_truth = build_ground_truth(output)
        ground_truth_path = output / "ground-truth.json"
        ground_truth_path.write_text(
            json.dumps(ground_truth, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except Exception:
        shutil.rmtree(output)
        raise


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate controlled DELETE-journal and WAL SQLite fixtures."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--helper", choices=("delete", "wal"))
    parser.add_argument("database", nargs="?", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.helper:
        if args.database is None:
            raise RuntimeError("--helper requires a database path")
        if args.helper == "delete":
            create_delete_fixture(args.database)
        else:
            create_wal_fixture(args.database)
        return 0

    if args.output is None:
        raise RuntimeError("--output is required")
    generate(args.output)
    return 0


if __name__ == "__main__":
    main()

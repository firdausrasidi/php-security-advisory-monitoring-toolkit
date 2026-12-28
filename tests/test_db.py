import json
import sqlite3

import pytest

from psamt import db


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    path = tmp_path / "nested" / "psamt-test.db"
    monkeypatch.setattr(db, "DB_PATH", path)
    return path


def test_connect_creates_parent_database_and_schema(temp_db):
    assert not temp_db.parent.exists()
    assert not temp_db.exists()

    conn = db.connect()
    try:
        assert temp_db.parent.is_dir()
        assert temp_db.is_file()

        row = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = 'scans'"
        ).fetchone()
        assert row is not None

        columns = [
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        ]
        assert columns == [
            "id",
            "created_at",
            "hostname",
            "payload",
        ]
    finally:
        conn.close()


def test_connect_repeated_initialization_preserves_data(temp_db):
    payload = {
        "schema_version": "1.0",
        "system": {"hostname": "host-a"},
    }
    scan_id = db.save_scan(payload)

    conn = db.connect()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scans "
            "(id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "hostname TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()

    saved = db.get_scan(scan_id)
    assert saved is not None
    assert json.loads(saved["payload"]) == payload


def test_save_and_get_scan_round_trip(temp_db):
    payload = {
        "scan_id": 0,
        "system": {"hostname": "web-01"},
        "php": {"version": "8.4.27"},
        "findings": [{"rule_id": "PHP-000"}],
    }

    scan_id = db.save_scan(payload)

    assert isinstance(scan_id, int)
    assert scan_id > 0

    saved = db.get_scan(scan_id)
    assert saved is not None
    assert saved["id"] == scan_id
    assert saved["hostname"] == "web-01"
    assert saved["created_at"]
    assert json.loads(saved["payload"]) == payload


def test_save_scan_uses_unknown_hostname_fallback(temp_db):
    payload = {"findings": []}

    missing_system_id = db.save_scan(payload)
    empty_system_id = db.save_scan({"system": {}})

    first = db.get_scan(missing_system_id)
    second = db.get_scan(empty_system_id)

    assert first is not None
    assert second is not None
    assert first["hostname"] == "unknown"
    assert second["hostname"] == "unknown"


def test_json_payload_persists_across_connections(temp_db):
    payload = {
        "system": {"hostname": "host-persist"},
        "nested": {"items": [1, 2, 3]},
        "text": "unicode: é",
    }

    scan_id = db.save_scan(payload)
    first_read = db.get_scan(scan_id)
    second_read = db.get_scan(scan_id)
    listed = db.list_scans()

    assert first_read is not None
    assert second_read is not None
    assert json.loads(first_read["payload"]) == payload
    assert json.loads(second_read["payload"]) == payload
    assert len(listed) == 1
    assert json.loads(listed[0]["payload"]) == payload


def test_list_scans_empty_database(temp_db):
    assert db.list_scans() == []


def test_list_scans_order_limit_and_payload_preservation(temp_db):
    ids = []
    for index in range(3):
        payload = {
            "system": {"hostname": f"host-{index}"},
            "index": index,
        }
        ids.append(db.save_scan(payload))

    all_rows = db.list_scans()
    limited = db.list_scans(limit=2)

    assert [row["id"] for row in all_rows] == [
        ids[2],
        ids[1],
        ids[0],
    ]
    assert [row["id"] for row in limited] == [
        ids[2],
        ids[1],
    ]
    for row, expected_index in zip(
        all_rows,
        [2, 1, 0],
    ):
        assert json.loads(row["payload"])["index"] == expected_index
        assert row["hostname"] == f"host-{expected_index}"


def test_reading_from_nonexistent_database_creates_it(temp_db):
    assert not temp_db.exists()

    assert db.get_scan(1) is None
    assert temp_db.is_file()
    assert db.list_scans() == []


def test_invalid_database_path_raises_sqlite_error(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(db, "DB_PATH", tmp_path)

    with pytest.raises(sqlite3.OperationalError):
        db.connect()


def test_scan_functions_close_database_connections(
    temp_db,
    monkeypatch,
):
    real_connect = db.connect
    opened = []

    def tracking_connect():
        conn = real_connect()
        opened.append(conn)
        return conn

    monkeypatch.setattr(db, "connect", tracking_connect)

    scan_id = db.save_scan({"system": {"hostname": "host-close"}})
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened[-1].execute("SELECT 1")

    db.get_scan(scan_id)
    assert len(opened) == 2
    with pytest.raises(sqlite3.ProgrammingError):
        opened[-1].execute("SELECT 1")

    db.list_scans()
    assert len(opened) == 3
    with pytest.raises(sqlite3.ProgrammingError):
        opened[-1].execute("SELECT 1")

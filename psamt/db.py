import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.environ.get("PSAMT_DB", str(Path.home() / ".local/share/psamt/psamt.db")))

def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            hostname TEXT NOT NULL,
            payload TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn

def save_scan(payload: dict) -> int:
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO scans(hostname, payload) VALUES (?, ?)",
            (payload.get("system", {}).get("hostname", "unknown"), json.dumps(payload))
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()

def list_scans(limit: int = 20):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT id, created_at, hostname, payload FROM scans ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_scan(scan_id: int):
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Iterable, Optional, Tuple

SCHEMA = """

PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  event_type TEXT NOT NULL,
  username TEXT,
  method TEXT,
  dst_port INTEGER,
  raw TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON logs(src_ip);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_utc TEXT NOT NULL,
  alert_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  details TEXT NOT NULL,
  mitre_json TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  first_seen TEXT,
  last_seen TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_utc);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(src_ip);
"""


def connect(db_path: str) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    return conn

def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()

def insert_logs(conn: sqlite3.Connection, rows: Iterable[Tuple[str, str, str, Optional[str], Optional[str], Optional[int], str]]) -> int:
    rows_list = list(rows)
    if not rows_list:
        return 0
    cur = conn.executemany(
        "INSERT INTO logs (ts, src_ip, event_type, username, method, dst_port, raw) VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows_list,
    )
    conn.commit()
    return cur.rowcount if cur.rowcount != -1 else len(rows_list)

def insert_alert(conn: sqlite3.Connection, row: Tuple[str, str, str, str, str, str, int, Optional[str], Optional[str]]) -> None:
    conn.execute(
        "INSERT INTO alerts (created_utc, alert_type, severity, src_ip, details, mitre_json, risk_score, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        row,
    )
    conn.commit()

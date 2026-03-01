from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from typing import List

from . import db
from .parser import parse_line
from .detections import detect_bruteforce, detect_success_after_failures, detect_port_scan
from .config import AppConfig

def load_events_for_detection(conn: sqlite3.Connection) -> List[dict]:
    rows = conn.execute("SELECT ts, src_ip, event_type, username, method, dst_port FROM logs ORDER BY ts ASC").fetchall()
    events = []
    for r in rows:
        events.append({
            "ts": r["ts"],
            "src_ip": r["src_ip"],
            "event_type": r["event_type"],
            "username": r["username"],
            "method": r["method"],
            "dst_port": r["dst_port"],
        })
    return events

def ingest_log_file(conn: sqlite3.Connection, log_path: str | Path, ts_format: str) -> int:
    p = Path(log_path)
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        pe = parse_line(line, ts_format)
        if not pe:
            continue

        # normalize event_type
        if pe.event_type == "FAILED":
            event_type = "FAILED"
        elif pe.event_type == "LOGIN":
            event_type = "SUCCESS"
        elif pe.event_type == "PORT_PROBE":
            event_type = "PORT_PROBE"
        else:
            event_type = pe.event_type

        rows.append((pe.ts, pe.src_ip, event_type, pe.username, pe.method, pe.dst_port, pe.raw))
    return db.insert_logs(conn, rows)

def run_detections(conn: sqlite3.Connection, cfg: AppConfig) -> int:
    events = load_events_for_detection(conn)

    brute_cfg = cfg.detections.brute_force
    saf_cfg = cfg.detections.success_after_failures
    ps_cfg = cfg.detections.port_scan

    alerts = []
    alerts.extend(detect_bruteforce(events, brute_cfg.window_seconds, brute_cfg.fail_threshold, brute_cfg.technique))
    alerts.extend(detect_success_after_failures(events, saf_cfg.min_failures_before_success, saf_cfg.technique_sequence))
    alerts.extend(detect_port_scan(events, ps_cfg.window_seconds, ps_cfg.unique_ports_threshold, ps_cfg.technique))

    inserted = 0
    for a in alerts:
        db.insert_alert(conn, (
            a.created_utc, a.alert_type, a.severity, a.src_ip, a.details, a.mitre_json,
            int(a.risk_score), a.first_seen, a.last_seen
        ))
        inserted += 1
    return inserted

def export_alerts(conn: sqlite3.Connection) -> dict:
    rows = conn.execute(
        "SELECT created_utc, alert_type, severity, src_ip, details, mitre_json, risk_score, first_seen, last_seen "
        "FROM alerts ORDER BY risk_score DESC, created_utc DESC"
    ).fetchall()
    alerts = []
    for r in rows:
        alerts.append({
            "created_utc": r["created_utc"],
            "type": r["alert_type"],
            "severity": r["severity"],
            "src_ip": r["src_ip"],
            "details": r["details"],
            "mitre": json.loads(r["mitre_json"]),
            "risk_score": r["risk_score"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
        })
    return {"alerts": alerts, "count": len(alerts)}

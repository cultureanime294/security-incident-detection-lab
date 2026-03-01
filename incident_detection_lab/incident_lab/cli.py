from __future__ import annotations
import argparse
import json
from pathlib import Path

from .config import load_config
from . import db
from .generate_logs import generate, GenOptions
from .pipeline import ingest_log_file, run_detections, export_alerts
from .reporting import generate_case_report, write_reports

def cmd_generate_logs(args: argparse.Namespace) -> None:
    meta = generate(args.out, GenOptions(minutes=args.minutes, events=args.events, seed=args.seed))
    print(json.dumps(meta, indent=2))

def cmd_init_db(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    conn = db.connect(cfg.database.path)
    db.init_db(conn)
    conn.close()
    print(f"Initialized DB at {cfg.database.path}")

def cmd_ingest(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    conn = db.connect(cfg.database.path)
    db.init_db(conn)
    inserted = ingest_log_file(conn, args.log, cfg.timestamp_format)
    conn.close()
    print(f"Ingested {inserted} events from {args.log}")

def cmd_detect(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    conn = db.connect(cfg.database.path)
    db.init_db(conn)
    inserted = run_detections(conn, cfg)
    conn.close()
    print(f"Inserted {inserted} alerts")

def cmd_export(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    conn = db.connect(cfg.database.path)
    data = export_alerts(conn)
    conn.close()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Exported {data['count']} alerts to {out}")

def cmd_report(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    conn = db.connect(cfg.database.path)
    rep = generate_case_report(conn, args.case)
    conn.close()
    paths = write_reports(rep, cfg.reporting.out_dir)
    print(json.dumps(paths, indent=2))

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="incident_lab", description="Security Incident Detection & Triage Lab (Python)")
    p.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate-logs", help="Generate safe demo logs")
    g.add_argument("--out", default="logs/sample.log")
    g.add_argument("--minutes", type=int, default=30)
    g.add_argument("--events", type=int, default=800)
    g.add_argument("--seed", type=int, default=None)
    g.set_defaults(func=cmd_generate_logs)

    sub.add_parser("init-db", help="Initialize SQLite database").set_defaults(func=cmd_init_db)

    ing = sub.add_parser("ingest", help="Ingest log file into SQLite")
    ing.add_argument("--log", required=True)
    ing.set_defaults(func=cmd_ingest)

    sub.add_parser("detect", help="Run detections and write alerts to DB").set_defaults(func=cmd_detect)

    exp = sub.add_parser("export-alerts", help="Export alerts from DB to JSON")
    exp.add_argument("--out", default="output/alerts_export.json")
    exp.set_defaults(func=cmd_export)

    rep = sub.add_parser("report", help="Generate incident report (JSON + TXT)")
    rep.add_argument("--case", default="Demo Case")
    rep.set_defaults(func=cmd_report)
    return p

def main() -> None:
    args = build_parser().parse_args()
    args.func(args)

if __name__ == "__main__":
    main()

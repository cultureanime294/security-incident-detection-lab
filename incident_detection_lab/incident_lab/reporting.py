from __future__ import annotations
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List
import sqlite3

from .pipeline import export_alerts

@dataclass
class CaseReport:
    case_name: str
    generated_utc: str
    summary: Dict[str, int]
    top_findings: List[dict]
    timeline_notes: List[str]

def write_reports(report: CaseReport, out_dir: str | Path) -> Dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    json_path = out / "incident_report.json"
    txt_path = out / "incident_report.txt"

    json_path.write_text(json.dumps(report.__dict__, indent=2), encoding="utf-8")

    lines = []
    lines.append("INCIDENT REPORT")
    lines.append(f"Case: {report.case_name}")
    lines.append(f"Generated (UTC): {report.generated_utc}")
    lines.append("")
    lines.append("Summary")
    for k, v in report.summary.items():
        lines.append(f"- {k}: {v}")
    lines.append("")
    lines.append("Top Findings")
    for a in report.top_findings:
        mitre = a.get("mitre", [])
        mitre_str = ", ".join([f"{m.get('id')}:{m.get('name')}" for m in mitre])
        tactics = sorted({t for m in mitre for t in (m.get("tactics") or [])})
        lines.append(f"- [{a['severity'].upper()}] {a['type']} src_ip={a['src_ip']} score={a['risk_score']}")
        lines.append(f"  details: {a['details']}")
        lines.append(f"  mitre:   {mitre_str}")
        lines.append(f"  tactics: {', '.join(tactics)}")
        if a.get("first_seen") or a.get("last_seen"):
            lines.append(f"  window:  {a.get('first_seen','')} -> {a.get('last_seen','')}")
        lines.append("")
    lines.append("Analyst Notes (auto-generated)")
    for n in report.timeline_notes:
        lines.append(f"- {n}")

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"json": str(json_path), "txt": str(txt_path)}

def generate_case_report(conn: sqlite3.Connection, case_name: str) -> CaseReport:
    data = export_alerts(conn)
    alerts = data["alerts"]

    summary = {
        "total_alerts": len(alerts),
        "high": sum(1 for a in alerts if a["severity"].lower() == "high"),
        "medium": sum(1 for a in alerts if a["severity"].lower() == "medium"),
        "low": sum(1 for a in alerts if a["severity"].lower() == "low"),
    }

    top = alerts[:10]
    notes = []
    for a in top[:5]:
        mitre = a.get("mitre", [])
        tactics = sorted({t for m in mitre for t in (m.get("tactics") or [])})
        notes.append(
            f"{a['created_utc']}: {a['type']} from {a['src_ip']} "
            f"(severity={a['severity']}, score={a['risk_score']}, tactics={', '.join(tactics)})"
        )

    return CaseReport(
        case_name=case_name,
        generated_utc=datetime.utcnow().isoformat() + "Z",
        summary=summary,
        top_findings=top,
        timeline_notes=notes,
    )

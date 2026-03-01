from __future__ import annotations
import json
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Deque, Dict, List, Optional, Tuple

from .mitre import enrich

@dataclass
class AlertOut:
    created_utc: str
    alert_type: str
    severity: str
    src_ip: str
    details: str
    mitre_json: str
    risk_score: int
    first_seen: Optional[str]
    last_seen: Optional[str]

def _risk(severity: str) -> int:
    return {"low": 2, "medium": 5, "high": 8, "critical": 10}.get(severity.lower(), 2)

def detect_bruteforce(events: List[dict], window_seconds: int, fail_threshold: int, technique_id: str) -> List[AlertOut]:
    per_ip: Dict[str, Deque[datetime]] = defaultdict(deque)
    alerted: set[str] = set()
    alerts: List[AlertOut] = []

    for e in sorted(events, key=lambda x: x["ts"]):
        if e["event_type"] != "FAILED":
            continue
        ip = e["src_ip"]
        ts = datetime.fromisoformat(e["ts"])
        dq = per_ip[ip]
        dq.append(ts)

        cutoff = ts.timestamp() - window_seconds
        while dq and dq[0].timestamp() < cutoff:
            dq.popleft()

        if ip not in alerted and len(dq) >= fail_threshold:
            alerted.add(ip)
            mitre = enrich([technique_id])
            alerts.append(AlertOut(
                created_utc=datetime.utcnow().isoformat() + "Z",
                alert_type="BRUTE_FORCE_SUSPECTED",
                severity="high",
                src_ip=ip,
                details=f"{len(dq)} failed logins within {window_seconds}s (threshold={fail_threshold}).",
                mitre_json=json.dumps(mitre),
                risk_score=_risk("high") + 1,
                first_seen=dq[0].isoformat(),
                last_seen=dq[-1].isoformat(),
            ))
    return alerts

def detect_success_after_failures(events: List[dict], min_failures_before_success: int, technique_ids: List[str]) -> List[AlertOut]:
    fails_total: Dict[str, int] = defaultdict(int)
    alerts: List[AlertOut] = []
    for e in sorted(events, key=lambda x: x["ts"]):
        ip = e["src_ip"]
        if e["event_type"] == "FAILED":
            fails_total[ip] += 1
        elif e["event_type"] == "SUCCESS":
            if fails_total[ip] >= min_failures_before_success:
                mitre = enrich(list(technique_ids))
                alerts.append(AlertOut(
                    created_utc=datetime.utcnow().isoformat() + "Z",
                    alert_type="SUCCESS_AFTER_FAILURES",
                    severity="medium",
                    src_ip=ip,
                    details=f"Successful login after {fails_total[ip]} failures (min={min_failures_before_success}).",
                    mitre_json=json.dumps(mitre),
                    risk_score=_risk("medium") + 1,
                    first_seen=None,
                    last_seen=e["ts"],
                ))
                fails_total[ip] = 0
    return alerts

def detect_port_scan(events: List[dict], window_seconds: int, unique_ports_threshold: int, technique_id: str) -> List[AlertOut]:
    per_ip: Dict[str, Deque[Tuple[datetime, int]]] = defaultdict(deque)
    alerted: set[str] = set()
    alerts: List[AlertOut] = []

    for e in sorted(events, key=lambda x: x["ts"]):
        if e["event_type"] != "PORT_PROBE" or e.get("dst_port") is None:
            continue
        ip = e["src_ip"]
        ts = datetime.fromisoformat(e["ts"])
        dq = per_ip[ip]
        dq.append((ts, int(e["dst_port"])))

        cutoff = ts.timestamp() - window_seconds
        while dq and dq[0][0].timestamp() < cutoff:
            dq.popleft()

        ports = {p for (_, p) in dq}
        if ip not in alerted and len(ports) >= unique_ports_threshold:
            alerted.add(ip)
            mitre = enrich([technique_id])
            alerts.append(AlertOut(
                created_utc=datetime.utcnow().isoformat() + "Z",
                alert_type="PORT_SCAN_SUSPECTED",
                severity="medium",
                src_ip=ip,
                details=f"Observed {len(ports)} unique destination ports within {window_seconds}s (threshold={unique_ports_threshold}).",
                mitre_json=json.dumps(mitre),
                risk_score=_risk("medium"),
                first_seen=dq[0][0].isoformat(),
                last_seen=dq[-1][0].isoformat(),
            ))
    return alerts

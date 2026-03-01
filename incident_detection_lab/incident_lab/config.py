from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List
import yaml

@dataclass
class DBConfig:
    path: str

@dataclass
class BruteForceConfig:
    window_seconds: int
    fail_threshold: int
    technique: str

@dataclass
class SuccessAfterFailuresConfig:
    min_failures_before_success: int
    technique_sequence: List[str]

@dataclass
class PortScanConfig:
    window_seconds: int
    unique_ports_threshold: int
    technique: str

@dataclass
class DetectionConfig:
    brute_force: BruteForceConfig
    success_after_failures: SuccessAfterFailuresConfig
    port_scan: PortScanConfig

@dataclass
class ReportingConfig:
    out_dir: str

@dataclass
class AppConfig:
    database: DBConfig
    timestamp_format: str
    detections: DetectionConfig
    reporting: ReportingConfig

def load_config(path: str | Path = "config.yaml") -> AppConfig:
    p = Path(path)
    data: Dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}

    db = data.get("database", {})
    lf = data.get("log_format", {})
    det = data.get("detections", {})
    rep = data.get("reporting", {})

    brute = det.get("brute_force", {})
    saf = det.get("success_after_failures", {})
    ps = det.get("port_scan", {})

    return AppConfig(
        database=DBConfig(path=str(db.get("path", "data/security_logs.db"))),
        timestamp_format=str(lf.get("timestamp_format", "%Y-%m-%d %H:%M:%S")),
        detections=DetectionConfig(
            brute_force=BruteForceConfig(
                window_seconds=int(brute.get("window_seconds", 300)),
                fail_threshold=int(brute.get("fail_threshold", 6)),
                technique=str(brute.get("technique", "T1110")),
            ),
            success_after_failures=SuccessAfterFailuresConfig(
                min_failures_before_success=int(saf.get("min_failures_before_success", 4)),
                technique_sequence=list(saf.get("technique_sequence", ["T1110", "T1078"])),
            ),
            port_scan=PortScanConfig(
                window_seconds=int(ps.get("window_seconds", 120)),
                unique_ports_threshold=int(ps.get("unique_ports_threshold", 10)),
                technique=str(ps.get("technique", "T1046")),
            ),
        ),
        reporting=ReportingConfig(out_dir=str(rep.get("out_dir", "output"))),
    )

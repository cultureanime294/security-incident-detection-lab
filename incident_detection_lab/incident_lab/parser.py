from __future__ import annotations
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

TS_RE = re.compile(r"^\[(?P<ts>[\d\-:\s]+)\]\s+")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
KV_RE = re.compile(r"(\w+)=([^\s]+)")

@dataclass
class ParsedEvent:
    ts: str
    src_ip: str
    event_type: str
    username: Optional[str]
    method: Optional[str]
    dst_port: Optional[int]
    raw: str

def parse_line(line: str, ts_format: str) -> Optional[ParsedEvent]:
    line = line.strip()
    if not line:
        return None

    m_ts = TS_RE.search(line)
    if not m_ts:
        return None
    ts_str = m_ts.group("ts").strip()
    try:
        dt = datetime.strptime(ts_str, ts_format)
    except ValueError:
        return None

    m_ip = IP_RE.search(line)
    if not m_ip:
        return None
    ip = m_ip.group(0)

    parts = line.split()
    try:
        ip_idx = parts.index(ip)
        event_type = parts[ip_idx + 1]
        # "FAILED LOGIN" tokenization: event_type == "FAILED"
    except Exception:
        return None

    kv = dict(KV_RE.findall(line))
    username = kv.get("user")
    method = kv.get("method")
    dst_port = None
    if "dst_port" in kv:
        try:
            dst_port = int(kv["dst_port"])
        except ValueError:
            dst_port = None

    return ParsedEvent(
        ts=dt.isoformat(),
        src_ip=ip,
        event_type=event_type,
        username=username,
        method=method,
        dst_port=dst_port,
        raw=line,
    )

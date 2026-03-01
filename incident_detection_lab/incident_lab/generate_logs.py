from __future__ import annotations
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional

@dataclass
class GenOptions:
    minutes: int = 30
    events: int = 800
    seed: Optional[int] = None

DOC_IPS = ["203.0.113.44", "198.51.100.23", "192.0.2.10"]
PRIVATE_IPS = ["10.0.0.15", "10.0.0.21", "192.168.1.55", "172.16.0.9"]
USERS = ["root", "admin", "marine", "operator", "guest", "test"]
METHODS = ["ssh", "rdp", "web"]

def generate(out_path: str | Path, options: GenOptions) -> dict:
    if options.seed is not None:
        random.seed(options.seed)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    start = datetime.utcnow() - timedelta(minutes=options.minutes)

    brute_ip = random.choice(PRIVATE_IPS + DOC_IPS)
    scan_ip = random.choice([ip for ip in (PRIVATE_IPS + DOC_IPS) if ip != brute_ip])

    lines: List[str] = []
    for i in range(options.events):
        ts = start + timedelta(seconds=i * random.randint(1, 3))
        ip = random.choice(PRIVATE_IPS + DOC_IPS)
        user = random.choice(USERS)
        method = random.choice(METHODS)
        r = random.random()

        if r < 0.12:
            ip = scan_ip
            dst_port = random.randint(1, 1024)
            lines.append(f"[{ts:%Y-%m-%d %H:%M:%S}] {ip} PORT_PROBE dst_port={dst_port} method=tcp")
        elif r < 0.42:
            ip = brute_ip if random.random() < 0.75 else ip
            lines.append(f"[{ts:%Y-%m-%d %H:%M:%S}] {ip} FAILED LOGIN user={user} method={method}")
        elif r < 0.52:
            ip = brute_ip if random.random() < 0.60 else ip
            lines.append(f"[{ts:%Y-%m-%d %H:%M:%S}] {ip} LOGIN SUCCESS user={user} method={method}")
        else:
            lines.append(f"[{ts:%Y-%m-%d %H:%M:%S}] {ip} LOGIN SUCCESS user={user} method={method}")

    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"out": str(out), "brute_ip": brute_ip, "scan_ip": scan_ip, "events": options.events, "minutes": options.minutes}

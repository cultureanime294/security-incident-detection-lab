from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List

@dataclass(frozen=True)
class MitreTechnique:
    id: str
    name: str
    tactics: List[str]
    url: str

TECHNIQUES: Dict[str, MitreTechnique] = {
    "T1110": MitreTechnique("T1110", "Brute Force", ["Credential Access"], "https://attack.mitre.org/techniques/T1110/"),
    "T1078": MitreTechnique("T1078", "Valid Accounts", ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"], "https://attack.mitre.org/techniques/T1078/"),
    "T1046": MitreTechnique("T1046", "Network Service Discovery", ["Discovery"], "https://attack.mitre.org/techniques/T1046/"),
}

def enrich(ids: List[str]) -> List[dict]:
    out: List[dict] = []
    for tid in ids:
        t = TECHNIQUES.get(tid)
        if t:
            out.append({"id": t.id, "name": t.name, "tactics": t.tactics, "url": t.url})
        else:
            out.append({"id": tid, "name": "Unknown Technique", "tactics": [], "url": ""})
    return out

# MITRE ATT&CK Mapping (Techniques + Tactics)

This project enriches detections with MITRE ATT&CK techniques and their associated tactics.

## Detection → MITRE

### Brute-force suspected
- Technique: **T1110 — Brute Force**
- Tactic: **Credential Access**

### Success after repeated failures (possible credential compromise)
- Techniques:
  - **T1110 — Brute Force**
  - **T1078 — Valid Accounts**
- Tactics:
  - **Credential Access** (T1110)
  - **Initial Access / Persistence / Privilege Escalation / Defense Evasion** (T1078 depends on context)

### Port scan / service discovery
- Technique: **T1046 — Network Service Discovery**
- Tactic: **Discovery**

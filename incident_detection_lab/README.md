[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

# Security Incident Detection & Triage Lab (Python) — Google Cybersecurity Certificate Portfolio Project

Interview-ready, blue-team focused project that simulates a small SOC pipeline:

- **Log generation** (safe demo data)
- **Ingestion** into **SQLite** (SQL skills)
- **Detections** (brute force, success-after-failures, port scan)
- **MITRE ATT&CK enrichment** (techniques + **tactics**)
- **Risk scoring** + **incident reporting**
- Optional **Streamlit dashboard** for analyst-style triage

> ✅ Use only on systems you own or have explicit authorization to test.

---

## Quickstart

### 1) Setup
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2) Generate demo logs
```bash
python -m incident_lab.cli generate-logs --out logs/sample.log --minutes 30 --events 800
```

### 3) Initialize DB + ingest logs
```bash
python -m incident_lab.cli init-db
python -m incident_lab.cli ingest --log logs/sample.log
```

### 4) Run detections and produce alerts
```bash
python -m incident_lab.cli detect
```

### 5) Create incident reports (JSON + TXT)
```bash
python -m incident_lab.cli report --case "Demo Case - Credential Attack"
```

### 6) (Optional) Dashboard
```bash
streamlit run dashboard.py
```

---

## Tests
```bash
pytest -q
```

---

## Resume bullets (copy/paste)
**Security Incident Detection & Triage Lab — Python/SQL**
- Built a SOC-style pipeline that ingests security logs into SQLite and normalizes events for analysis
- Implemented detections for brute-force and credential compromise patterns with time-window logic
- Enriched alerts with MITRE ATT&CK **techniques + tactics** and produced structured incident reports
- Created a CLI workflow and dashboard to support analyst triage and prioritization

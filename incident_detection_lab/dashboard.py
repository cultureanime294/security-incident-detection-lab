import json
import sqlite3
from pathlib import Path
import pandas as pd
import streamlit as st
import yaml

st.set_page_config(page_title="Incident Detection Lab Dashboard", layout="wide")
st.title("🛡️ Incident Detection & Triage Lab")
st.caption("Defensive learning portfolio project (Google Cybersecurity Certificate aligned).")

cfg = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8"))
db_path = cfg["database"]["path"]

def load_df(q: str):
    conn = sqlite3.connect(db_path)
    df = pd.read_sql_query(q, conn)
    conn.close()
    return df

left, right = st.columns(2)

with left:
    st.subheader("Latest Alerts")
    if Path(db_path).exists():
        df = load_df("SELECT created_utc, alert_type, severity, src_ip, details, mitre_json, risk_score, first_seen, last_seen FROM alerts ORDER BY risk_score DESC, created_utc DESC LIMIT 200")
        if df.empty:
            st.info("No alerts yet. Run: python -m incident_lab.cli detect")
        else:
            def mitre_ids(m):
                try:
                    arr = json.loads(m)
                    return ", ".join([x.get("id","") for x in arr])
                except Exception:
                    return ""
            def mitre_tactics(m):
                try:
                    arr = json.loads(m)
                    t = sorted({t for x in arr for t in (x.get("tactics") or [])})
                    return ", ".join(t)
                except Exception:
                    return ""
            df["mitre_ids"] = df["mitre_json"].apply(mitre_ids)
            df["tactics"] = df["mitre_json"].apply(mitre_tactics)
            st.dataframe(df.drop(columns=["mitre_json"]), use_container_width=True)
            st.subheader("Alerts by Type")
            st.bar_chart(df["alert_type"].value_counts())
    else:
        st.info("DB not found. Run: python -m incident_lab.cli init-db")

with right:
    st.subheader("MITRE ATT&CK Overview")
    if Path(db_path).exists():
        df = load_df("SELECT mitre_json, severity FROM alerts")
        if df.empty:
            st.info("No alerts yet.")
        else:
            tactics = []
            techniques = []
            for _, r in df.iterrows():
                try:
                    arr = json.loads(r["mitre_json"])
                    for t in arr:
                        techniques.append(f"{t.get('id')} — {t.get('name')}")
                        for tactic in (t.get("tactics") or []):
                            tactics.append(tactic)
                except Exception:
                    pass
            if techniques:
                st.subheader("Technique Counts")
                st.bar_chart(pd.Series(techniques).value_counts())
            if tactics:
                st.subheader("Tactic Counts")
                st.bar_chart(pd.Series(tactics).value_counts())
    else:
        st.info("DB not found.")

st.divider()
st.subheader("Commands")
st.code("""pip install -r requirements.txt

python -m incident_lab.cli generate-logs --out logs/sample.log
python -m incident_lab.cli init-db
python -m incident_lab.cli ingest --log logs/sample.log
python -m incident_lab.cli detect
python -m incident_lab.cli report --case "Demo Case - Credential Attack"

streamlit run dashboard.py
""", language="bash")

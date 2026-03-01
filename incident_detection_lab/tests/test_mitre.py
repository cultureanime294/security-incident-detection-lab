from incident_lab.mitre import enrich

def test_enrich_contains_tactics():
    t = enrich(["T1110"])[0]
    assert t["id"] == "T1110"
    assert "Credential Access" in t["tactics"]

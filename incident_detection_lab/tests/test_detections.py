from incident_lab.detections import detect_bruteforce, detect_success_after_failures, detect_port_scan

def test_bruteforce_detection():
    events = [{"ts": f"2026-03-01T12:00:0{i}", "src_ip": "1.2.3.4", "event_type": "FAILED", "dst_port": None} for i in range(6)]
    alerts = detect_bruteforce(events, window_seconds=300, fail_threshold=6, technique_id="T1110")
    assert len(alerts) == 1
    assert alerts[0].alert_type == "BRUTE_FORCE_SUSPECTED"

def test_success_after_failures_detection():
    events = [
        {"ts":"2026-03-01T12:00:00", "src_ip":"1.2.3.4", "event_type":"FAILED", "dst_port":None},
        {"ts":"2026-03-01T12:00:01", "src_ip":"1.2.3.4", "event_type":"FAILED", "dst_port":None},
        {"ts":"2026-03-01T12:00:02", "src_ip":"1.2.3.4", "event_type":"FAILED", "dst_port":None},
        {"ts":"2026-03-01T12:00:03", "src_ip":"1.2.3.4", "event_type":"FAILED", "dst_port":None},
        {"ts":"2026-03-01T12:00:04", "src_ip":"1.2.3.4", "event_type":"SUCCESS", "dst_port":None},
    ]
    alerts = detect_success_after_failures(events, min_failures_before_success=4, technique_ids=["T1110","T1078"])
    assert len(alerts) == 1
    assert alerts[0].alert_type == "SUCCESS_AFTER_FAILURES"

def test_port_scan_detection():
    events = [{"ts": f"2026-03-01T12:00:{p:02d}", "src_ip":"9.9.9.9", "event_type":"PORT_PROBE", "dst_port":p} for p in range(1, 11)]
    alerts = detect_port_scan(events, window_seconds=120, unique_ports_threshold=10, technique_id="T1046")
    assert len(alerts) == 1
    assert alerts[0].alert_type == "PORT_SCAN_SUSPECTED"

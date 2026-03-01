from incident_lab.parser import parse_line

def test_parse_line_failed():
    line = "[2026-03-01 12:30:11] 192.168.1.5 FAILED LOGIN user=admin method=ssh"
    ev = parse_line(line, "%Y-%m-%d %H:%M:%S")
    assert ev is not None
    assert ev.src_ip == "192.168.1.5"
    assert ev.event_type == "FAILED"
    assert ev.username == "admin"
    assert ev.method == "ssh"

def test_parse_line_port_probe():
    line = "[2026-03-01 12:30:11] 10.0.0.21 PORT_PROBE dst_port=443 method=tcp"
    ev = parse_line(line, "%Y-%m-%d %H:%M:%S")
    assert ev is not None
    assert ev.event_type == "PORT_PROBE"
    assert ev.dst_port == 443

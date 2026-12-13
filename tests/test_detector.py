from src.ai_cybersecurity.detector import detect
from src.ai_cybersecurity.parser import normalize_event

def test_failed_logon_burst_detection():
    events = [normalize_event({"EventID": 4625, "IpAddress": "192.0.2.9"}) for _ in range(5)]
    assert any(f["rule_id"] == "WIN-4625-BURST" for f in detect(events))

def test_below_threshold_is_not_flagged():
    events = [normalize_event({"EventID": 4625, "IpAddress": "192.0.2.9"}) for _ in range(4)]
    assert not any(f["rule_id"] == "WIN-4625-BURST" for f in detect(events))

def test_powershell_signal_is_explained():
    findings = detect([normalize_event({"EventID": 4104, "Message": "Script block logged"})])
    assert any(f["rule_id"] == "WIN-POWERSHELL-SCRIPT" for f in findings)

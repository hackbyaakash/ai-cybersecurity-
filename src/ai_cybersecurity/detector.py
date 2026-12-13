"""Explainable starter detections for defensive SOC triage."""
from __future__ import annotations
from collections import Counter
from typing import Any, Iterable

def detect(events: Iterable[dict[str, Any]], failed_logon_threshold: int = 5) -> list[dict[str, Any]]:
    """Return findings; threshold is count of failed logons per source IP."""
    rows = list(events)
    findings: list[dict[str, Any]] = []
    failures = [e for e in rows if str(e.get("event_id", "")) == "4625"]
    by_ip = Counter(str(e.get("source_ip", "unknown")) for e in failures)
    for ip, count in by_ip.items():
        if ip != "unknown" and count >= failed_logon_threshold:
            findings.append({
                "rule_id": "WIN-4625-BURST",
                "title": "Repeated Windows failed logons",
                "severity": "medium" if count < failed_logon_threshold * 2 else "high",
                "count": count, "source_ip": ip,
                "description": f"Observed {count} failed logon events (4625) from {ip}.",
                "mitre_attack": ["T1110"],
                "evidence": [e for e in failures if str(e.get("source_ip")) == ip][:10],
                "recommendation": "Validate the account, source host, time window and authentication context before escalation.",
            })
    for event in rows:
        eid, message = str(event.get("event_id", "")), str(event.get("message", ""))
        lowered = message.lower()
        if eid == "4104" or ("powershell" in lowered and any(x in lowered for x in ("-enc", "encodedcommand", "downloadstring"))):
            findings.append({
                "rule_id": "WIN-POWERSHELL-SCRIPT",
                "title": "PowerShell script activity requires review",
                "severity": "low",
                "description": "PowerShell script-block telemetry or a command-line indicator was observed.",
                "mitre_attack": ["T1059.001"], "evidence": [event],
                "recommendation": "Review the full script content, parent process, user, host and execution context. This signal alone is not proof of malicious activity.",
            })
    return findings

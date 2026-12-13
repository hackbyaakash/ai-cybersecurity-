# AI Cybersecurity — SOC Assistant

An open-source, defensive AI-assisted Security Operations Center (SOC) toolkit for exploring security logs, highlighting suspicious activity, mapping findings to MITRE ATT&CK, and preparing analyst-friendly incident summaries.

> **Status:** Early-stage starter project. Detection output is triage guidance, not proof of compromise. Validate every finding against the original telemetry.

## Goals

- Normalize Windows and Linux security events into a consistent structure.
- Detect useful investigation signals with transparent, explainable rules.
- Add optional AI-assisted summaries without sending sensitive logs to external services by default.
- Map detections to MITRE ATT&CK techniques.
- Integrate with Splunk, Wazuh and Suricata through documented export/import paths.

## Initial capabilities

- JSONL/JSON log ingestion.
- Rule-based detection for repeated failed logons, PowerShell execution indicators, and suspicious process events.
- Severity, evidence and ATT&CK metadata in each finding.
- CLI output suitable for analyst workflows and later dashboard integration.

## Repository layout

```text
config/                 Detection rules
data/samples/           Sanitized synthetic events only
docs/                   Architecture and safe-use notes
src/ai_cybersecurity/   Parser, detector and CLI
tests/                  Unit tests
```

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python -m src.ai_cybersecurity.cli --input data/samples/windows_events.json
```

The CLI prints JSON findings. Use `--pretty` for readable output.

## Supported event shape

The parser accepts common field aliases and preserves the original event:

```json
{
  "timestamp": "2026-01-01T10:00:00Z",
  "host": "workstation-01",
  "channel": "Security",
  "event_id": 4625,
  "source": "windows",
  "username": "analyst",
  "source_ip": "192.0.2.10",
  "message": "An account failed to log on"
}
```

## Safety and privacy

- Use only systems and logs you are authorized to monitor.
- Start with sanitized or synthetic data.
- Do not commit credentials, API keys, tokens, private logs, personal data, or production exports.
- AI integrations should be opt-in, documented, and reviewed for data handling before use.
- Detection rules are starting points; tune thresholds for your environment and document false positives.

## Roadmap

- [x] Starter repository and transparent rule-based detection engine
- [ ] Windows Sysmon and Security event field mappings
- [ ] Linux auth/audit log parsers
- [ ] Splunk saved-search examples and dashboard panels
- [ ] Wazuh alert ingestion
- [ ] Suricata EVE JSON ingestion
- [ ] Optional local LLM summarization adapter
- [ ] MITRE ATT&CK coverage and regression test corpus

## Contributing

Issues and pull requests are welcome. Include sanitized examples, expected behavior, test coverage, and any relevant ATT&CK references.

## License

MIT — see [LICENSE](LICENSE).

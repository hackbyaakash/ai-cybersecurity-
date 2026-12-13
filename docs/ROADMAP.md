# Development roadmap

## Phase 1 — Core engine
- [x] JSON/JSONL ingestion and canonical event fields
- [x] Transparent Windows failed-logon and PowerShell triage rules
- [x] MITRE ATT&CK technique references in findings
- [ ] Add time-window grouping and deduplication
- [ ] Add Linux SSH authentication detections

## Phase 2 — SOC integrations
- [ ] Splunk saved searches, alert examples and dashboard panels
- [ ] Wazuh alert JSON ingestion
- [ ] Suricata EVE JSON ingestion
- [ ] Export findings as JSON and CSV

## Phase 3 — AI assistance
- [ ] Optional local LLM summarization adapter
- [ ] Evidence-grounded incident summaries with uncertainty labels
- [ ] Analyst feedback and false-positive tracking

All integrations must be opt-in. Never commit secrets or production telemetry.

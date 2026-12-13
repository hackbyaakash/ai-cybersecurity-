"""Command-line entry point."""
from __future__ import annotations
import argparse
import json
from .parser import load_events
from .detector import detect

def main() -> None:
    parser = argparse.ArgumentParser(description="AI Cybersecurity SOC starter detector")
    parser.add_argument("--input", required=True, help="Path to JSON or JSONL security events")
    parser.add_argument("--failed-logon-threshold", type=int, default=5)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()
    if args.failed_logon_threshold < 1:
        parser.error("--failed-logon-threshold must be at least 1")
    findings = detect(load_events(args.input), args.failed_logon_threshold)
    print(json.dumps(findings, indent=2 if args.pretty else None, default=str))

if __name__ == "__main__":
    main()

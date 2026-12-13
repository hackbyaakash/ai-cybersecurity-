"""Small, dependency-free event normalization helpers."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Iterator

def load_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Load a JSON array/object or JSON Lines file."""
    text = Path(path).read_text(encoding="utf-8-sig")
    if not text.strip():
        return
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
            if isinstance(item, dict):
                yield normalize_event(item)
        return
    items = parsed.get("events", [parsed]) if isinstance(parsed, dict) else parsed
    if not isinstance(items, list):
        raise ValueError("Input must be a JSON object, array, or JSONL file")
    for item in items:
        if isinstance(item, dict):
            yield normalize_event(item)

def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Preserve original keys while adding predictable canonical fields."""
    out = dict(event)
    aliases = {
        "timestamp": ("timestamp", "TimeCreated", "UtcTime", "@timestamp"),
        "host": ("host", "Computer", "computer_name", "hostname"),
        "event_id": ("event_id", "EventID", "EventCode", "event.code"),
        "source": ("source", "log_source", "product"),
        "username": ("username", "User", "TargetUserName", "user"),
        "source_ip": ("source_ip", "IpAddress", "SourceIp", "src_ip"),
        "message": ("message", "Message", "description", "cmdline", "CommandLine"),
    }
    for canonical, candidates in aliases.items():
        for key in candidates:
            if key in event and event[key] not in (None, ""):
                out[canonical] = event[key]
                break
    return out

"""Parse CloudTrail JSON documents, arrays, and NDJSON exports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CloudTrailEvent:
    """One CloudTrail event with its source position."""

    source: str
    line: int
    data: dict[str, Any]


@dataclass
class ParsedCloudTrail:
    """Events and malformed line references from one or more files."""

    events: list[CloudTrailEvent] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _unwrap_message(item: Any) -> Any:
    """Unwrap CloudWatch Logs subscription payloads that carry JSON in message."""
    if not isinstance(item, dict):
        return item
    nested = item.get("message")
    if isinstance(nested, str) and nested.strip().startswith("{"):
        try:
            decoded = json.loads(nested)
        except json.JSONDecodeError:
            return item
        if isinstance(decoded, dict) and ("eventName" in decoded or "Records" in decoded):
            return decoded
    detail = item.get("detail")
    if isinstance(detail, dict) and "eventName" in detail:
        return detail
    return item


def _flatten_records(item: Any, source: str, line: int) -> tuple[list[CloudTrailEvent], int]:
    events: list[CloudTrailEvent] = []
    malformed = 0
    item = _unwrap_message(item)
    if isinstance(item, dict):
        records = item.get("Records")
        if isinstance(records, list):
            for record in records:
                if isinstance(record, dict):
                    events.append(CloudTrailEvent(source=source, line=line, data=record))
                else:
                    malformed += 1
        else:
            events.append(CloudTrailEvent(source=source, line=line, data=item))
    elif isinstance(item, list):
        for record in item:
            if isinstance(record, dict):
                events.append(CloudTrailEvent(source=source, line=line, data=record))
            else:
                malformed += 1
    else:
        malformed += 1
    return events, malformed


def parse_text(text: str, source: str = "<stdin>") -> ParsedCloudTrail:
    """Parse JSON content or NDJSON. Never raise on malformed input."""

    parsed = ParsedCloudTrail()
    stripped = text.strip()
    if not stripped:
        return parsed

    if stripped[0] in "[{":
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if payload is not None:
            payload = _unwrap_message(payload)
            if isinstance(payload, dict) and "Records" in payload:
                records = payload["Records"]
                if not isinstance(records, list):
                    parsed.malformed_lines.append((source, 1, "Records is not a list"))
                    return parsed
                for index, record in enumerate(records, start=1):
                    if isinstance(record, dict):
                        parsed.events.append(CloudTrailEvent(source, index, record))
                    else:
                        parsed.malformed_lines.append(
                            (source, index, json.dumps(record, ensure_ascii=False)[:200])
                        )
                return parsed
            if isinstance(payload, dict) and "eventName" in payload:
                parsed.events.append(CloudTrailEvent(source, 1, payload))
                return parsed
            if isinstance(payload, list):
                for index, record in enumerate(payload, start=1):
                    if isinstance(record, dict):
                        parsed.events.append(CloudTrailEvent(source, index, record))
                    else:
                        parsed.malformed_lines.append(
                            (source, index, json.dumps(record, ensure_ascii=False)[:200])
                        )
                return parsed
            if isinstance(payload, dict):
                parsed.malformed_lines.append((source, 1, "object is not a CloudTrail event"))
                return parsed

    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        events, malformed = _flatten_records(item, source, number)
        parsed.events.extend(events)
        if malformed:
            parsed.malformed_lines.append((source, number, line[:200]))
    return parsed


def merge(parsed: ParsedCloudTrail, other: ParsedCloudTrail) -> None:
    parsed.events.extend(other.events)
    parsed.malformed_lines.extend(other.malformed_lines)

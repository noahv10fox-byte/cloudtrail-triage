"""Command line interface for cloudtrail-triage."""

from __future__ import annotations

import argparse
import contextlib
import gzip
import sys
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cloudtrail_triage import __version__
from cloudtrail_triage.analyzer import audit
from cloudtrail_triage.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from cloudtrail_triage.parser import ParsedCloudTrail, merge, parse_text

PROG = "cloudtrail-triage"


def _principal(finding: dict[str, Any]) -> str:
    identity = finding["identity"]
    return identity.get("arn") or identity.get("user_name") or identity.get("type") or "unknown"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Triage AWS CloudTrail JSON exports for risky activity.",
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="CloudTrail JSON, NDJSON, or gzip-compressed exports to analyze.",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['events']} event(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No suspicious CloudTrail events found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        source_ip = item.get("source_ip") or "unknown"
        lines.append(
            f"  [{item['severity'].upper()}] {item['source']}:{item['line']} "
            f"{item['rule']} - {item['message']} principal={_principal(item)} "
            f"source_ip={source_ip}"
        )
    return "\n".join(lines)


def read_maybe_gzip(path: Path) -> str:
    """Read a text or gzip-compressed export as UTF-8 text."""
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        with contextlib.suppress(OSError, EOFError, zlib.error):
            raw = gzip.decompress(raw)
    return raw.decode("utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedCloudTrail()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = read_maybe_gzip(path)
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        merge(parsed, parse_text(text, source=raw_path))
    result = audit(parsed.events, min_severity=min_severity)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )

import json
from pathlib import Path
from typing import Any

from cloudtrail_triage import __version__
from cloudtrail_triage.cli import main, render_text

RECORDS = {
    "Records": [
        {
            "eventTime": "2026-12-16T10:00:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.5",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
            },
        },
        {
            "eventTime": "2026-12-16T10:01:00Z",
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.9",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::123456789012:root"},
            "responseElements": {"ConsoleLogin": "Success"},
            "additionalEventData": {"MFAUsed": "No"},
        },
        {
            "eventTime": "2026-12-16T10:02:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.5",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
            },
        },
        {
            "eventTime": "2026-12-16T10:03:00Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.5",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
            },
        },
        {
            "eventTime": "2026-12-16T10:04:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.5",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/alice",
            },
            "requestParameters": {
                "ipPermissions": {"items": [{"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]}
            },
        },
    ]
}


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    trail = tmp_path / "cloudtrail.json"
    trail.write_text(json.dumps(RECORDS), encoding="utf-8")
    assert main([str(trail), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["events"] == 5
    assert payload["summary"]["findings"] == 5
    assert payload["summary"]["by_severity"] == {"high": 5, "medium": 0, "low": 0}
    assert payload["summary"]["by_rule"]["root_activity"] == 1
    assert payload["summary"]["by_rule"]["console_login_without_mfa"] == 1
    assert payload["errors"] == []

    assert main([str(trail), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert high["summary"]["findings"] == 5


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    trail = tmp_path / "cloudtrail.json"
    trail.write_text(json.dumps(RECORDS), encoding="utf-8")
    assert main([str(trail)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 5 event(s), 0 malformed line(s)." in text
    assert "Findings (5):" in text
    assert "root_activity" in text
    assert "open_security_group" in text
    assert "arn:aws:iam::123456789012:root" in text

    assert main([str(trail), "--fail-on-findings"]) == 1
    assert "Findings (5):" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.jsonl"
    clean.write_text(
        '{"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com"}\n',
        encoding="utf-8",
    )
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No suspicious CloudTrail events found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.json"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.json")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "events": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No suspicious CloudTrail events found." in render_text(result)

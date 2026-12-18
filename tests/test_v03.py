import json
from pathlib import Path
from typing import Any

from cloudtrail_triage.analyzer import audit
from cloudtrail_triage.cli import main
from cloudtrail_triage.parser import CloudTrailEvent, parse_text


def event(**data: Any) -> CloudTrailEvent:
    payload: dict[str, Any] = {
        "eventTime": "2026-12-18T00:00:00Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "sourceIPAddress": "203.0.113.5",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/alice"},
    }
    payload.update(data)
    return CloudTrailEvent(source="trail.json", line=1, data=payload)


def test_cloudwatch_wrapper_and_bad_message() -> None:
    inner = json.dumps({"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com"})
    parsed = parse_text(json.dumps({"message": inner}) + "\n", source="cw.jsonl")
    assert len(parsed.events) == 1
    assert parsed.events[0].data["eventName"] == "ConsoleLogin"
    detail = parse_text(json.dumps({"detail": {"eventName": "CreateUser"}}), source="eb.json")
    assert detail.events[0].data["eventName"] == "CreateUser"
    bad = parse_text(json.dumps({"message": "{not-json"}), source="bad.json")
    assert bad.events == []
    assert bad.malformed_lines
    records = parse_text(
        json.dumps({"message": json.dumps({"Records": [{"eventName": "A"}]})}), source="r.json"
    )
    assert records.events[0].data["eventName"] == "A"


def test_new_rules_and_bruteforce_threshold() -> None:
    events = [
        event(eventSource="secretsmanager.amazonaws.com", eventName="GetSecretValue"),
        event(eventSource="ssm.amazonaws.com", eventName="SendCommand"),
        event(
            eventSource="lambda.amazonaws.com",
            eventName="CreateFunctionUrlConfig",
            requestParameters={"authType": "NONE"},
        ),
        event(
            eventSource="lambda.amazonaws.com",
            eventName="AddPermission",
            requestParameters={"principal": "*"},
        ),
        event(
            eventSource="lambda.amazonaws.com",
            eventName="AddPermission",
            requestParameters={"principal": "s3.amazonaws.com"},
        ),
        event(
            eventSource="securityhub.amazonaws.com",
            eventName="DisableSecurityHub",
        ),
    ]
    rules = [item["rule"] for item in audit(events)["findings"]]
    assert rules.count("secret_access") == 1
    assert rules.count("remote_command_execution") == 1
    assert rules.count("lambda_public_url") == 1
    assert rules.count("lambda_public_access") == 1
    assert rules.count("detection_tamper") == 1

    failures = [
        event(
            eventSource="signin.amazonaws.com",
            eventName="ConsoleLogin",
            responseElements={"ConsoleLogin": "Failure"},
            sourceIPAddress="198.51.100.7",
        )
        for _ in range(5)
    ]
    burst = audit(failures)
    matched = [item for item in burst["findings"] if item["rule"] == "console_login_bruteforce"]
    assert matched[0]["severity"] == "medium"
    assert matched[0]["count"] == 5
    assert matched[0]["source_ip"] == "198.51.100.7"


def test_cli_config_min_severity_and_error(tmp_path: Path, capsys: Any) -> None:
    trail = tmp_path / "trail.json"
    trail.write_text(
        json.dumps(
            [
                {
                    "eventName": "GetSecretValue",
                    "eventSource": "secretsmanager.amazonaws.com",
                    "userIdentity": {"type": "IAMUser", "userName": "alice"},
                },
                {
                    "eventName": "ConsoleLogin",
                    "eventSource": "signin.amazonaws.com",
                    "responseElements": {"ConsoleLogin": "Failure"},
                },
            ]
        ),
        encoding="utf-8",
    )
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"min_severity": "medium", "fail_on": "medium"}), encoding="utf-8")
    assert main([str(trail), "--config", str(config), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert all(item["severity"] != "low" for item in payload["findings"])
    assert main([str(trail), "--config", str(tmp_path / "missing.json")]) == 2
    assert "error:" in capsys.readouterr().err

import gzip
import json
from pathlib import Path
from typing import Any

from cloudtrail_triage.analyzer import audit
from cloudtrail_triage.cli import main, read_maybe_gzip
from cloudtrail_triage.parser import CloudTrailEvent

EVENTS = {
    "Records": [
        {
            "eventName": "CreateUser",
            "eventSource": "iam.amazonaws.com",
            "errorCode": "AccessDenied",
            "eventTime": "2026-12-17T00:00:00Z",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a"},
        },
        {
            "eventName": "PutUserPolicy",
            "eventSource": "iam.amazonaws.com",
            "requestParameters": {
                "userName": "a",
                "policyDocument": json.dumps(
                    {"Statement": [{"Action": "*", "Resource": "*", "Effect": "Allow"}]}
                ),
            },
            "userIdentity": {"type": "IAMUser", "userName": "admin"},
        },
        {
            "eventName": "DeleteBucketEncryption",
            "eventSource": "s3.amazonaws.com",
            "userIdentity": {"type": "Root"},
        },
        {
            "eventName": "DeleteFlowLogs",
            "eventSource": "ec2.amazonaws.com",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/x/y"},
        },
    ]
}


def test_new_rules_and_policy_helpers() -> None:
    events = [
        CloudTrailEvent("c.json", index, data) for index, data in enumerate(EVENTS["Records"], 1)
    ]
    result = audit(events)
    rules = {item["rule"] for item in result["findings"]}
    assert {"access_denied", "policy_wildcard", "s3_encryption_removed", "flow_log_change"} <= rules
    by_rule = {item["rule"]: item["severity"] for item in result["findings"]}
    assert by_rule["access_denied"] == "medium"
    assert by_rule["policy_wildcard"] == "high"
    assert by_rule["flow_log_change"] == "medium"

    denied_by_message = audit(
        [
            CloudTrailEvent(
                "c",
                1,
                {
                    "eventName": "RunInstances",
                    "eventSource": "ec2.amazonaws.com",
                    "errorMessage": "User is not authorized to perform this operation",
                    "userIdentity": {},
                },
            )
        ]
    )
    assert any(item["rule"] == "access_denied" for item in denied_by_message["findings"])

    safe_policy = audit(
        [
            CloudTrailEvent(
                "c",
                1,
                {
                    "eventName": "PutRolePolicy",
                    "eventSource": "iam.amazonaws.com",
                    "requestParameters": {
                        "policyDocument": {"Statement": {"Action": "s3:GetObject", "Resource": "*"}}
                    },
                    "userIdentity": {},
                },
            )
        ]
    )
    assert not any(item["rule"] == "policy_wildcard" for item in safe_policy["findings"])
    budget = CloudTrailEvent(
        "c",
        1,
        {
            "eventName": "DeleteBucketEncryption",
            "eventSource": "budgets.amazonaws.com",
            "userIdentity": {},
        },
    )
    assert audit([budget])["findings"] == []
    bad_json = CloudTrailEvent(
        "c",
        1,
        {
            "eventName": "CreatePolicy",
            "eventSource": "iam.amazonaws.com",
            "requestParameters": {"policyDocument": "not json"},
            "userIdentity": {},
        },
    )
    assert not any(item["rule"] == "policy_wildcard" for item in audit([bad_json])["findings"])


def test_gzip_export_and_cli_gate(tmp_path: Path, capsys: Any) -> None:
    gz = tmp_path / "export.json.gz"
    gz.write_bytes(gzip.compress(json.dumps(EVENTS).encode("utf-8")))
    assert read_maybe_gzip(gz).startswith("{")
    plain = tmp_path / "plain.txt"
    plain.write_bytes(b"\x1f\x8bnot really gzip")
    assert "\ufffd" in read_maybe_gzip(plain) or read_maybe_gzip(plain)

    assert main([str(gz), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["events"] == 4
    assert payload["summary"]["findings"] >= 5

    assert main([str(gz), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cloudtrail-triage"
    assert len(sarif["runs"][0]["results"]) == payload["summary"]["findings"]

    baseline = tmp_path / "baseline.json"
    assert main([str(gz), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(gz), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == payload["summary"]["findings"]

    assert main([str(gz), "--ignore", "iam_change,access_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 3
    assert main([str(gz), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(gz), "--min-severity", "high", "--json"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])
    assert main([str(tmp_path / "missing.json"), "--json"]) == 2
    assert capsys.readouterr().out


def test_text_output_and_clean(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps(
            {
                "eventName": "DescribeInstances",
                "eventSource": "ec2.amazonaws.com",
                "userIdentity": {"type": "IAMUser"},
                "sourceIPAddress": "198.51.100.1",
            }
        ),
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert "No suspicious CloudTrail events found." in capsys.readouterr().out
    gz = tmp_path / "risky.json.gz"
    gz.write_bytes(gzip.compress(json.dumps(EVENTS).encode()))
    assert main([str(gz), "--min-severity", "high"]) == 0
    text = capsys.readouterr().out
    assert "policy_wildcard" in text
    assert "principal=" in text

from typing import Any

from cloudtrail_triage.analyzer import audit
from cloudtrail_triage.parser import CloudTrailEvent


def event(**data: Any) -> CloudTrailEvent:
    payload: dict[str, Any] = {
        "eventTime": "2026-12-16T10:00:00Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "eu-west-1",
        "sourceIPAddress": "203.0.113.5",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/alice",
            "userName": "alice",
        },
    }
    payload.update(data)
    return CloudTrailEvent(source="trail.json", line=1, data=payload)


def test_root_activity_and_console_login_rules() -> None:
    root = event(
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
        userIdentity={"type": "Root", "arn": "arn:aws:iam::123456789012:root"},
        responseElements={"ConsoleLogin": "Success"},
        additionalEventData={"MFAUsed": "No"},
    )
    result = audit([root])
    rules = {item["rule"] for item in result["findings"]}
    assert rules == {"root_activity", "console_login_without_mfa"}
    assert result["findings"][0]["severity"] == "high"
    assert result["summary"]["by_rule"] == {"console_login_without_mfa": 1, "root_activity": 1}

    mfa = event(
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
        responseElements={"ConsoleLogin": "Success"},
        additionalEventData={"MFAUsed": "Yes"},
    )
    assert audit([mfa])["findings"] == []

    failed = event(
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
        responseElements={"ConsoleLogin": "Failure"},
    )
    failure_result = audit([failed])
    assert [item["rule"] for item in failure_result["findings"]] == ["console_login_failure"]
    assert failure_result["findings"][0]["severity"] == "low"


def test_iam_change_and_detection_tamper() -> None:
    events = [
        event(eventName="CreateAccessKey", eventSource="iam.amazonaws.com"),
        event(eventName="StopLogging", eventSource="cloudtrail.amazonaws.com"),
        event(eventName="DeleteDetector", eventSource="guardduty.amazonaws.com"),
        event(eventName="DisableKey", eventSource="kms.amazonaws.com"),
        event(eventName="ListUsers", eventSource="iam.amazonaws.com"),
    ]
    result = audit(events)
    rules = [item["rule"] for item in result["findings"]]
    assert rules.count("iam_change") == 1
    assert rules.count("detection_tamper") == 3
    assert result["summary"]["findings"] == 4


def test_public_s3_rules() -> None:
    events = [
        event(
            eventName="PutBucketAcl",
            eventSource="s3.amazonaws.com",
            requestParameters={"bucketName": "demo", "x-amz-acl": "public-read"},
        ),
        event(
            eventName="PutObjectAcl",
            eventSource="s3.amazonaws.com",
            requestParameters={"accessControlPolicy": {"Grant": "AllUsers"}},
        ),
        event(
            eventName="PutBucketPolicy",
            eventSource="s3.amazonaws.com",
            requestParameters={"bucketPolicy": {"policy": '{"Statement":[{"Principal":"*"}]}'}},
        ),
        event(
            eventName="PutBucketPolicy",
            eventSource="s3.amazonaws.com",
            requestParameters={"bucketPolicy": {"policy": '{"Principal":{"AWS":"*"}}'}},
        ),
        event(
            eventName="PutBucketPolicy",
            eventSource="s3.amazonaws.com",
            requestParameters={
                "policy": {"Statement": {"Principal": {"AWS": ["arn:aws:iam::123456789012:root"]}}}
            },
        ),
        event(
            eventName="DeletePublicAccessBlock",
            eventSource="s3.amazonaws.com",
            requestParameters={"bucketName": "demo"},
        ),
        event(
            eventName="PutObject",
            eventSource="s3.amazonaws.com",
            requestParameters={"bucketName": "demo", "x-amz-acl": "public-read"},
        ),
    ]
    result = audit(events)
    public = [item for item in result["findings"] if item["rule"] == "public_s3_access"]
    assert len(public) == 5
    assert all(item["severity"] == "high" for item in public)


def test_open_security_group_and_min_severity() -> None:
    open_v4 = event(
        eventName="AuthorizeSecurityGroupIngress",
        requestParameters={"ipPermissions": {"items": [{"ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]}},
    )
    open_v6 = event(
        eventName="AuthorizeSecurityGroupIngress",
        requestParameters={"ipPermissions": {"items": [{"ipv6Ranges": [{"cidrIpv6": "::/0"}]}]}},
    )
    private = event(
        eventName="AuthorizeSecurityGroupIngress",
        requestParameters={"ipPermissions": {"items": [{"ipRanges": [{"cidrIp": "10.0.0.0/8"}]}]}},
    )
    failed = event(
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
        responseElements={"ConsoleLogin": "Failure"},
    )
    result = audit([open_v4, open_v6, private, failed])
    assert [item["rule"] for item in result["findings"]].count("open_security_group") == 2
    assert audit([open_v4], min_severity="high")["summary"]["findings"] == 1
    low = audit([open_v4, failed], min_severity="low")
    assert low["summary"]["by_severity"] == {"high": 1, "medium": 0, "low": 1}


def test_benign_events_and_missing_fields() -> None:
    benign = event()
    minimal = CloudTrailEvent(source="min", line=2, data={})
    result = audit([benign, minimal])
    assert result["findings"] == []
    assert result["summary"]["events"] == 2

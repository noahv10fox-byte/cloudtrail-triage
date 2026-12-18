"""Rule-based triage of CloudTrail events."""

from __future__ import annotations

import json
from typing import Any

from cloudtrail_triage.parser import CloudTrailEvent

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
IAM_CHANGE_EVENTS = {
    "AttachRolePolicy",
    "AttachUserPolicy",
    "CreateAccessKey",
    "CreateLoginProfile",
    "CreatePolicy",
    "CreatePolicyVersion",
    "CreateRole",
    "CreateServiceSpecificCredential",
    "CreateUser",
    "DeactivateMFADevice",
    "DeleteAccessKey",
    "DeleteUser",
    "DeleteUserPolicy",
    "DeleteVirtualMFADevice",
    "DetachUserPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "SetDefaultPolicyVersion",
    "UpdateAccessKey",
    "UpdateAssumeRolePolicy",
    "UpdateLoginProfile",
    "DisableMFADevice",
}
TAMPER_EVENTS = {
    "cloudtrail.amazonaws.com": {"DeleteTrail", "PutEventSelectors", "StopLogging", "UpdateTrail"},
    "config.amazonaws.com": {
        "DeleteConfigRule",
        "DeleteConfigurationRecorder",
        "DeleteDeliveryChannel",
        "StopConfigurationRecorder",
    },
    "guardduty.amazonaws.com": {
        "DeleteDetector",
        "DisassociateFromMasterAccount",
        "UpdateDetector",
    },
    "securityhub.amazonaws.com": {
        "DisableSecurityHub",
        "DisassociateFromAdministratorAccount",
    },
    "kms.amazonaws.com": {"DisableKey", "PutKeyPolicy", "ScheduleKeyDeletion"},
}
PUBLIC_ACL_TOKENS = {"public-read", "public-read-write", "authenticated-read"}
PUBLIC_GRANT_TOKENS = {"allusers", "authenticatedusers"}
DENIED_CODES = {
    "accessdenied",
    "accessdeniedexception",
    "client.unauthorizedoperation",
    "forbidden",
    "unauthorizedoperation",
}
POLICY_EVENTS = {
    "CreatePolicy",
    "CreatePolicyVersion",
    "PutBucketPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
}
FLOW_LOG_EVENTS = {"DeleteFlowLogs", "DeleteTransitGatewayFlowLogs"}
LOGIN_FAILURES_PER_IP = 5


def _contains_star(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() == "*"
    if isinstance(value, list):
        return any(_contains_star(item) for item in value)
    return False


def _policy_allows_all(value: Any) -> bool:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return False
    if not isinstance(value, dict):
        return False
    statements = value.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if isinstance(statements, list):
        for statement in statements:
            if not isinstance(statement, dict):
                continue
            action = statement.get("Action")
            resource = statement.get("Resource")
            if _contains_star(action) and (resource == "*" or _contains_star(resource)):
                return True
    return False


def _request_policy(request: Any) -> Any:
    if not isinstance(request, dict):
        return None
    for key, value in request.items():
        if str(key).lower() == "policydocument":
            return value
    return None


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, str):
        found.append(value.lower())
    elif isinstance(value, dict):
        for key, item in value.items():
            found.append(str(key).lower())
            found.extend(_strings(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_strings(item))
    return found


def _principal_is_public(value: Any) -> bool:
    if isinstance(value, str):
        normalized = value.strip().lower()
        return normalized == "*" or normalized in PUBLIC_GRANT_TOKENS
    if isinstance(value, list):
        return any(_principal_is_public(item) for item in value)
    if isinstance(value, dict):
        return any(_principal_is_public(item) for item in value.values())
    return False


def _has_public_principal(value: Any) -> bool:
    if isinstance(value, str):
        candidate = value.strip()
        if candidate.startswith(("{", "[")):
            try:
                decoded = json.loads(candidate)
            except json.JSONDecodeError:
                return False
            return _has_public_principal(decoded)
        return False
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() == "principal" and _principal_is_public(item):
                return True
            if _has_public_principal(item):
                return True
    elif isinstance(value, list):
        return any(_has_public_principal(item) for item in value)
    return False


def _has_open_cidr(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                str(key).lower() in {"cidrip", "cidripv6"}
                and isinstance(item, str)
                and item.strip() in {"0.0.0.0/0", "::/0"}
            ):
                return True
            if _has_open_cidr(item):
                return True
    elif isinstance(value, list):
        return any(_has_open_cidr(item) for item in value)
    return False


def _finding(
    event: CloudTrailEvent,
    rule: str,
    severity: str,
    message: str,
) -> dict[str, Any]:
    data = event.data
    identity_raw = _dict(data.get("userIdentity"))
    identity = {
        "type": _text(identity_raw.get("type")) or None,
        "arn": _text(identity_raw.get("arn")) or None,
        "user_name": _text(identity_raw.get("userName")) or None,
    }
    return {
        "rule": rule,
        "severity": severity,
        "source": event.source,
        "line": event.line,
        "event_time": _text(data.get("eventTime")) or None,
        "event_name": _text(data.get("eventName")) or None,
        "event_source": _text(data.get("eventSource")) or None,
        "aws_region": _text(data.get("awsRegion")) or None,
        "source_ip": _text(data.get("sourceIPAddress")) or None,
        "identity": identity,
        "message": message,
    }


def _principal_label(finding: dict[str, Any]) -> str:
    identity = finding["identity"]
    return identity.get("arn") or identity.get("user_name") or identity.get("type") or "unknown"


def audit(events: list[CloudTrailEvent], min_severity: str = "low") -> dict[str, Any]:
    """Analyze events and return a JSON-ready report."""

    findings: list[dict[str, Any]] = []
    failed_logins: dict[str, list[CloudTrailEvent]] = {}
    for event in events:
        data = event.data
        event_name = _text(data.get("eventName"))
        event_source = _text(data.get("eventSource")).lower()
        identity = _dict(data.get("userIdentity"))
        identity_type = _text(identity.get("type"))
        arn = _text(identity.get("arn"))
        user_name = _text(identity.get("userName"))
        response = _dict(data.get("responseElements"))
        additional = _dict(data.get("additionalEventData"))
        request = data.get("requestParameters")

        if identity_type == "Root" or arn.endswith(":root") or user_name == "root":
            findings.append(
                _finding(
                    event,
                    "root_activity",
                    "high",
                    f"root account activity: {event_name} ({event_source})",
                )
            )

        console_result = _text(response.get("ConsoleLogin"))
        if event_name == "ConsoleLogin" and console_result == "Success":
            if _text(additional.get("MFAUsed")).lower() != "yes":
                findings.append(
                    _finding(
                        event,
                        "console_login_without_mfa",
                        "high",
                        "successful console login without MFA",
                    )
                )
        elif event_name == "ConsoleLogin" and console_result == "Failure":
            findings.append(_finding(event, "console_login_failure", "low", "console login failed"))
            source_ip = _text(data.get("sourceIPAddress")) or "unknown"
            failed_logins.setdefault(source_ip, []).append(event)

        if event_source == "iam.amazonaws.com" and event_name in IAM_CHANGE_EVENTS:
            findings.append(_finding(event, "iam_change", "high", f"IAM change: {event_name}"))

        if event_name in TAMPER_EVENTS.get(event_source, set()):
            findings.append(
                _finding(
                    event,
                    "detection_tamper",
                    "high",
                    f"logging, detection, or key tamper: {event_name}",
                )
            )

        if event_source == "s3.amazonaws.com":
            tokens = set(_strings(request))
            public_acl = bool(tokens & PUBLIC_ACL_TOKENS) or bool(tokens & PUBLIC_GRANT_TOKENS)
            if event_name in {"PutBucketAcl", "PutObjectAcl"} and public_acl:
                findings.append(
                    _finding(
                        event,
                        "public_s3_access",
                        "high",
                        f"public S3 ACL change: {event_name}",
                    )
                )
            elif event_name == "PutBucketPolicy" and _has_public_principal(request):
                findings.append(
                    _finding(
                        event,
                        "public_s3_access",
                        "high",
                        "bucket policy grants access to a public principal",
                    )
                )
            elif event_name == "DeletePublicAccessBlock":
                findings.append(
                    _finding(
                        event,
                        "public_s3_access",
                        "high",
                        "S3 public access block was deleted",
                    )
                )

        if (
            event_source == "ec2.amazonaws.com"
            and event_name == "AuthorizeSecurityGroupIngress"
            and _has_open_cidr(request)
        ):
            findings.append(
                _finding(
                    event,
                    "open_security_group",
                    "high",
                    "security group ingress is open to 0.0.0.0/0 or ::/0",
                )
            )

        error_code = _text(data.get("errorCode")).lower()
        error_message = _text(data.get("errorMessage")).lower()
        if error_code in DENIED_CODES or "not authorized" in error_message:
            findings.append(
                _finding(
                    event,
                    "access_denied",
                    "medium",
                    f"API call denied: {event_name or 'unknown event'}",
                )
            )

        if event_source == "s3.amazonaws.com" and event_name == "DeleteBucketEncryption":
            findings.append(
                _finding(
                    event,
                    "s3_encryption_removed",
                    "high",
                    "default S3 bucket encryption was removed",
                )
            )

        if event_name in POLICY_EVENTS and _policy_allows_all(_request_policy(request)):
            findings.append(
                _finding(
                    event,
                    "policy_wildcard",
                    "high",
                    f"policy in {event_name} grants Action * on Resource *",
                )
            )

        if event_source == "ec2.amazonaws.com" and event_name in FLOW_LOG_EVENTS:
            findings.append(
                _finding(
                    event,
                    "flow_log_change",
                    "medium",
                    f"VPC flow log deleted: {event_name}",
                )
            )

        if event_source == "secretsmanager.amazonaws.com" and event_name == "GetSecretValue":
            findings.append(_finding(event, "secret_access", "medium", "secret value was read"))

        if event_source == "ssm.amazonaws.com" and event_name == "SendCommand":
            findings.append(
                _finding(
                    event,
                    "remote_command_execution",
                    "high",
                    "SSM SendCommand executed remote commands on an instance",
                )
            )

        if event_source == "lambda.amazonaws.com" and event_name == "CreateFunctionUrlConfig":
            auth_type = _text(_dict(request).get("authType"))
            if auth_type.upper() == "NONE":
                findings.append(
                    _finding(
                        event,
                        "lambda_public_url",
                        "high",
                        "Lambda function URL created with authType NONE",
                    )
                )

        if event_source == "lambda.amazonaws.com" and event_name == "AddPermission":
            request_dict = _dict(request)
            principal = _text(request_dict.get("principal"))
            if _principal_is_public(principal):
                findings.append(
                    _finding(
                        event,
                        "lambda_public_access",
                        "high",
                        "Lambda permission grants access to a public principal",
                    )
                )

    for source_ip, attempts in failed_logins.items():
        if len(attempts) >= LOGIN_FAILURES_PER_IP:
            first = attempts[0]
            finding = _finding(
                first,
                "console_login_bruteforce",
                "medium",
                f"{len(attempts)} failed console logins from {source_ip}",
            )
            finding["count"] = len(attempts)
            findings.append(finding)

    threshold = SEVERITY_RANK.get(min_severity, 2)
    filtered = [item for item in findings if SEVERITY_RANK[item["severity"]] <= threshold]
    filtered.sort(
        key=lambda item: (
            SEVERITY_RANK[item["severity"]],
            item["source"],
            item["line"],
            item["rule"],
        )
    )
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in filtered:
        counts[item["severity"]] += 1
        by_rule[item["rule"]] = by_rule.get(item["rule"], 0) + 1
    return {
        "summary": {
            "files_scanned": 0,
            "events": len(events),
            "malformed_lines": 0,
            "findings": len(filtered),
            "by_severity": counts,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": filtered,
    }

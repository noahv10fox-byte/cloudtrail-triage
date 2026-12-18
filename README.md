# cloudtrail-triage

`cloudtrail-triage` is an offline Python CLI that triages AWS CloudTrail exports. It flags root activity, console logins without MFA, IAM and policy tampering, logging and flow-log changes, S3 encryption removal, and public exposure. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Reads CloudTrail JSON documents (`Records`), arrays, single events, NDJSON, and gzip-compressed files (detected by magic bytes, regardless of extension).
- Detects root activity, MFA-less console logins, failed console logins, sensitive IAM changes, logging/detection/key tampering, public S3 access, and internet-open ingress.
- **high** – `s3_encryption_removed` and `policy_wildcard` for wildcard-principal or wildcard-action policies.
- **medium** – `access_denied` bursts (grouped findings) and `flow_log_change` for VPC flow log changes.
- Severity filtering, per-event examples, and error records for malformed entries.
- **medium** – `secret_access`: Secrets Manager `GetSecretValue`; **high** – `remote_command_execution`: SSM `SendCommand`; **high** – `lambda_public_url` / `lambda_public_access`: Lambda function URLs with `authType NONE` or public permissions; **medium** – `console_login_bruteforce`: five or more failed console logins from one source IP; Security Hub tamper events and `DisableMFADevice` are also flagged.

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

CloudTrail JSON (`Records` wrapper or array), single event objects, NDJSON, and gzip-compressed versions of any of these. Gzip is recognized from the first two bytes even when the filename lacks `.gz`. Also unwraps CloudWatch Logs subscription payloads (`message` JSON strings) and EventBridge `detail` objects, in addition to JSON, NDJSON, gzip, and Records exports.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
cloudtrail-triage trail.json
cloudtrail-triage trail.json.gz --fail-on high
cloudtrail-triage events.ndjson --min-severity medium --format sarif
cloudtrail-triage trail.json --write-baseline ct-baseline.json
cloudtrail-triage trail.json --config policy.json --correlate --fail-on high
python -m cloudtrail_triage trail.json
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
cloudtrail-triage trail.json --write-baseline baseline.json
cloudtrail-triage trail.json --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `trail.json`:

```text
{"Records": [{"eventTime": "2026-12-18T00:00:01Z", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root"}, "responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}, "sourceIPAddress": "203.0.113.10"}, {"eventTime": "2026-12-18T00:01:00Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "userName": "alice"}, "sourceIPAddress": "203.0.113.10"}]}
```

Command:

```bash
cloudtrail-triage trail.json
```

Output:

```text
Scanned 1 file(s): 2 event(s), 0 malformed line(s).
Findings (3):
  [HIGH] /tmp/tmp3re4bdco/trail.json:1 console_login_without_mfa - successful console login without MFA principal=Root source_ip=203.0.113.10
  [HIGH] /tmp/tmp3re4bdco/trail.json:1 root_activity - root account activity: ConsoleLogin (signin.amazonaws.com) principal=Root source_ip=203.0.113.10
  [HIGH] /tmp/tmp3re4bdco/trail.json:2 detection_tamper - logging, detection, or key tamper: StopLogging principal=alice source_ip=203.0.113.10
Summary: 3 finding(s) [high=3 medium=0 low=0], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=cloudtrail_triage --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- Evaluates only the events present in the input; it does not join against account baselines or GeoIP.
- Policy document parsing is heuristic and looks at common wildcard actions and principals.
- Gzip input is decompressed fully in memory; very large archives should be split first.
- Session and credential chain detection is not modeled; correlate events in your SIEM for full attack paths.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.

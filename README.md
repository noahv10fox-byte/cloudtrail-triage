# cloudtrail-triage

`cloudtrail-triage` is an offline Python CLI that triages AWS CloudTrail JSON
exports. It highlights root activity, console logins without MFA, sensitive
IAM changes, logging and detection tampering, public S3 access, and security
groups opened to the internet. Version **0.1.0**.

It reads local files only. It never calls AWS APIs, changes resources, or
contacts the network.

## Input formats

- A CloudTrail document with a `Records` list.
- A JSON array of CloudTrail events.
- A single CloudTrail event object.
- Newline-delimited JSON objects. Lines with a `Records` list are flattened.

Malformed lines and non-object records are counted, not raised as errors.

## Checks

- **high – `root_activity`:** the event belongs to the root account.
- **high – `console_login_without_mfa`:** `ConsoleLogin` succeeded and
  `additionalEventData.MFAUsed` is not `Yes`. A missing field counts as no MFA.
- **high – `iam_change`:** a sensitive IAM write such as `CreateAccessKey`,
  `CreateUser`, `AttachUserPolicy`, `CreatePolicyVersion`, or `DeactivateMFADevice`.
- **high – `detection_tamper`:** CloudTrail, GuardDuty, AWS Config, or KMS
  logging/detection/key events such as `StopLogging`, `DeleteTrail`,
  `DeleteDetector`, or `DisableKey`.
- **high – `public_s3_access`:** public ACLs on buckets or objects, bucket
  policies with a public `Principal`, or `DeletePublicAccessBlock`.
- **high – `open_security_group`:** `AuthorizeSecurityGroupIngress` with
  `0.0.0.0/0` or `::/0`.
- **low – `console_login_failure`:** a failed `ConsoleLogin`.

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
cloudtrail-triage cloudtrail.json
cloudtrail-triage cloudtrail.json --json
cloudtrail-triage cloudtrail.json --min-severity high
cloudtrail-triage cloudtrail.json --fail-on-findings
python -m cloudtrail_triage cloudtrail.json
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `cloudtrail.json` contained 5 events: one benign `DescribeInstances`, a
root `ConsoleLogin` without MFA, `CreateAccessKey`, `StopLogging`, and
`AuthorizeSecurityGroupIngress` with `0.0.0.0/0`.

Command:

```bash
cloudtrail-triage cloudtrail.json
```

Real output:

```text
Scanned 1 file(s): 5 event(s), 0 malformed line(s).
Findings (5):
  [HIGH] cloudtrail.json:2 console_login_without_mfa - successful console login without MFA principal=arn:aws:iam::123456789012:root source_ip=203.0.113.9
  [HIGH] cloudtrail.json:2 root_activity - root account activity: ConsoleLogin (signin.amazonaws.com) principal=arn:aws:iam::123456789012:root source_ip=203.0.113.9
  [HIGH] cloudtrail.json:3 iam_change - IAM change: CreateAccessKey principal=arn:aws:iam::123456789012:user/alice source_ip=203.0.113.5
  [HIGH] cloudtrail.json:4 detection_tamper - logging, detection, or key tamper: StopLogging principal=arn:aws:iam::123456789012:user/alice source_ip=203.0.113.5
  [HIGH] cloudtrail.json:5 open_security_group - security group ingress is open to 0.0.0.0/0 or ::/0 principal=arn:aws:iam::123456789012:user/alice source_ip=203.0.113.5
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `source`, `line`, `event_time`, `event_name`,
`event_source`, `aws_region`, `source_ip`, `identity`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=cloudtrail_triage --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- This is a triage helper, not a SIEM or a complete AWS control. It only sees
  events present in the input export and does not fetch missing regions.
- Rules are based on event names, sources, and selected request fields. The
  tool does not evaluate IAM policies, SCPs, resource policies, or effective
  permissions.
- `public_s3_access` inspects request parameters for public ACL tokens and
  public `Principal` values. It can miss unusual policy encodings and can flag
  a policy that later has a restrictive condition.
- `console_login_without_mfa` treats a missing `MFAUsed` field as no MFA. Some
  older or synthetic events omit the field.
- IAM and tamper event lists are curated subsets, not every possible API call.
  Unknown or newer risky actions are not reported.
- Network exposure is checked only for `AuthorizeSecurityGroupIngress` with
  IPv4 or IPv6 any-address CIDRs. It does not resolve referenced prefix lists
  or security group references.
- Error codes such as `AccessDenied` are not scored, and repeated failed calls
  are not correlated into bursts.
- Timestamps are displayed as supplied. There is no time-window filtering or
  cross-account correlation.
- Input is parsed as UTF-8 with replacement characters. Huge exports are read
  fully into memory.

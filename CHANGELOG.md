# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse CloudTrail JSON documents (`Records`), arrays, single events, and NDJSON exports.
- Detect root activity, successful console logins without MFA, failed console logins, sensitive IAM changes, logging/detection/key tampering, public S3 access, and ingress open to the internet.
- Severity levels, `--min-severity`, and `--fail-on-findings`.
- Text and JSON reports.
- CLI entry point `cloudtrail-triage`.

[0.1.0]: https://github.com/noahv10fox-byte/cloudtrail-triage/releases/tag/v0.1.0

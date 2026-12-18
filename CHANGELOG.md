# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added CloudWatch Logs `message` and EventBridge `detail` unwrapping in the parser.
- Added `secret_access`, `remote_command_execution`, `lambda_public_url`, `lambda_public_access`, and `console_login_bruteforce` rules plus Security Hub tamper coverage.
- Added `--config` JSON settings and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

## [0.2.0] - 2026-12-18

### Added

- Added transparent gzip and NDJSON reading using magic bytes.
- Added `access_denied`, `s3_encryption_removed`, `policy_wildcard`, and `flow_log_change` rules.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.3.0]: https://github.com/noahv10fox-byte/cloudtrail-triage/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/cloudtrail-triage/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/cloudtrail-triage/releases/tag/v0.1.0

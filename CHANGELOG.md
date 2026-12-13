# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] — 2026-12-13

### Added

- Zero-dependency Python CLI (`kr-pii-scan`) and `python -m kr_pii_scanner`.
- Korean PII rules with validation, never pattern-only guessing:
  - 주민등록번호 (birth date + old/new check digit)
  - 외국인등록번호 (+2 check digit)
  - 사업자등록번호 (weighted check digit)
  - 여권번호 (new M/S/R/G/D format, legacy 8-digit with keyword gate)
  - 카드번호 (Luhn + issuer BIN, 16-digit and Amex 15-digit)
  - 계좌번호 (context keyword gate)
  - 휴대폰 번호 (010/011/016/017/018/019)
- Secret rules: DB connection strings, credentials in URLs, hard-coded
  password/api_key/token assignments (placeholder-aware), AWS, Google, GitHub,
  Slack, Stripe tokens, PEM private keys.
- Masked output for every rule; context lines are redacted as well.
- Recursive scanning with built-in directory skips, binary/large-file skips,
  CP949 fallback decoding, `.piiignore` and `--exclude`.
- `--format text|json`, `--fail-on-found`, `--min-confidence`, `--list-rules`.
- pre-commit hook definition and a GitHub Actions workflow.
- 50 unit tests (detection, checksums, false-positive guards, masking, CLI).

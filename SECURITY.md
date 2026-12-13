# Security Policy

## Reporting a vulnerability

kr-pii-scanner is a security tool, so please report problems privately.

- Use GitHub's **Private vulnerability reporting** (Security → Report a vulnerability)
  on this repository, or open an issue that does **not** contain real personal data.
- Never attach a real 주민등록번호, card number, passport number or credential to an
  issue, pull request or CI log. Reproduce with the fictional values from
  `examples/sample.log` or your own generated numbers.

Please include the version, the rule id, a minimal (masked) input and what you expected.

## Scope

In scope:

- A value that should be detected but is not (false negative).
- A real value printed unmasked by the CLI, JSON output, context line or error message.
- A crash or hang caused by a crafted file (ReDoS, huge line, odd encoding).

Out of scope:

- Detection quality on data that has no checksum or keyword (see README limitations).
- Findings in test fixtures and documentation examples, which are fictional by design.

## Supported versions

The latest minor release receives fixes.

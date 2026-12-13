"""Test suite for kr-pii-scanner (standard library unittest only).

Run from the project root:

    PYTHONPATH=src python3 -m unittest discover -s tests -v
    python3 -m unittest discover -s tests -v      # also works: src is added below
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from kr_pii_scanner import __version__  # noqa: E402
from kr_pii_scanner.cli import main  # noqa: E402
from kr_pii_scanner.rules import (  # noqa: E402
    business_number_checksum_ok,
    frn_checksum_ok,
    luhn_ok,
    rrn_checksum_ok,
)
from kr_pii_scanner.scanner import IgnoreSpec, scan_paths, scan_text  # noqa: E402

# Fictional values with real check digits — used only to exercise the rules.
RRN = "900101-1234568"
RRN_COMPACT = "9001011234568"
RRN_BAD_CHECKSUM = "900101-1234567"
FRN = "900101-5234561"
BRN = "214-81-23450"
CARD_VISA = "4111 1111 1111 1111"
CARD_MC = "5555-5555-5555-4444"
CARD_BAD = "4111 1111 1111 1112"
AMEX = "3782 822463 10005"
PHONE = "010-9876-5432"


def rules_of(text: str) -> list[str]:
    return [finding.rule_id for finding in scan_text(text, "test")]


def first(text: str, rule_id: str | None = None):
    findings = scan_text(text, "test")
    if rule_id is not None:
        findings = [finding for finding in findings if finding.rule_id == rule_id]
    assert findings, f"no finding for {rule_id or 'any rule'} in {text!r}"
    return findings[0]


class ChecksumTests(unittest.TestCase):
    def test_rrn_checksum(self) -> None:
        self.assertTrue(rrn_checksum_ok(RRN))
        self.assertTrue(rrn_checksum_ok(RRN_COMPACT))
        self.assertFalse(rrn_checksum_ok(RRN_BAD_CHECKSUM))
        self.assertFalse(rrn_checksum_ok("9001011234567"))
        self.assertFalse(rrn_checksum_ok("0000000000000"))

    def test_foreigner_checksum_differs_from_rrn(self) -> None:
        self.assertTrue(frn_checksum_ok(FRN))
        self.assertFalse(rrn_checksum_ok(FRN))
        self.assertTrue(rrn_checksum_ok(RRN))
        self.assertFalse(frn_checksum_ok(RRN))

    def test_business_number_checksum(self) -> None:
        self.assertTrue(business_number_checksum_ok(BRN))
        self.assertFalse(business_number_checksum_ok("123-45-67890"))

    def test_luhn(self) -> None:
        self.assertTrue(luhn_ok(CARD_VISA))
        self.assertTrue(luhn_ok(CARD_MC))
        self.assertFalse(luhn_ok(CARD_BAD))


class KoreanPiiDetectionTests(unittest.TestCase):
    def test_rrn_is_critical_and_masked(self) -> None:
        finding = first(f"user rrn={RRN}")
        self.assertEqual(finding.rule_id, "rrn")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.masked, "900101-1******")
        self.assertNotIn("1234568", finding.masked)

    def test_rrn_without_separator(self) -> None:
        self.assertEqual(rules_of(f"주민번호 {RRN_COMPACT}"), ["rrn"])

    def test_unseparated_rrn_is_available_at_low_confidence(self) -> None:
        text = f"id {RRN_COMPACT}"
        self.assertEqual(scan_text(text, "test"), [])
        findings = scan_text(text, "test", min_confidence="low")
        self.assertEqual([finding.rule_id for finding in findings], ["rrn"])
        self.assertEqual(findings[0].confidence, "low")
        self.assertEqual(findings[0].masked, "9001011******")

    def test_valid_brn_checksum_in_a_bare_number_is_not_reported(self) -> None:
        # 1702261327 passes the BRN check digit but is a Unix timestamp.
        self.assertEqual(scan_text("ts = 1702261327", "test"), [])
        self.assertEqual(
            [f.rule_id for f in scan_text("ts = 1702261327", "test", min_confidence="low")],
            ["brn"],
        )

    def test_rrn_with_invalid_checksum_is_not_reported(self) -> None:
        self.assertEqual(rules_of(f"value {RRN_BAD_CHECKSUM}"), [])

    def test_rrn_with_invalid_checksum_and_context_is_medium(self) -> None:
        finding = first(f"주민등록번호: {RRN_BAD_CHECKSUM}")
        self.assertEqual(finding.rule_id, "rrn")
        self.assertEqual(finding.confidence, "medium")

    def test_impossible_birth_date_is_not_reported(self) -> None:
        # 990231 is not a real date, so even a passing checksum is rejected.
        digits = "990231" + "123456"
        total = sum(int(ch) * w for ch, w in zip(digits, (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)))
        candidate = f"{digits}{ (11 - total % 11) % 10 }"
        self.assertEqual(rules_of(f"rrn {candidate}"), [])

    def test_foreigner_number_uses_its_own_rule(self) -> None:
        findings = scan_text(f"외국인등록번호 {FRN}", "test")
        self.assertEqual([finding.rule_id for finding in findings], ["foreigner-id"])
        self.assertEqual(findings[0].masked, "900101-5******")

    def test_business_number(self) -> None:
        finding = first(f"사업자등록번호 {BRN}")
        self.assertEqual(finding.rule_id, "brn")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.masked, "214-**-*****")

    def test_random_ten_digits_are_not_a_business_number(self) -> None:
        self.assertEqual(rules_of("order 123-45-67890"), [])

    def test_all_zero_business_number_is_rejected(self) -> None:
        self.assertEqual(rules_of("biz 000-00-00000"), [])

    def test_card_numbers(self) -> None:
        for card in (CARD_VISA, CARD_MC):
            with self.subTest(card=card):
                finding = first(f"card {card}")
                self.assertEqual(finding.rule_id, "card-number")
                self.assertTrue(finding.masked.endswith(card[-4:]))
                self.assertNotIn(card[:4], finding.masked)

    def test_card_with_bad_luhn_is_rejected(self) -> None:
        self.assertEqual(rules_of(f"card {CARD_BAD}"), [])

    def test_amex(self) -> None:
        self.assertEqual(rules_of(f"amex {AMEX}"), ["card-number-amex"])

    def test_mobile_phone(self) -> None:
        finding = first(f"연락처 {PHONE}")
        self.assertEqual(finding.rule_id, "mobile-phone")
        self.assertEqual(finding.masked, "010-****-5432")

    def test_placeholder_phone_is_rejected(self) -> None:
        self.assertEqual(rules_of("010-0000-0000"), [])

    def test_passport_new_format(self) -> None:
        finding = first("passport no: M12345678")
        self.assertEqual(finding.rule_id, "passport")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.masked, "M1*****78")

    def test_passport_without_keyword_is_medium(self) -> None:
        self.assertEqual(first("code M12345678").confidence, "medium")

    def test_legacy_passport_needs_a_keyword(self) -> None:
        self.assertEqual(rules_of("code 12345678"), [])
        self.assertEqual(rules_of("여권번호 12345678"), ["passport-legacy"])

    def test_account_number_needs_a_keyword(self) -> None:
        self.assertEqual(rules_of("number 110-123-456789"), [])
        finding = first("계좌번호 110-123-456789")
        self.assertEqual(finding.rule_id, "account-number")
        self.assertEqual(finding.masked, "***-***-**6789")

    def test_account_rule_does_not_duplicate_a_business_number(self) -> None:
        self.assertEqual(rules_of(f"계좌 {BRN}"), ["brn"])


class SecretDetectionTests(unittest.TestCase):
    def test_db_connection_string_masks_password(self) -> None:
        finding = first("db=postgresql://admin:S3cretP%40ss@db.internal:5432/app")
        self.assertEqual(finding.rule_id, "db-connection-string")
        self.assertNotIn("S3cretP", finding.masked)
        self.assertIn("admin:***@db.internal", finding.masked)

    def test_db_url_without_credentials_is_ignored(self) -> None:
        self.assertEqual(rules_of("postgresql://db.internal:5432/app"), [])

    def test_credentials_in_http_url(self) -> None:
        finding = first("https://bob:p4ssw0rd@example.com/path")
        self.assertEqual(finding.rule_id, "url-credentials")
        self.assertEqual(finding.masked, "https://bob:***@example.com/path")

    def test_hardcoded_password(self) -> None:
        finding = first('password = "hunter2hunter2"')
        self.assertEqual(finding.rule_id, "secret-assignment")
        self.assertNotIn("hunter2", finding.masked)
        self.assertIn("password", finding.masked)

    def test_placeholders_are_not_secrets(self) -> None:
        text = "\n".join(
            [
                'password = "changeme"',
                'password = "your_password_here"',
                'api_key = "${API_KEY}"',
                'password: str',
            ]
        )
        self.assertEqual(rules_of(text), [])

    def test_environment_reference_is_not_a_secret(self) -> None:
        self.assertEqual(rules_of('password = os.environ["DB_PASSWORD"]'), [])

    def test_provider_tokens(self) -> None:
        cases = {
            "aws-access-key-id": "AKIAIOSFODNN7EXAMPLE",
            "github-token": "ghp_0123456789abcdefghijABCDEFGHIJ012345",
            "google-api-key": "AIzaSyD-1234567890abcdefghijklmnopqrstu",
            "private-key": "-----BEGIN RSA PRIVATE KEY-----",
        }
        for rule_id, token in cases.items():
            with self.subTest(rule=rule_id):
                findings = scan_text(f"value: {token}", "test")
                self.assertIn(rule_id, [finding.rule_id for finding in findings])

    def test_aws_key_is_not_reported_twice(self) -> None:
        self.assertEqual(rules_of('api_key = "AKIAIOSFODNN7EXAMPLE"'), ["aws-access-key-id"])

    def test_inline_ignore_marker(self) -> None:
        self.assertEqual(rules_of(f"rrn {RRN}  # pii-scan: ignore"), [])


class MaskingTests(unittest.TestCase):
    def test_no_rule_returns_the_raw_value(self) -> None:
        samples = [
            ("rrn", RRN),
            ("foreigner-id", FRN),
            ("brn", BRN),
            ("card-number", CARD_VISA),
            ("card-number-amex", AMEX),
            ("mobile-phone", PHONE),
            ("passport", "M12345678"),
            ("account-number", "계좌 110-123-456789"),
            ("db-connection-string", "postgresql://admin:S3cretP%40ss@db.internal/app"),
            ("secret-assignment", 'password = "hunter2hunter2"'),
            ("aws-access-key-id", "AKIAIOSFODNN7EXAMPLE"),
        ]
        for rule_id, raw in samples:
            with self.subTest(rule=rule_id):
                findings = [f for f in scan_text(f"x {raw}", "test") if f.rule_id == rule_id]
                self.assertTrue(findings, rule_id)
                masked = findings[0].masked
                self.assertNotEqual(masked, raw)
                self.assertIn("*", masked)
                last_part = raw.split(":")[-1]
                self.assertNotIn(last_part, masked)

    def test_context_masks_a_second_value_on_the_same_line(self) -> None:
        finding = first(f"a={RRN} b={FRN}")
        self.assertNotIn("1234568", finding.context)
        self.assertNotIn("5234561", finding.context)

    def test_json_output_contains_no_raw_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "leak.txt").write_text(f"rrn {RRN}\ncard {CARD_VISA}\n", encoding="utf-8")
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = main([directory, "--format", "json"])
            payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["total"], 2)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("1234568", dumped)
        self.assertNotIn("4111", dumped)


class FileScanningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, relative: str, text: str, encoding: str = "utf-8") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding=encoding)
        return path

    def scan(self, *args: str, exclude=()):
        return scan_paths([str(self.root), *args], exclude=exclude, ignore=IgnoreSpec())

    def test_recursive_scan_and_skip_list(self) -> None:
        self.write("app/config.py", f'SECRET = "{RRN}"\n')
        self.write("node_modules/pkg/index.js", f"const rrn = '{RRN}';\n")
        self.write(".git/config", f"rrn={RRN}\n")
        self.write("__pycache__/x.py", f"rrn={RRN}\n")
        result = self.scan()
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual([finding.path.split(os.sep)[-1] for finding in result.findings], ["config.py"])

    def test_binary_files_are_skipped(self) -> None:
        (self.root / "blob.bin").write_bytes(b"\x00\x01\x02" + RRN.encode())
        self.write("ok.txt", f"rrn {RRN}\n")
        result = self.scan()
        self.assertEqual(result.files_scanned, 1)
        self.assertGreaterEqual(result.files_skipped, 1)

    def test_piiignore_file_and_negation(self) -> None:
        self.write(".piiignore", "*.log\n!keep.log\n")
        self.write("logs/a.log", f"rrn {RRN}\n")
        self.write("logs/keep.log", f"rrn {RRN}\n")
        self.write("app.txt", f"rrn {RRN}\n")
        result = scan_paths([str(self.root)])
        self.assertEqual(
            sorted(finding.path.split(os.sep)[-1] for finding in result.findings),
            ["app.txt", "keep.log"],
        )

    def test_exclude_glob(self) -> None:
        self.write("fixtures/a.log", f"rrn {RRN}\n")
        self.write("app.log", f"rrn {RRN}\n")
        result = self.scan(exclude=["fixtures/**"])
        self.assertEqual([finding.path.split(os.sep)[-1] for finding in result.findings], ["app.log"])

    def test_very_long_single_line_is_handled(self) -> None:
        # A minified/one-line file must not trigger quadratic scanning.
        line = "x" * 200_000 + " password=hunter2hunter2"
        findings = scan_text(line, "long")
        self.assertEqual([finding.rule_id for finding in findings], ["secret-assignment"])
        self.assertNotIn("hunter2", findings[0].masked)

    def test_cp949_file_is_decoded(self) -> None:
        path = self.root / "legacy.txt"
        path.write_bytes(f"주민등록번호 {RRN}\n".encode("cp949"))
        result = self.scan()
        self.assertEqual(result.findings[0].rule_id, "rrn")

    def test_missing_path_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            scan_paths([str(self.root / "nope")], ignore=IgnoreSpec())


class CliTests(unittest.TestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = main(argv)
        return code, buffer.getvalue()

    def test_clean_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("print('hello')\n", encoding="utf-8")
            code, output = self.run_cli([directory, "--fail-on-found"])
        self.assertEqual(code, 0)
        self.assertIn("No Korean PII or secrets found", output)

    def test_exit_code_with_and_without_fail_on_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "leak.txt").write_text(f"rrn {RRN}\n", encoding="utf-8")
            code_without, _ = self.run_cli([directory])
            code_with, output = self.run_cli([directory, "--fail-on-found"])
        self.assertEqual(code_without, 0)
        self.assertEqual(code_with, 1)
        self.assertIn("Found 1 finding", output)

    def test_text_output_is_masked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "leak.txt").write_text(f"rrn {RRN}\n", encoding="utf-8")
            _, output = self.run_cli([directory])
        self.assertIn("900101-1******", output)
        self.assertNotIn("1234568", output)

    def test_list_rules(self) -> None:
        code, output = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("rrn", output)
        self.assertIn("passport", output)

    def test_missing_path_exit_code(self) -> None:
        code, _ = self.run_cli([str(Path(tempfile.gettempdir()) / "kr-pii-scanner-does-not-exist")])
        self.assertEqual(code, 2)

    def test_version_flag(self) -> None:
        with self.assertRaises(SystemExit) as context:
            self.run_cli(["--version"])
        self.assertEqual(context.exception.code, 0)
        self.assertTrue(__version__)


if __name__ == "__main__":
    unittest.main()

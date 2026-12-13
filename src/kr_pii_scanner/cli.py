"""Command line interface for kr-pii-scanner.

    kr-pii-scan .                     # scan the current directory
    kr-pii-scan src/ --fail-on-found  # CI / pre-commit mode
    kr-pii-scan . --format json       # machine-readable, still masked
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from ._version import __version__
from .rules import CONFIDENCE_LEVELS, RULES
from .scanner import (
    DEFAULT_MAX_BYTES,
    IgnoreSpec,
    ScanResult,
    scan_paths,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_SEVERITY_COLOR = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kr-pii-scan",
        description=(
            "Scan files for Korean PII (주민등록번호, 외국인등록번호, 사업자등록번호, 여권번호, "
            "카드번호, 계좌번호, 휴대폰 번호) and hard-coded secrets. "
            "Checksum-validated, and every value is masked in the output."
        ),
        epilog="Exit codes: 0 = clean, 1 = findings with --fail-on-found, 2 = error.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan (default: current directory).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on-found",
        action="store_true",
        help="Exit with code 1 when at least one finding is reported (for CI and pre-commit).",
    )
    parser.add_argument(
        "--min-confidence",
        choices=CONFIDENCE_LEVELS,
        default="medium",
        help="Minimum confidence to report (default: medium). Use 'low' to also see "
        "pattern-only hints such as a bare 8-digit passport number.",
    )
    parser.add_argument(
        "--exclude",
        metavar="GLOB",
        action="append",
        default=[],
        help="Extra glob to skip (repeatable), e.g. --exclude 'tests/fixtures/**'.",
    )
    parser.add_argument(
        "--no-ignore-file",
        action="store_true",
        help="Do not read .piiignore files.",
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=f"Skip files larger than this (default: {DEFAULT_MAX_BYTES}).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links while walking directories.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colours (also honours NO_COLOR).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Print only the summary line (text format).",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List the detection rules and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"kr-pii-scanner {__version__}",
    )
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or args.format != "text" or args.quiet:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _severity_label(severity: str, color: bool) -> str:
    label = severity.upper().ljust(8)
    if not color:
        return label
    return f"{_SEVERITY_COLOR.get(severity, '')}{label}{_RESET}"


def format_text(result: ScanResult, *, color: bool = False, quiet: bool = False) -> str:
    lines: list[str] = []
    scanned = f"Scanned {result.files_scanned} file{'s' if result.files_scanned != 1 else ''}"
    if result.files_skipped:
        scanned += f" ({result.files_skipped} skipped)"
    scanned += f" in {result.duration:.2f}s"

    if not quiet:
        title = f"kr-pii-scanner {__version__}"
        if color:
            title = f"{_BOLD}{title}{_RESET}"
        lines.append(title)
    lines.append(scanned)

    if result.findings:
        if not quiet:
            lines.append("")
            current_rule = None
            for finding in result.findings:
                if finding.rule_id != current_rule:
                    current_rule = finding.rule_id
                    heading = f"{_severity_label(finding.severity, color)} {finding.rule_name} ({finding.rule_id})"
                    lines.append(heading)
                location = f"{finding.path}:{finding.line}:{finding.column}"
                lines.append(f"  {location}  {finding.masked}  [{finding.confidence}]")
                if finding.context:
                    indent = " " * 6
                    if color:
                        lines.append(f"{_DIM}{indent}{finding.context}{_RESET}")
                    else:
                        lines.append(f"{indent}{finding.context}")
            lines.append("")

    if result.count:
        summary = (
            f"Found {result.count} finding{'s' if result.count != 1 else ''} "
            f"in {result.files_with_findings} file{'s' if result.files_with_findings != 1 else ''}."
        )
        if color:
            summary = f"{_BOLD}{_SEVERITY_COLOR['high'] if result.count else ''}{summary}{_RESET}"
        lines.append(summary)
        lines.append("All matched values are masked — raw PII and secrets are never printed.")
    else:
        lines.append("No Korean PII or secrets found.")

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)


def _list_rules() -> str:
    lines = [f"kr-pii-scanner {__version__} — {len(RULES)} rules", ""]
    width = max(len(rule.id) for rule in RULES)
    for rule in RULES:
        lines.append(f"{rule.severity.upper():<8} {rule.id:<{width}}  {rule.name_en} / {rule.name}")
        lines.append(f"{'':<8} {'':<{width}}  {rule.summary}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(_list_rules())
        return EXIT_OK

    ignore = None
    if not args.no_ignore_file:
        directories = [Path.cwd()] + [Path(path) for path in args.paths if Path(path).is_dir()]
        ignore = IgnoreSpec.from_files(directories)

    try:
        result = scan_paths(
            args.paths,
            exclude=args.exclude,
            ignore=ignore,
            min_confidence=args.min_confidence,
            max_bytes=args.max_file_size,
            follow_symlinks=args.follow_symlinks,
        )
    except FileNotFoundError as error:
        print(f"kr-pii-scan: path not found: {error}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - interactive
        print("kr-pii-scan: interrupted", file=sys.stderr)
        return 130

    if args.format == "json":
        print(format_json(result))
    else:
        print(format_text(result, color=_use_color(args), quiet=args.quiet))

    if result.count and args.fail_on_found:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

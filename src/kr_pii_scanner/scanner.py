"""Scanning engine: file walking, decoding, rule application and masking.

Everything here is offline and stateless.  The raw text of a match is only used
to validate it; every value that leaves this module is already masked.
"""

from __future__ import annotations

import os
import re
import time
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from ._version import __version__
from .rules import (
    CONFIDENCE_RANK,
    MEDIUM,
    RULES,
    SEVERITY_RANK,
    Rule,
)

DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "dist",
        "build",
        ".idea",
        ".vscode",
        ".next",
        ".nuxt",
        "vendor",
        "site-packages",
        ".terraform",
    }
)

BINARY_EXTENSIONS = frozenset(
    {
        ".7z", ".a", ".avi", ".bin", ".bmp", ".class", ".dll", ".dmg", ".doc", ".docx",
        ".eot", ".exe", ".flac", ".gif", ".gz", ".ico", ".jar", ".jpeg", ".jpg", ".lockb",
        ".m4a", ".mkv", ".mov", ".mp3", ".mp4", ".o", ".otf", ".pdf", ".png", ".ppt",
        ".pptx", ".pyc", ".pyd", ".so", ".sqlite", ".svgz", ".tar", ".tiff", ".ttf",
        ".wav", ".webm", ".webp", ".woff", ".woff2", ".xls", ".xlsx", ".zip",
    }
)

IGNORE_FILENAME = ".piiignore"
INLINE_IGNORE_MARKER = "pii-scan: ignore"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024


# ---------------------------------------------------------------------------
# .piiignore / --exclude support (a pragmatic subset of .gitignore syntax)
# ---------------------------------------------------------------------------


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    anchored = pattern.startswith("/")
    if anchored:
        pattern = pattern[1:]
    dir_only = pattern.endswith("/")
    if dir_only:
        pattern = pattern.rstrip("/")

    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            end = pattern.find("]", i + 1)
            if end == -1:
                out.append(re.escape(pattern[i]))
                i += 1
            else:
                body = pattern[i + 1 : end].replace("!", "^")
                out.append(f"[{body}]")
                i = end + 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1

    prefix = "^" if (anchored or "/" in pattern) else "^(?:.*/)?"
    suffix = "(?:/.*)?$" if dir_only else "$"
    return re.compile(prefix + "".join(out) + suffix)


class IgnoreSpec:
    """Ordered ignore patterns; the last matching pattern wins (gitignore style)."""

    def __init__(self, patterns: Iterable[str] = ()) -> None:
        self._rules: list[tuple[bool, re.Pattern[str]]] = []
        for raw in patterns:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            if negate:
                line = line[1:].strip()
            if not line:
                continue
            self._rules.append((negate, _glob_to_regex(line)))

    @classmethod
    def from_files(cls, directories: Iterable[Path], extra: Iterable[str] = ()) -> "IgnoreSpec":
        patterns: list[str] = []
        seen: set[Path] = set()
        for directory in directories:
            candidate = (directory / IGNORE_FILENAME).resolve()
            if candidate in seen or not candidate.is_file():
                continue
            seen.add(candidate)
            try:
                patterns.extend(candidate.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                continue
        patterns.extend(extra)
        return cls(patterns)

    def __bool__(self) -> bool:
        return bool(self._rules)

    def __len__(self) -> int:
        return len(self._rules)

    def match(self, rel_path: str, is_dir: bool = False) -> bool:
        rel_path = rel_path.replace(os.sep, "/")
        if rel_path.startswith("./"):
            rel_path = rel_path[2:]
        rel_path = rel_path.lstrip("/")
        ignored = False
        for negate, regex in self._rules:
            if regex.match(rel_path) or (is_dir and regex.match(rel_path + "/")):
                ignored = not negate
        return ignored


class PathFilter:
    """Combines .piiignore, --exclude globs and the built-in directory skip list."""

    def __init__(self, ignore: IgnoreSpec | None = None, exclude: Sequence[str] = ()) -> None:
        self.ignore = ignore or IgnoreSpec()
        self.exclude = [_glob_to_regex(pattern) for pattern in exclude]

    def is_ignored(self, rel_path: str, is_dir: bool = False) -> bool:
        rel_path = rel_path.replace(os.sep, "/")
        if self.ignore.match(rel_path, is_dir=is_dir):
            return True
        return any(
            regex.match(rel_path) or (is_dir and regex.match(rel_path + "/"))
            for regex in self.exclude
        )


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_name: str
    rule_name_en: str
    severity: str
    confidence: str
    path: str
    line: int
    column: int
    masked: str
    context: str

    def sort_key(self) -> tuple:
        return (self.path, self.line, self.column, SEVERITY_RANK.get(self.severity, 9), self.rule_id)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "name": self.rule_name,
            "name_en": self.rule_name_en,
            "severity": self.severity,
            "confidence": self.confidence,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "masked": self.masked,
            "context": self.context,
        }


@dataclass
class _Candidate:
    """A validated match, before its line is redacted and turned into a Finding."""

    rule: Rule
    start: int
    end: int
    line_no: int
    line_start: int
    line_text: str
    confidence: str
    masked: str


@dataclass
class ScanResult:
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[Finding] = field(default_factory=list)
    bytes_scanned: int = 0
    duration: float = 0.0
    roots: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def files_with_findings(self) -> int:
        return len({finding.path for finding in self.findings})

    def by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: SEVERITY_RANK.get(item[0], 9)))

    def to_dict(self) -> dict:
        return {
            "tool": "kr-pii-scanner",
            "version": __version__,
            "roots": self.roots,
            "scanned": {
                "files": self.files_scanned,
                "skipped": self.files_skipped,
                "bytes": self.bytes_scanned,
                "seconds": round(self.duration, 3),
            },
            "summary": {
                "total": self.count,
                "files_with_findings": self.files_with_findings,
                "by_rule": self.by_rule(),
                "by_severity": self.by_severity(),
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "note": "All matched values are masked. Raw PII and secrets are never printed.",
        }


# ---------------------------------------------------------------------------
# Masking
# ---------------------------------------------------------------------------


def apply_mask(rule: Rule, match: re.Match[str]) -> str:
    """Return the full match with the rule's mask applied to its mask group."""
    raw = match.group(0)
    group = rule.mask_group
    try:
        value = match.group(group)
        start, end = match.span(group)
    except (IndexError, KeyError):
        return rule.mask(raw)
    if value is None:
        return rule.mask(raw)
    rel_start, rel_end = start - match.start(), end - match.start()
    return raw[:rel_start] + rule.mask(value) + raw[rel_end:]


def redact_line(line: str, rules: Sequence[Rule] = RULES) -> str:
    """Mask every validated rule match on *line* before it is used as context."""
    hits: list[tuple[int, int, Rule, re.Match[str]]] = []
    for rule in rules:
        for match in rule.pattern.finditer(line):
            if rule.validate(match, line) is None:
                continue
            hits.append((match.start(), match.end(), rule, match))
    if not hits:
        return line
    hits.sort(key=lambda hit: (hit[0], -(hit[1] - hit[0])))
    pieces: list[str] = []
    cursor = 0
    for start, end, rule, match in hits:
        if start < cursor:
            continue
        pieces.append(line[cursor:start])
        pieces.append(apply_mask(rule, match))
        cursor = end
    pieces.append(line[cursor:])
    return "".join(pieces)


def _excerpt(redacted_line: str, position: int, limit: int = 160) -> str:
    """Build the short, already-redacted excerpt shown next to a finding."""
    if len(redacted_line) <= limit:
        return redacted_line.strip()
    lead = max(0, position - limit // 3)
    excerpt = redacted_line[lead : lead + limit].strip()
    prefix = "…" if lead > 0 else ""
    suffix = "…" if lead + limit < len(redacted_line) else ""
    return f"{prefix}{excerpt}{suffix}"


# ---------------------------------------------------------------------------
# Text / file scanning
# ---------------------------------------------------------------------------


def line_starts(text: str) -> list[int]:
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return starts


def scan_text(
    text: str,
    path: str = "<memory>",
    rules: Sequence[Rule] = RULES,
    min_confidence: str = MEDIUM,
) -> list[Finding]:
    """Scan *text* and return findings with masked values."""
    if min_confidence not in CONFIDENCE_RANK:
        raise ValueError(f"unknown confidence level: {min_confidence!r}")
    threshold = CONFIDENCE_RANK[min_confidence]
    starts = line_starts(text)
    candidates: list[_Candidate] = []
    seen: set[tuple[str, int, str]] = set()
    covered: list[tuple[int, int, int]] = []
    line_cache: dict[int, str] = {}
    ignored_lines: set[int] = set()

    for rule in rules:
        for match in rule.pattern.finditer(text):
            start, end = match.span()
            line_no = bisect_right(starts, start)
            line_start = starts[line_no - 1]
            line_text = line_cache.get(line_no)
            if line_text is None:
                if line_no in ignored_lines:
                    continue
                line_end = starts[line_no] - 1 if line_no < len(starts) else len(text)
                line_text = text[line_start:line_end]
                if INLINE_IGNORE_MARKER in line_text:
                    ignored_lines.add(line_no)
                    continue
                line_cache[line_no] = line_text

            masked = apply_mask(rule, match)
            key = (rule.id, line_no, masked)
            if key in seen:
                continue

            severity_rank = SEVERITY_RANK.get(rule.severity, 9)
            # Skip a span already reported: either nested inside an earlier finding, or
            # wrapping one (e.g. an `api_key = "AKIA…"` assignment around the AWS key).
            duplicate = any(
                (lo <= start and end <= hi)
                or (start <= lo and hi <= end and covered_rank <= severity_rank)
                for lo, hi, covered_rank in covered
            )
            if duplicate:
                continue

            confidence = rule.validate(match, line_text)
            if confidence is None or CONFIDENCE_RANK[confidence] > threshold:
                continue

            seen.add(key)
            covered.append((start, end, severity_rank))
            candidates.append(
                _Candidate(
                    rule=rule,
                    start=start,
                    end=end,
                    line_no=line_no,
                    line_start=line_start,
                    line_text=line_text,
                    confidence=confidence,
                    masked=masked,
                )
            )

    # Redact each affected line once, then cut the excerpt around every finding.
    candidates.sort(key=lambda candidate: (candidate.line_no, candidate.start))
    findings: list[Finding] = []
    by_line: dict[int, list[_Candidate]] = {}
    for candidate in candidates:
        by_line.setdefault(candidate.line_no, []).append(candidate)
    for line_no, group in by_line.items():
        redacted = redact_line(group[0].line_text)
        cursor = 0
        for candidate in group:
            position = redacted.find(candidate.masked, cursor)
            if position < 0:
                position = min(cursor, len(redacted))
            cursor = position + len(candidate.masked)
            findings.append(
                Finding(
                    rule_id=candidate.rule.id,
                    rule_name=candidate.rule.name,
                    rule_name_en=candidate.rule.name_en,
                    severity=candidate.rule.severity,
                    confidence=candidate.confidence,
                    path=path,
                    line=line_no,
                    column=candidate.start - candidate.line_start + 1,
                    masked=candidate.masked,
                    context=_excerpt(redacted, position),
                )
            )

    findings.sort(key=lambda finding: finding.sort_key())
    return findings


def decode_bytes(data: bytes) -> str | None:
    """Decode file bytes as text (UTF-8 first, then CP949/EUC-KR). ``None`` = binary."""
    if b"\x00" in data[:8192]:
        return None
    for encoding in ("utf-8-sig", "utf-8", "cp949"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def read_text_file(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> tuple[str | None, str]:
    """Return ``(text, skip_reason)`` for *path*."""
    try:
        size = path.stat().st_size
    except OSError:
        return None, "unreadable"
    if size > max_bytes:
        return None, "too-large"
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return None, "binary"
    try:
        data = path.read_bytes()
    except OSError:
        return None, "unreadable"
    text = decode_bytes(data)
    if text is None:
        return None, "binary"
    return text, ""


def iter_files(
    roots: Sequence[Path],
    path_filter: PathFilter,
    follow_symlinks: bool = False,
) -> Iterator[Path]:
    """Yield files under *roots*, honouring the ignore/exclude rules."""
    for root in roots:
        if root.is_file():
            yield root
            continue
        if not root.is_dir():
            raise FileNotFoundError(str(root))
        for current, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
            rel_dir = os.path.relpath(current, root)
            rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
            kept: list[str] = []
            for name in sorted(dirnames):
                if name in DEFAULT_EXCLUDE_DIRS:
                    continue
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if path_filter.is_ignored(rel, is_dir=True):
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if path_filter.is_ignored(rel):
                    continue
                yield Path(current) / name


def scan_paths(
    paths: Sequence[str | os.PathLike[str]],
    *,
    exclude: Sequence[str] = (),
    ignore: IgnoreSpec | None = None,
    min_confidence: str = MEDIUM,
    max_bytes: int = DEFAULT_MAX_BYTES,
    follow_symlinks: bool = False,
    rules: Sequence[Rule] = RULES,
) -> ScanResult:
    """Recursively scan *paths* and return a :class:`ScanResult`."""
    roots = [Path(path) for path in paths] or [Path(".")]
    for root in roots:
        if not root.exists():
            raise FileNotFoundError(str(root))

    if ignore is None:
        directories = [Path.cwd()] + [root for root in roots if root.is_dir()]
        ignore = IgnoreSpec.from_files(directories)
    path_filter = PathFilter(ignore=ignore, exclude=exclude)

    started = time.perf_counter()
    result = ScanResult(roots=[str(root) for root in roots])
    for file_path in iter_files(roots, path_filter, follow_symlinks=follow_symlinks):
        text, reason = read_text_file(file_path, max_bytes=max_bytes)
        if text is None:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.bytes_scanned += len(text.encode("utf-8", errors="replace"))
        result.findings.extend(
            scan_text(text, path=str(file_path), rules=rules, min_confidence=min_confidence)
        )
    result.findings.sort(key=lambda finding: finding.sort_key())
    result.duration = time.perf_counter() - started
    return result

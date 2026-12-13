"""kr-pii-scanner — a zero-dependency scanner for Korean PII and secrets.

The scanner validates every candidate (checksum, birth date, issuer prefix or
context keyword) and only ever returns masked values.
"""

from ._version import __version__
from .rules import RULES, Rule, get_rule
from .scanner import Finding, ScanResult, scan_paths, scan_text

__all__ = [
    "__version__",
    "RULES",
    "Rule",
    "get_rule",
    "Finding",
    "ScanResult",
    "scan_paths",
    "scan_text",
]

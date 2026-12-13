"""Detection rules for Korean PII and hard-coded secrets.

Design notes
------------
* **A regex hit alone is never enough.**  Every rule validates its candidate —
  with a checksum (RRN/FRN/BRN/card), a plausible birth date, an issuer prefix,
  or a context keyword on the same line.  Random digit strings therefore do not
  fill a CI log with noise.
* ``Rule.validate`` returns a confidence level, or ``None`` to discard the hit:

  ``high``    the value validates itself (checksum, Luhn + card issuer, provider token prefix)
  ``medium``  strong structural pattern, or pattern + context keyword
  ``low``     pattern only; hidden unless ``--min-confidence low`` is passed

* ``Rule.mask`` produces the only form of a value that ever leaves the scanner.
  The raw matched text stays in memory and is never printed, logged or serialised.
* Pure standard library, no network, no state.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

CRITICAL = "critical"
SEV_HIGH = "high"
SEV_MEDIUM = "medium"
SEV_LOW = "low"

CONFIDENCE_LEVELS = (HIGH, MEDIUM, LOW)
CONFIDENCE_RANK = {HIGH: 0, MEDIUM: 1, LOW: 2}
SEVERITY_RANK = {CRITICAL: 0, SEV_HIGH: 1, SEV_MEDIUM: 2, SEV_LOW: 3}

# ---------------------------------------------------------------------------
# Public validation helpers (also used by the test suite)
# ---------------------------------------------------------------------------

_RRN_WEIGHTS = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
_CENTURY_BY_GENDER = {
    1: 1900,
    2: 1900,
    3: 2000,
    4: 2000,
    5: 1900,
    6: 1900,
    7: 2000,
    8: 2000,
    9: 1800,
    0: 1800,
}


def digits_of(value: str) -> str:
    """Return only the decimal digits of *value*."""
    return "".join(ch for ch in value if ch.isdigit())


def rrn_checksum_ok(digits: str) -> bool:
    """Korean Resident Registration Number (주민등록번호) check digit.

    Weights 2,3,4,5,6,7,8,9,2,3,4,5 over the first 12 digits;
    check digit = (11 - sum % 11) % 10.
    """
    digits = digits_of(digits)
    if len(digits) != 13:
        return False
    total = sum(int(ch) * w for ch, w in zip(digits[:12], _RRN_WEIGHTS))
    return (11 - total % 11) % 10 == int(digits[12])


def frn_checksum_ok(digits: str) -> bool:
    """Alien Registration Number (외국인등록번호) check digit.

    Same weights as the RRN, with ``+2`` applied before the final modulo
    (the rule that distinguishes a foreigner number from a citizen number).
    """
    digits = digits_of(digits)
    if len(digits) != 13:
        return False
    total = sum(int(ch) * w for ch, w in zip(digits[:12], _RRN_WEIGHTS))
    return ((11 - total % 11) % 10 + 2) % 10 == int(digits[12])


def business_number_checksum_ok(digits: str) -> bool:
    """Korean Business Registration Number (사업자등록번호) check digit."""
    digits = digits_of(digits)
    if len(digits) != 10:
        return False
    weights = (1, 3, 7, 1, 3, 7, 1, 3, 5)
    total = sum(int(ch) * w for ch, w in zip(digits[:9], weights))
    total += (int(digits[8]) * 5) // 10
    return (10 - total % 10) % 10 == int(digits[9])


def luhn_ok(digits: str) -> bool:
    """Luhn (mod-10) checksum used by payment cards."""
    digits = digits_of(digits)
    if not digits:
        return False
    total = 0
    for index, ch in enumerate(reversed(digits)):
        number = int(ch)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def birth_date_ok(yymmdd: str, gender_digit: int, today: Optional[_dt.date] = None) -> bool:
    """True when *yymmdd* is a real date under the century implied by the gender digit."""
    if len(yymmdd) != 6 or not yymmdd.isdigit():
        return False
    century = _CENTURY_BY_GENDER.get(gender_digit)
    if century is None:
        return False
    year = century + int(yymmdd[:2])
    try:
        born = _dt.date(year, int(yymmdd[2:4]), int(yymmdd[4:6]))
    except ValueError:
        return False
    today = today or _dt.date.today()
    if year < 1900 and gender_digit not in (9, 0):
        return False
    return born <= today


# ---------------------------------------------------------------------------
# Masking helpers — the only representation of a value that leaves the scanner
# ---------------------------------------------------------------------------


def mask_digits(value: str, keep_head: int = 0, keep_tail: int = 0, filler: str = "*") -> str:
    """Mask digits of *value* while keeping separators and the requested edges."""
    positions = [i for i, ch in enumerate(value) if ch.isdigit()]
    start = max(keep_head, 0)
    stop = len(positions) - keep_tail if keep_tail else len(positions)
    chars = list(value)
    for pos in positions[start:stop]:
        chars[pos] = filler
    return "".join(chars)


def mask_token(value: str, keep: int = 4, filler: str = "*") -> str:
    """Keep the first *keep* characters of a token and mask the rest."""
    value = value.strip()
    if len(value) <= keep:
        return filler * len(value)
    return value[:keep] + filler * (len(value) - keep)


_URL_CREDENTIALS = re.compile(r"://([^/@:\s]+):([^/@\s]+)@")
_URL_SECRET_PARAM = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|secret|token|api[_-]?key|apikey)=)([^&\s#]+)"
)


def mask_url(value: str) -> str:
    """Mask the password part of a URL/DSN and any secret query parameter."""
    masked = _URL_CREDENTIALS.sub(lambda m: f"://{m.group(1)}:***@", value)
    return _URL_SECRET_PARAM.sub(lambda m: f"{m.group(1)}***", masked)


def mask_private_key(value: str) -> str:
    return "-----BEGIN PRIVATE KEY----- [REDACTED]"  # pii-scan: ignore


# ---------------------------------------------------------------------------
# Context keywords (checked on the same line only)
# ---------------------------------------------------------------------------

_CONTEXT_RRN = re.compile(
    r"(주민\s*(?:등록)?\s*번호|주민번호|주민등록|rrn|resident\s*registration|social\s*security)",
    re.IGNORECASE,
)
_CONTEXT_FRN = re.compile(
    r"(외국인\s*(?:등록)?\s*번호|외국인등록|외국인번호|alien\s*registration|arc\s*(?:no|number)?|frn)",
    re.IGNORECASE,
)
_CONTEXT_BIZ = re.compile(
    r"(사업자\s*(?:등록)?\s*번호|사업자번호|사업자등록|법인\s*번호|business\s*(?:registration\s*)?number|brn)",
    re.IGNORECASE,
)
_CONTEXT_PASSPORT = re.compile(r"(여권\s*(?:번호|no|number)?|passport\s*(?:no|number)?)", re.IGNORECASE)
_CONTEXT_PHONE = re.compile(r"(휴대\s*(?:폰|전화)|핸드폰|연락처|mobile|phone|cell)", re.IGNORECASE)
_CONTEXT_CARD = re.compile(
    r"(카드\s*(?:번호|no|number)?|신용카드|체크카드|결제|credit\s*card|card\s*(?:no|number)|pan)",
    re.IGNORECASE,
)
_CONTEXT_ACCOUNT = re.compile(
    r"(계좌\s*(?:번호|no|number)?|통장|입금|송금|account\s*(?:no|number)?|acct|bank\s*account)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Rule model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    """One detection rule: pattern, validator and masker.

    ``mask_group`` selects the part of the match that ``mask`` is applied to
    (``0`` = the whole match, or a named group such as ``"value"``), so that a
    secret assignment keeps its key name visible while the value is hidden.
    """

    id: str
    name: str
    name_en: str
    severity: str
    summary: str
    pattern: re.Pattern[str]
    validate: Callable[[re.Match[str], str], Optional[str]]
    mask: Callable[[str], str]
    mask_group: int | str = 0


def _has_separator(raw: str) -> bool:
    return "-" in raw or " " in raw


def _validate_rrn(match: re.Match[str], line: str) -> Optional[str]:
    digits = match.group(1) + match.group(2)
    gender = int(digits[6])
    if gender not in (1, 2, 3, 4, 9, 0):  # 5-8 is a foreigner number
        return None
    if not birth_date_ok(digits[:6], gender):
        return None
    has_context = bool(_CONTEXT_RRN.search(line))
    if rrn_checksum_ok(digits):
        # A 13-digit run with no separator can also be an order id; only the
        # 6-7 grouping, a keyword or --min-confidence low promotes it.
        if _has_separator(match.group(0)) or has_context:
            return HIGH
        return LOW
    return MEDIUM if has_context else None


def _validate_frn(match: re.Match[str], line: str) -> Optional[str]:
    digits = match.group(1) + match.group(2)
    gender = int(digits[6])
    if gender not in (5, 6, 7, 8):
        return None
    if not birth_date_ok(digits[:6], gender):
        return None
    has_context = bool(_CONTEXT_FRN.search(line))
    if frn_checksum_ok(digits):
        if _has_separator(match.group(0)) or has_context:
            return HIGH
        return LOW
    return MEDIUM if has_context else None


def _validate_brn(match: re.Match[str], line: str) -> Optional[str]:
    digits = match.group(1) + match.group(2) + match.group(3)
    raw = match.group(0)
    if len(set(digits)) == 1:  # 000-00-00000 passes the checksum; it is not a number
        return None
    has_context = bool(_CONTEXT_BIZ.search(line))
    if business_number_checksum_ok(digits):
        # A bare 10-digit run (timestamps, ids) is too easy to confuse with a BRN,
        # so it needs either the familiar 3-2-5 grouping or a keyword next to it.
        if _has_separator(raw) or has_context:
            return HIGH
        return LOW
    return MEDIUM if has_context else None


def _validate_passport(match: re.Match[str], line: str) -> Optional[str]:
    return HIGH if _CONTEXT_PASSPORT.search(line) else MEDIUM


def _validate_passport_legacy(match: re.Match[str], line: str) -> Optional[str]:
    # An 8-digit run is only meaningful next to a passport keyword.
    return MEDIUM if _CONTEXT_PASSPORT.search(line) else None


def _validate_phone(match: re.Match[str], line: str) -> Optional[str]:
    digits = "".join(match.groups())
    tail = digits[3:]
    if len(set(tail)) == 1 or tail == "01234567":  # placeholder-looking
        return None
    return HIGH if _CONTEXT_PHONE.search(line) else MEDIUM


_CARD_IIN_2 = {"34", "37", "62", "65", "36", "38"}
_CARD_IIN_4 = {"6011"}


def _card_issuer_ok(digits: str) -> bool:
    prefix2, prefix4 = digits[:2], digits[:4]
    if digits[0] == "4":  # Visa
        return True
    if 51 <= int(prefix2) <= 55:  # Mastercard
        return True
    if 2221 <= int(prefix4) <= 2720:  # Mastercard 2-series
        return True
    if prefix2 in _CARD_IIN_2:  # Amex, UnionPay, Discover, Diners
        return True
    if prefix4 in _CARD_IIN_4:  # Discover
        return True
    if 3528 <= int(prefix4) <= 3589:  # JCB
        return True
    if 300 <= int(prefix4[:3]) <= 305:  # Diners
        return True
    return False


def _validate_card(match: re.Match[str], line: str) -> Optional[str]:
    digits = "".join(match.groups())
    if len(set(digits)) == 1 or not luhn_ok(digits):
        return None
    if _card_issuer_ok(digits):
        return HIGH
    if _CONTEXT_CARD.search(line):  # domestic-only card ranges still deserve a report
        return MEDIUM
    return None


def _validate_account(match: re.Match[str], line: str) -> Optional[str]:
    digits = "".join(match.groups())
    if not (9 <= len(digits) <= 16):
        return None
    if re.fullmatch(r"01[016789]\d{7,8}", digits):  # a mobile number, not an account
        return None
    if len(digits) == 10 and business_number_checksum_ok(digits):  # a BRN, handled elsewhere
        return None
    if len(digits) == 16 and luhn_ok(digits):  # a card number, handled elsewhere
        return None
    return MEDIUM if _CONTEXT_ACCOUNT.search(line) else None


_URL_MASKED_PASSWORD = re.compile(r":(?:\*{2,}|\*{2,}[^@]*)@")


def _already_masked_url(url: str) -> bool:
    """True when the printed value is already a kr-pii-scanner mask."""
    return bool(_URL_MASKED_PASSWORD.search(url))


def _validate_db_url(match: re.Match[str], line: str) -> Optional[str]:
    url = match.group(0)
    if _already_masked_url(url):
        return None  # re-scanning one of our own reports
    if "@" in url or _URL_SECRET_PARAM.search(url):
        return HIGH
    return None  # a bare DB host is not PII


def _validate_url_credentials(match: re.Match[str], line: str) -> Optional[str]:
    if _already_masked_url(match.group(0)):
        return None
    return HIGH


_PLACEHOLDER = re.compile(
    r"""(?ix)^(?:
        x{3,}|\*{3,}|\.{3,}|-+|0+|1+|1234\d*|12345\d*|abcd\d*|
        (?:test|dummy|sample|example|fake|mock|demo)\w*|
        change[_-]?me|placeholder|redacted|todo|fixme|none|null|nil|true|false|n/?a|
        your[_-].*|my[_-].*|some[_-].*|<.*>|\{\{.*\}\}|\$\{.*\}|%\(.*\)s|%.*%
    )$"""
)

_REFERENCE_VALUE = re.compile(
    r"^(?:os\.|sys\.|getenv|environ|env\[|process\.env|settings\.|config\.|conf\.|self\.|cls\.|"
    r"args\.|params\.|\$|%|\{|\<|\[|\()"
)


def _validate_secret(match: re.Match[str], line: str) -> Optional[str]:
    value = match.group("value")
    stars = value.count("*")
    if "…" in value or (stars >= 4 and stars * 2 >= len(value)):  # already masked / truncated
        return None
    if _PLACEHOLDER.match(value.rstrip("!@#$%^&*?~")) or _REFERENCE_VALUE.match(value):
        return None
    if "(" in value:  # a function call, not a literal
        return None
    if value.isupper() and value.replace("_", "").isalpha():  # password = DB_PASSWORD
        return None
    if len(set(value)) <= 3:  # aaaaaaaa / 00000000
        return None
    classes = sum(
        bool(re.search(pattern, value))
        for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    if len(value) >= 16 and classes >= 2:
        return HIGH
    return MEDIUM


def _validate_provider_token(match: re.Match[str], line: str) -> Optional[str]:
    return HIGH


# ---------------------------------------------------------------------------
# Rule set (ordered: specific, high-signal rules first so that a generic rule
# does not report the same span again)
# ---------------------------------------------------------------------------

RULES: tuple[Rule, ...] = (
    Rule(
        id="private-key",
        name="개인키 블록",
        name_en="Private key block",
        severity=CRITICAL,
        summary="PEM private key committed to the repository.",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
        validate=_validate_provider_token,
        mask=mask_private_key,
    ),
    Rule(
        id="aws-access-key-id",
        name="AWS 액세스 키 ID",
        name_en="AWS access key ID",
        severity=CRITICAL,
        summary="AWS access key ID (AKIA…, ASIA…).",
        pattern=re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])"),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=4),
    ),
    Rule(
        id="aws-secret-access-key",
        name="AWS 시크릿 키",
        name_en="AWS secret access key",
        severity=CRITICAL,
        summary="40-character AWS secret next to an aws_secret_access_key assignment.",
        pattern=re.compile(
            r"(?i)aws[_-]?secret[_-]?access[_-]?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"
        ),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=0),
        mask_group=1,
    ),
    Rule(
        id="google-api-key",
        name="Google API 키",
        name_en="Google API key",
        severity=CRITICAL,
        summary="Google API key (AIza…).",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=4),
    ),
    Rule(
        id="github-token",
        name="GitHub 토큰",
        name_en="GitHub token",
        severity=CRITICAL,
        summary="GitHub personal access / app token (ghp_, gho_, github_pat_…).",
        pattern=re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=4),
    ),
    Rule(
        id="slack-token",
        name="Slack 토큰",
        name_en="Slack token",
        severity=CRITICAL,
        summary="Slack bot/user/app token (xox…).",
        pattern=re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}"),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=5),
    ),
    Rule(
        id="stripe-key",
        name="Stripe 키",
        name_en="Stripe key",
        severity=CRITICAL,
        summary="Stripe secret or restricted key (sk_live_, rk_live_…).",
        pattern=re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
        validate=_validate_provider_token,
        mask=lambda v: mask_token(v, keep=8),
    ),
    Rule(
        id="rrn",
        name="주민등록번호",
        name_en="Korean RRN",
        severity=CRITICAL,
        summary="13-digit resident registration number with a valid birth date and check digit.",
        pattern=re.compile(r"(?<!\d)(\d{6})[ -]?(\d{7})(?!\d)"),
        validate=_validate_rrn,
        mask=lambda v: mask_digits(v, keep_head=7),
    ),
    Rule(
        id="foreigner-id",
        name="외국인등록번호",
        name_en="Alien registration number",
        severity=CRITICAL,
        summary="13-digit alien registration number (gender digit 5-8, FRN checksum).",
        pattern=re.compile(r"(?<!\d)(\d{6})[ -]?(\d{7})(?!\d)"),
        validate=_validate_frn,
        mask=lambda v: mask_digits(v, keep_head=7),
    ),
    Rule(
        id="card-number",
        name="카드번호",
        name_en="Payment card number",
        severity=CRITICAL,
        summary="16-digit card number passing Luhn and a known issuer range.",
        pattern=re.compile(r"(?<!\d)(\d{4})[ -]?(\d{4})[ -]?(\d{4})[ -]?(\d{4})(?!\d)"),
        validate=_validate_card,
        mask=lambda v: mask_digits(v, keep_tail=4),
    ),
    Rule(
        id="card-number-amex",
        name="카드번호 (Amex)",
        name_en="Amex card number",
        severity=CRITICAL,
        summary="15-digit American Express number (4-6-5 grouping).",
        pattern=re.compile(r"(?<!\d)(3[47]\d{2})[ -]?(\d{6})[ -]?(\d{5})(?!\d)"),
        validate=_validate_card,
        mask=lambda v: mask_digits(v, keep_tail=4),
    ),
    Rule(
        id="db-connection-string",
        name="DB 접속 문자열",
        name_en="Database connection string",
        severity=CRITICAL,
        summary="Database DSN that embeds a user name and password.",
        pattern=re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|"
            r"mssql|sqlserver|oracle|clickhouse|jdbc:[a-z]+)://[^\s\"'<>`]+"
        ),
        validate=_validate_db_url,
        mask=mask_url,
    ),
    Rule(
        id="url-credentials",
        name="URL 내 자격증명",
        name_en="Credentials in URL",
        severity="high",
        summary="user:password embedded in an http(s) URL.",
        pattern=re.compile(r"(?i)\bhttps?://[^/\s:@\"'<>]+:[^/\s@\"'<>]+@[^\s\"'<>]+"),
        validate=_validate_url_credentials,
        mask=mask_url,
    ),
    Rule(
        id="brn",
        name="사업자등록번호",
        name_en="Business registration number",
        severity="high",
        summary="10-digit business registration number with a valid check digit.",
        pattern=re.compile(r"(?<!\d)(\d{3})[ -]?(\d{2})[ -]?(\d{5})(?!\d)"),
        validate=_validate_brn,
        mask=lambda v: mask_digits(v, keep_head=3),
    ),
    Rule(
        id="passport",
        name="여권번호",
        name_en="Passport number",
        severity="high",
        summary="Korean passport number, new format (M/S/R/G/D + 8 digits).",
        pattern=re.compile(r"(?<![A-Za-z0-9])([MSRDG])(\d{8})(?![A-Za-z0-9])"),
        validate=_validate_passport,
        mask=lambda v: mask_digits(v, keep_head=1, keep_tail=2),
    ),
    Rule(
        id="passport-legacy",
        name="여권번호 (구형)",
        name_en="Passport number (legacy)",
        severity="high",
        summary="Legacy 8-digit passport number; reported only next to a passport keyword.",
        pattern=re.compile(r"(?<!\d)(\d{8})(?!\d)"),
        validate=_validate_passport_legacy,
        mask=lambda v: mask_digits(v, keep_tail=2),
    ),
    Rule(
        id="account-number",
        name="계좌번호",
        name_en="Bank account number",
        severity="high",
        summary="Hyphenated bank account number next to a 계좌/입금/account keyword.",
        pattern=re.compile(r"(?<![\d-])(\d{2,6})-(\d{2,6})-(\d{2,8})(?![\d-])"),
        validate=_validate_account,
        mask=lambda v: mask_digits(v, keep_tail=4),
    ),
    Rule(
        id="mobile-phone",
        name="휴대폰 번호",
        name_en="Korean mobile number",
        severity="medium",
        summary="010/011/016/017/018/019 mobile number.",
        pattern=re.compile(r"(?<!\d)(01[016789])[ .-]?(\d{3,4})[ .-]?(\d{4})(?!\d)"),
        validate=_validate_phone,
        mask=lambda v: mask_digits(v, keep_head=3, keep_tail=4),
    ),
    Rule(
        id="secret-assignment",
        name="하드코딩된 시크릿",
        name_en="Hard-coded secret",
        severity="high",
        summary="password/api_key/token/secret assignment with a literal value.",
        pattern=re.compile(
            r"(?i)(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z0-9_.-]{0,32}(?:api[_-]?key|apikey|secret[_-]?key|secret|client[_-]?secret|"
            r"access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|"
            r"password|passwd|pwd|passphrase)[A-Za-z0-9_.-]{0,32})\s*[:=]\s*"
            r"(?P<quote>[\"']?)(?P<value>[^\s\"'#,;)\]}]{8,})(?P=quote)"
        ),
        validate=_validate_secret,
        mask=lambda v: mask_token(v, keep=4),
        mask_group="value",
    ),
)


def get_rule(rule_id: str) -> Rule:
    """Return the rule with *rule_id* (raises ``KeyError`` otherwise)."""
    for rule in RULES:
        if rule.id == rule_id:
            return rule
    raise KeyError(rule_id)


def iter_rules() -> Iterable[Rule]:
    return iter(RULES)

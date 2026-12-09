"""Detect likely committed API keys, tokens, and credentials in dotenv files."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Dict, List, Pattern, Tuple

from .diff import mask_value
from .parser import EnvEntry, ParseResult


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    severity: str  # "high" or "medium"
    pattern: Pattern[str]
    description: str


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    severity: str
    key: str
    line: int
    message: str
    redacted_value: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "key": self.key,
            "line": self.line,
            "message": self.message,
            "redacted_value": self.redacted_value,
        }


SECRET_RULES: Tuple[SecretRule, ...] = (
    SecretRule(
        "AWS_ACCESS_KEY_ID", "high",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        "AWS Access Key ID detected",
    ),
    SecretRule(
        "GITHUB_TOKEN", "high",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "GitHub Personal Access Token detected",
    ),
    SecretRule(
        "STRIPE_LIVE_KEY", "high",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"),
        "Stripe live secret/restricted key detected",
    ),
    SecretRule(
        "STRIPE_TEST_KEY", "medium",
        re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{16,}\b"),
        "Stripe test secret/restricted key detected",
    ),
    SecretRule(
        "ANTHROPIC_API_KEY", "high",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        "Anthropic API key detected",
    ),
)


EXTRA_RULES: Tuple[SecretRule, ...] = (
    SecretRule(
        "OPENAI_API_KEY", "high",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        "OpenAI-style API key detected",
    ),
    SecretRule(
        "SLACK_TOKEN", "high",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "Slack API token detected",
    ),
    SecretRule(
        "GOOGLE_API_KEY", "high",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API key detected",
    ),
    SecretRule(
        "PRIVATE_KEY_PEM", "high",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Private key PEM header detected",
    ),
    SecretRule(
        "JWT_TOKEN", "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "Hardcoded JWT token detected",
    ),
)

ALL_SECRET_RULES: Tuple[SecretRule, ...] = SECRET_RULES + EXTRA_RULES

DB_URL_CREDS_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://"
    r"(?P<user>[^:\s/]+):(?P<pwd>[^@\s/]+)@(?P<host>[^\s/]+)"
)

SENSITIVE_KEY_RE = re.compile(
    r"(?:SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|PASS(?:WORD|WD)?|ACCESS_?KEY|"
    r"AUTH_?KEY|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY)",
    re.IGNORECASE,
)

PLACEHOLDER_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{\{[^}]+\}\}$"),
    re.compile(r"^(?:your[_-]|change[_-]?me|replace[_-]?me|placeholder|example|dummy|fake|todo|none|null|test|dev|local)", re.I),
    re.compile(r"^[xX*_\-\.]{4,}$"),
    re.compile(r"^(?:password|secret|token|apikey|api_key|changeme|postgres|root|admin)$", re.I),
)


def is_placeholder(value: str) -> bool:
    """Return True if value looks like an obvious template placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    return any(pat.search(stripped) for pat in PLACEHOLDER_PATTERNS)


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_entry(entry: EnvEntry) -> List[SecretFinding]:
    """Scan a single EnvEntry for known secret patterns and high-entropy credentials."""
    findings: List[SecretFinding] = []
    val = entry.value.strip()
    if not val:
        return findings

    matched = False
    for rule in ALL_SECRET_RULES:
        if rule.pattern.search(val):
            if rule.rule_id == "OPENAI_API_KEY" and any(
                f.rule_id == "ANTHROPIC_API_KEY" for f in findings
            ):
                continue
            findings.append(SecretFinding(
                rule.rule_id, rule.severity, entry.key, entry.line,
                f"{rule.description} in '{entry.key}'.", mask_value(val),
            ))
            matched = True

    db_match = DB_URL_CREDS_RE.search(val)
    if db_match and not is_placeholder(db_match.group("pwd")):
        findings.append(SecretFinding(
            "DATABASE_URL_CREDENTIALS", "high", entry.key, entry.line,
            f"Database/broker URL with non-placeholder password in '{entry.key}'.",
            mask_value(val),
        ))
        matched = True

    if not matched and SENSITIVE_KEY_RE.search(entry.key):
        if not is_placeholder(val) and len(val) >= 16 and not val.startswith(("http://", "https://", "/")):
            ent = shannon_entropy(val)
            if ent >= 3.3:
                findings.append(SecretFinding(
                    "SUSPICIOUS_HIGH_ENTROPY_SECRET", "medium", entry.key, entry.line,
                    f"Sensitive key '{entry.key}' has a high-entropy value (entropy={ent:.2f}).",
                    mask_value(val),
                ))
    return findings


def scan_secrets(parsed: ParseResult) -> List[SecretFinding]:
    """Scan all entries in a ParseResult for likely committed secrets."""
    findings: List[SecretFinding] = []
    for entry in parsed.all_entries:
        findings.extend(scan_entry(entry))
    return findings

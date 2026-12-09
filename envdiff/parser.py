"""Parser and syntax linter for dotenv files (Python stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple


KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
EXPORT_PREFIX_PATTERN = re.compile(r"^export\s+")


@dataclass(frozen=True)
class EnvEntry:
    """A single parsed key=value entry from a dotenv file."""

    key: str
    value: str
    line: int
    raw: str
    quoted: bool = False
    quote_char: Optional[str] = None
    exported: bool = False


@dataclass(frozen=True)
class LintIssue:
    """A syntax error or style warning detected while parsing a dotenv file."""

    severity: str  # "error" or "warning"
    code: str
    line: int
    message: str
    key: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "line": self.line,
            "message": self.message,
            "key": self.key,
        }


@dataclass
class ParseResult:
    """Result of parsing and linting a dotenv source."""

    source: str
    entries: Dict[str, EnvEntry] = field(default_factory=dict)
    all_entries: List[EnvEntry] = field(default_factory=list)
    issues: List[LintIssue] = field(default_factory=list)

    @property
    def errors(self) -> List[LintIssue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> List[LintIssue]:
        return [i for i in self.issues if i.severity == "warning"]

    @property
    def has_errors(self) -> bool:
        return any(i.severity == "error" for i in self.issues)

    @property
    def has_warnings(self) -> bool:
        return any(i.severity == "warning" for i in self.issues)


def _parse_double_quoted(raw_val: str, line_num: int, key: str) -> Tuple[str, List[LintIssue]]:
    """Parse a double-quoted value supporting standard escape sequences."""
    issues: List[LintIssue] = []
    chars: List[str] = []
    i = 1
    closed = False
    length = len(raw_val)
    escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "$": "$"}

    while i < length:
        ch = raw_val[i]
        if ch == "\\":
            if i + 1 < length:
                nxt = raw_val[i + 1]
                chars.append(escape_map.get(nxt, "\\" + nxt))
                i += 2
                continue
            chars.append("\\")
            i += 1
            continue
        if ch == '"':
            closed = True
            i += 1
            break
        chars.append(ch)
        i += 1

    if not closed:
        issues.append(LintIssue(
            severity="error", code="UNCLOSED_QUOTE", line=line_num, key=key,
            message=f"Unclosed double quote for key '{key}'.",
        ))
        return "".join(chars), issues

    trailing = raw_val[i:].strip()
    if trailing and not trailing.startswith("#"):
        issues.append(LintIssue(
            severity="error", code="TRAILING_CHARACTERS", line=line_num, key=key,
            message=f"Unexpected characters after closing quote for key '{key}': {trailing!r}.",
        ))
    return "".join(chars), issues


def _parse_single_quoted(raw_val: str, line_num: int, key: str) -> Tuple[str, List[LintIssue]]:
    """Parse a single-quoted value (literal, no escape expansion)."""
    issues: List[LintIssue] = []
    close_idx = raw_val.find("'", 1)
    if close_idx == -1:
        issues.append(LintIssue(
            severity="error", code="UNCLOSED_QUOTE", line=line_num, key=key,
            message=f"Unclosed single quote for key '{key}'.",
        ))
        return raw_val[1:], issues

    value = raw_val[1:close_idx]
    trailing = raw_val[close_idx + 1 :].strip()
    if trailing and not trailing.startswith("#"):
        issues.append(LintIssue(
            severity="error", code="TRAILING_CHARACTERS", line=line_num, key=key,
            message=f"Unexpected characters after closing quote for key '{key}': {trailing!r}.",
        ))
    return value, issues


def _parse_unquoted(raw_val: str, line_num: int, key: str) -> Tuple[str, List[LintIssue]]:
    """Parse an unquoted value, stripping inline comments preceded by whitespace."""
    issues: List[LintIssue] = []
    comment_match = re.search(r"\s+#", raw_val)
    if comment_match:
        value = raw_val[: comment_match.start()].rstrip()
    else:
        value = raw_val.rstrip()

    if " " in value or "\t" in value:
        issues.append(LintIssue(
            severity="warning", code="UNQUOTED_WHITESPACE", line=line_num, key=key,
            message=f"Unquoted value for '{key}' contains whitespace; wrap it in quotes.",
        ))
    return value, issues


def parse_env_text(text: str, source: str = "<string>") -> ParseResult:
    """Parse and lint dotenv content provided as a string."""
    result = ParseResult(source=source)
    seen_lines: Dict[str, int] = {}

    if text.startswith("\ufeff"):
        text = text[1:]

    for line_num, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        working = raw_line.lstrip()
        exported = False
        export_match = EXPORT_PREFIX_PATTERN.match(working)
        if export_match:
            exported = True
            working = working[export_match.end() :]

        if "=" not in working:
            result.issues.append(LintIssue(
                severity="error", code="SYNTAX_NO_EQUALS", line=line_num,
                message=f"Missing '=' assignment on line {line_num}: {stripped!r}.",
            ))
            continue

        raw_key, raw_value = working.split("=", 1)
        has_space_before = raw_key != raw_key.rstrip()
        has_space_after = raw_value.startswith((" ", "\t")) and raw_value.strip() != ""
        key = raw_key.strip()

        if not key:
            result.issues.append(LintIssue(
                severity="error", code="INVALID_KEY_EMPTY", line=line_num,
                message="Empty variable name before '='.",
            ))
            continue

        if not KEY_PATTERN.match(key):
            result.issues.append(LintIssue(
                severity="error", code="INVALID_KEY_FORMAT", line=line_num, key=key,
                message=f"Invalid variable name '{key}'; must match [A-Za-z_][A-Za-z0-9_]*.",
            ))
            continue

        if has_space_before or has_space_after:
            result.issues.append(LintIssue(
                "warning", "SPACES_AROUND_EQUALS", line_num,
                f"Avoid spaces around '=' for key '{key}' (breaks shell sourcing).", key,
            ))
        if any(ch.islower() for ch in key):
            result.issues.append(LintIssue(
                "warning", "LOWERCASE_KEY", line_num,
                f"Variable '{key}' contains lowercase characters; UPPER_SNAKE_CASE recommended.", key,
            ))
        if key in seen_lines:
            result.issues.append(LintIssue(
                "warning", "DUPLICATE_KEY", line_num,
                f"Duplicate key '{key}' (previously defined on line {seen_lines[key]}).", key,
            ))
        seen_lines[key] = line_num

        val_candidate = raw_value.lstrip(" \t")
        quoted, quote_char = False, None
        if val_candidate.startswith('"'):
            quoted, quote_char = True, '"'
            value, val_issues = _parse_double_quoted(val_candidate, line_num, key)
        elif val_candidate.startswith("'"):
            quoted, quote_char = True, "'"
            value, val_issues = _parse_single_quoted(val_candidate, line_num, key)
        else:
            value, val_issues = _parse_unquoted(val_candidate, line_num, key)
        result.issues.extend(val_issues)

        if value == "" and not quoted:
            result.issues.append(LintIssue(
                "warning", "EMPTY_VALUE", line_num, f"Key '{key}' has an empty value.", key,
            ))

        entry = EnvEntry(key, value, line_num, raw_line, quoted, quote_char, exported)
        result.all_entries.append(entry)
        result.entries[key] = entry

    return result


def parse_env_file(path: str | Path) -> ParseResult:
    """Read, parse, and lint a dotenv file from disk."""
    p = Path(path)
    return parse_env_text(p.read_text(encoding="utf-8-sig"), source=str(p))

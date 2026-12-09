"""Terminal and JSON formatters for envdiff output (no external dependencies)."""

from __future__ import annotations

import json
import sys
from typing import Dict, List, Optional, Sequence

from .diff import DiffResult, mask_value
from .parser import LintIssue, ParseResult
from .secrets import SecretFinding


class Colors:
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def _paint(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{Colors.RESET}"


def supports_color(no_color: bool) -> bool:
    if no_color:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def format_check_human(results: Sequence[ParseResult], use_color: bool = False) -> str:
    lines: List[str] = []
    for res in results:
        header = _paint(f"==> {res.source}", Colors.BOLD, use_color)
        lines.append(header)
        if not res.issues:
            ok = _paint("OK", Colors.GREEN, use_color)
            lines.append(f"  {ok} ({len(res.entries)} keys valid, 0 issues)")
            continue
        for issue in res.issues:
            tag_color = Colors.RED if issue.severity == "error" else Colors.YELLOW
            tag = _paint(issue.severity.upper(), tag_color, use_color)
            lines.append(f"  line {issue.line}: [{tag}] {issue.code}: {issue.message}")
        summary = (
            f"  Summary: {len(res.entries)} keys, "
            f"{len(res.errors)} error(s), {len(res.warnings)} warning(s)"
        )
        lines.append(_paint(summary, Colors.DIM, use_color))
    return "\n".join(lines)


def format_diff_human(
    diff: DiffResult, show_values: bool = False, keys_only: bool = False, use_color: bool = False
) -> str:
    def render_val(val: Optional[str]) -> str:
        return "" if val is None else (val if show_values else mask_value(val))

    lines = [_paint(f"==> Diff: {diff.base_source} -> {diff.target_source}", Colors.BOLD, use_color)]
    if not diff.has_differences(keys_only=keys_only):
        lines.append(f"  {_paint('IDENTICAL', Colors.GREEN, use_color)} (no differences found)")
        return "\n".join(lines)

    for item in diff.missing:
        lines.append(f"  {_paint('- MISSING', Colors.RED, use_color)}  {item.key} (base line {item.base_line})")
    for item in diff.added:
        lines.append(f"  {_paint('+ ADDED  ', Colors.GREEN, use_color)}  {item.key} (target line {item.target_line})")
    if not keys_only:
        for item in diff.changed:
            lines.append(
                f"  {_paint('~ CHANGED', Colors.YELLOW, use_color)}  {item.key}: "
                f"{render_val(item.base_value)} -> {render_val(item.target_value)}"
            )

    chg = 0 if keys_only else len(diff.changed)
    summary = (
        f"  Summary: {len(diff.missing)} missing, {len(diff.added)} added, "
        f"{chg} changed, {len(diff.unchanged)} unchanged"
    )
    lines.append(_paint(summary, Colors.DIM, use_color))
    return "\n".join(lines)


def format_scan_human(
    source: str, findings: Sequence[SecretFinding], use_color: bool = False
) -> str:
    lines: List[str] = [_paint(f"==> Secret scan: {source}", Colors.BOLD, use_color)]
    if not findings:
        lines.append(f"  {_paint('CLEAN', Colors.GREEN, use_color)} (0 potential secrets detected)")
        return "\n".join(lines)

    for f in findings:
        color = Colors.RED if f.severity == "high" else Colors.YELLOW
        sev = _paint(f.severity.upper(), color, use_color)
        lines.append(f"  line {f.line}: [{sev}] {f.rule_id}: {f.message} (value={f.redacted_value})")

    high_n = sum(1 for f in findings if f.severity == "high")
    med_n = sum(1 for f in findings if f.severity == "medium")
    summary = f"  Summary: {len(findings)} finding(s) ({high_n} high, {med_n} medium)"
    lines.append(_paint(summary, Colors.DIM, use_color))
    return "\n".join(lines)


def to_json(payload: object) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)

"""Compare two parsed dotenv files and report missing, added, and changed keys."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from .parser import ParseResult


def mask_value(value: str) -> str:
    """Redact a sensitive value for safe display in terminals and CI logs."""
    if value == "":
        return '""'
    if len(value) <= 4:
        return "****"
    if len(value) <= 10:
        return f"{value[0]}***{value[-1]}"
    return f"{value[:2]}***{value[-2:]} (len={len(value)})"


@dataclass(frozen=True)
class DiffItem:
    """Single key difference between a base file and a target file."""

    key: str
    status: str  # "missing", "added", "changed", "unchanged"
    base_value: Optional[str] = None
    target_value: Optional[str] = None
    base_line: Optional[int] = None
    target_line: Optional[int] = None

    def to_dict(self, show_values: bool = False) -> Dict[str, object]:
        def fmt(val: Optional[str]) -> Optional[str]:
            if val is None:
                return None
            return val if show_values else mask_value(val)

        return {
            "key": self.key,
            "status": self.status,
            "base_value": fmt(self.base_value),
            "target_value": fmt(self.target_value),
            "base_line": self.base_line,
            "target_line": self.target_line,
        }


@dataclass
class DiffResult:
    """Structured diff between two dotenv files."""

    base_source: str
    target_source: str
    missing: List[DiffItem] = field(default_factory=list)
    added: List[DiffItem] = field(default_factory=list)
    changed: List[DiffItem] = field(default_factory=list)
    unchanged: List[DiffItem] = field(default_factory=list)

    def has_differences(self, keys_only: bool = False) -> bool:
        if keys_only:
            return bool(self.missing or self.added)
        return bool(self.missing or self.added or self.changed)

    def to_dict(self, show_values: bool = False, keys_only: bool = False) -> Dict[str, object]:
        return {
            "base": self.base_source,
            "target": self.target_source,
            "keys_only": keys_only,
            "summary": {
                "missing": len(self.missing),
                "added": len(self.added),
                "changed": 0 if keys_only else len(self.changed),
                "unchanged": len(self.unchanged) + (len(self.changed) if keys_only else 0),
            },
            "missing": [item.to_dict(show_values) for item in self.missing],
            "added": [item.to_dict(show_values) for item in self.added],
            "changed": [] if keys_only else [item.to_dict(show_values) for item in self.changed],
        }


def diff_env(
    base: ParseResult,
    target: ParseResult,
    ignore_keys: Optional[Iterable[str]] = None,
) -> DiffResult:
    """Compute differences between base (e.g. template) and target dotenv files."""
    ignored: Set[str] = set(ignore_keys or ())
    result = DiffResult(base_source=base.source, target_source=target.source)

    all_keys = sorted((set(base.entries) | set(target.entries)) - ignored)
    for key in all_keys:
        in_base = key in base.entries
        in_target = key in target.entries

        if in_base and not in_target:
            b = base.entries[key]
            result.missing.append(
                DiffItem(key=key, status="missing", base_value=b.value, base_line=b.line)
            )
        elif in_target and not in_base:
            t = target.entries[key]
            result.added.append(
                DiffItem(key=key, status="added", target_value=t.value, target_line=t.line)
            )
        else:
            b = base.entries[key]
            t = target.entries[key]
            if b.value != t.value:
                result.changed.append(
                    DiffItem(
                        key=key, status="changed",
                        base_value=b.value, target_value=t.value,
                        base_line=b.line, target_line=t.line,
                    )
                )
            else:
                result.unchanged.append(
                    DiffItem(
                        key=key, status="unchanged",
                        base_value=b.value, target_value=t.value,
                        base_line=b.line, target_line=t.line,
                    )
                )
    return result

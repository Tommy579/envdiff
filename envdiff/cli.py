"""Command-line interface for envdiff (stdlib argparse only)."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Sequence, Set

from . import __version__
from .diff import diff_env
from .formatter import (
    format_check_human,
    format_diff_human,
    format_scan_human,
    supports_color,
    to_json,
)
from .parser import ParseResult, parse_env_file
from .secrets import scan_secrets


def _parse_ignore(raw: Optional[str]) -> Set[str]:
    if not raw:
        return set()
    return {k.strip() for k in raw.split(",") if k.strip()}


def _load_file(path: str) -> Optional[ParseResult]:
    try:
        return parse_env_file(path)
    except OSError as exc:
        print(f"envdiff: error reading '{path}': {exc}", file=sys.stderr)
        return None


def cmd_check(args: argparse.Namespace) -> int:
    results: List[ParseResult] = []
    for path in args.files:
        parsed = _load_file(path)
        if parsed is None:
            return 2
        results.append(parsed)

    has_errors = any(r.has_errors for r in results)
    has_warnings = any(r.has_warnings for r in results)

    if args.json:
        payload = {
            "command": "check",
            "strict": args.strict,
            "files": [
                {
                    "file": r.source,
                    "keys": len(r.entries),
                    "errors": len(r.errors),
                    "warnings": len(r.warnings),
                    "issues": [i.to_dict() for i in r.issues],
                }
                for r in results
            ],
        }
        print(to_json(payload))
    else:
        print(format_check_human(results, use_color=supports_color(args.no_color)))

    if has_errors or (args.strict and has_warnings):
        return 1
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    base = _load_file(args.base)
    if base is None:
        return 2
    target = _load_file(args.target)
    if target is None:
        return 2

    ignored = _parse_ignore(args.ignore)
    diff = diff_env(base, target, ignore_keys=ignored)
    parse_errors = base.has_errors or target.has_errors
    has_diff = diff.has_differences(keys_only=args.keys_only)

    if args.json:
        payload = {
            "command": "diff",
            "strict": args.strict,
            "parse_issues": {
                base.source: [i.to_dict() for i in base.issues],
                target.source: [i.to_dict() for i in target.issues],
            },
            "diff": diff.to_dict(show_values=args.show_values, keys_only=args.keys_only),
        }
        print(to_json(payload))
    else:
        use_color = supports_color(args.no_color)
        if base.has_errors or target.has_errors:
            print(format_check_human([base, target], use_color=use_color))
        print(format_diff_human(
            diff, show_values=args.show_values, keys_only=args.keys_only, use_color=use_color
        ))

    if parse_errors or (args.strict and has_diff):
        return 1
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    all_payload = []
    any_high = False
    any_finding = False
    any_parse_error = False
    any_parse_warning = False
    use_color = supports_color(args.no_color)
    text_blocks: List[str] = []

    for path in args.files:
        parsed = _load_file(path)
        if parsed is None:
            return 2
        findings = scan_secrets(parsed)
        any_parse_error = any_parse_error or parsed.has_errors
        any_parse_warning = any_parse_warning or parsed.has_warnings
        any_high = any_high or any(f.severity == "high" for f in findings)
        any_finding = any_finding or bool(findings)

        if args.json:
            all_payload.append({
                "file": parsed.source,
                "findings": [f.to_dict() for f in findings],
            })
        else:
            text_blocks.append(format_scan_human(parsed.source, findings, use_color=use_color))

    if args.json:
        print(to_json({"command": "scan", "strict": args.strict, "files": all_payload}))
    else:
        print("\n".join(text_blocks))

    if any_parse_error or any_high or (args.strict and (any_finding or any_parse_warning)):
        return 1
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    target = _load_file(args.file)
    if target is None:
        return 2
    base = None
    if args.compare:
        base = _load_file(args.compare)
        if base is None:
            return 2

    findings = scan_secrets(target)
    diff = diff_env(base, target, ignore_keys=_parse_ignore(args.ignore)) if base else None
    has_high = any(f.severity == "high" for f in findings)
    has_diff = diff.has_differences(keys_only=args.keys_only) if diff else False

    if args.json:
        payload = {
            "command": "audit",
            "strict": args.strict,
            "file": target.source,
            "lint": {
                "errors": len(target.errors),
                "warnings": len(target.warnings),
                "issues": [i.to_dict() for i in target.issues],
            },
            "secrets": [f.to_dict() for f in findings],
            "diff": diff.to_dict(show_values=args.show_values, keys_only=args.keys_only) if diff else None,
        }
        print(to_json(payload))
    else:
        use_color = supports_color(args.no_color)
        print(format_check_human([target], use_color=use_color))
        print(format_scan_human(target.source, findings, use_color=use_color))
        if diff is not None:
            print(format_diff_human(
                diff, show_values=args.show_values, keys_only=args.keys_only, use_color=use_color
            ))

    parse_err = target.has_errors or (base.has_errors if base else False)
    if parse_err or has_high:
        return 1
    if args.strict and (target.has_warnings or bool(findings) or has_diff):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="envdiff",
        description="Zero-dependency CLI to lint, diff, and scan dotenv files for secrets.",
    )
    p.add_argument("--version", action="version", version=f"envdiff {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = argparse.ArgumentParser(add_help=False)
    c.add_argument("--strict", action="store_true", help="Exit 1 on warnings, diffs, or findings.")
    c.add_argument("--json", action="store_true", help="Output JSON.")
    c.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")

    pc = sub.add_parser("check", parents=[c], help="Validate syntax and style.")
    pc.add_argument("files", nargs="+", help="File(s) to check.")
    pc.set_defaults(func=cmd_check)

    pd = sub.add_parser("diff", parents=[c], help="Compare two files (base -> target).")
    pd.add_argument("base")
    pd.add_argument("target")
    pd.add_argument("--keys-only", action="store_true")
    pd.add_argument("--show-values", action="store_true")
    pd.add_argument("--ignore")
    pd.set_defaults(func=cmd_diff)

    ps = sub.add_parser("scan", parents=[c], help="Scan for likely committed secrets.")
    ps.add_argument("files", nargs="+")
    ps.set_defaults(func=cmd_scan)

    pa = sub.add_parser("audit", parents=[c], help="Run check + scan (+ optional diff).")
    pa.add_argument("file")
    pa.add_argument("--compare")
    pa.add_argument("--keys-only", action="store_true")
    pa.add_argument("--show-values", action="store_true")
    pa.add_argument("--ignore")
    pa.set_defaults(func=cmd_audit)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    return int(build_parser().parse_args(argv).func(build_parser().parse_args(argv)))

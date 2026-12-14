"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config_lint import lint_config, load_config
from .findings import Finding, Severity
from .sarif import to_sarif

# Default locations MCP clients read configs from, relative to a project
# or home directory. Used by `mcp-audit scan` when no paths are given.
DEFAULT_CONFIG_PATHS = [
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Security scanner for MCP (Model Context Protocol) servers and client configs.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Lint MCP client config files")
    scan.add_argument("paths", nargs="*", help="Config files to scan (default: well-known locations)")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="Exit non-zero if a finding at or above this severity exists (default: high)",
    )

    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    return 2


def _scan(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.paths] or [
        Path(p) for p in DEFAULT_CONFIG_PATHS if Path(p).exists()
    ]
    if not paths:
        print("mcp-audit: no MCP config files found (looked for: "
              + ", ".join(DEFAULT_CONFIG_PATHS) + ")", file=sys.stderr)
        return 2

    results: dict[str, list[Finding]] = {}
    for path in paths:
        try:
            config = load_config(path)
        except (OSError, ValueError) as exc:
            print(f"mcp-audit: {exc}", file=sys.stderr)
            return 2
        results[str(path)] = lint_config(config)

    if args.format == "sarif":
        print(json.dumps(to_sarif(results), indent=2))
    elif args.format == "json":
        print(json.dumps(
            {path: [f.to_dict() for f in findings] for path, findings in results.items()},
            indent=2,
        ))
    else:
        _print_text(results)

    threshold = Severity(args.fail_on).rank
    worst = max(
        (f.severity.rank for findings in results.values() for f in findings),
        default=-1,
    )
    return 1 if worst >= threshold else 0


def _print_text(results: dict[str, list[Finding]]) -> None:
    total = sum(len(v) for v in results.values())
    for path, findings in results.items():
        print(f"\n{path}")
        if not findings:
            print("  OK - no findings")
        for f in findings:
            print(f"  [{f.severity.value.upper():8}] {f.rule_id} ({f.owasp}) "
                  f"server '{f.server}': {f.title}")
            print(f"             {f.detail}")
            print(f"             Fix: {f.remediation}")
    print(f"\n{total} finding(s) across {len(results)} file(s)")


if __name__ == "__main__":
    raise SystemExit(main())

"""Command-line interface for Linux PrivEsc & Hardening Auditor."""

import argparse
import sys
from pathlib import Path

from privesc_auditor import __version__
from privesc_auditor.checks import REGISTERED_CHECKS, run_all_checks
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import (
    deduplicate_findings,
    format_csv,
    format_html,
    format_json,
    format_markdown,
    format_summary,
    format_terminal,
)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def filter_findings(findings: list[Finding], min_severity: Severity) -> list[Finding]:
    """Return only findings at or above min_severity."""
    threshold = SEVERITY_RANK[min_severity]
    return [finding for finding in findings if SEVERITY_RANK[finding.severity] >= threshold]


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="privesc-auditor",
        description="Audit common Linux privilege escalation vectors and output structured reports.",
    )
    parser.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "html", "csv"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress status messages when writing to --output.",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="List all registered audit check modules and exit.",
    )
    parser.add_argument(
        "--checks",
        type=str,
        default=None,
        help="Comma-separated list of check module names to run (e.g. suid_sgid,sudo_audit).",
    )
    parser.add_argument(
        "--exclude-checks",
        type=str,
        default=None,
        help="Comma-separated list of check module names to skip.",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with status code 1 if any HIGH or CRITICAL findings are detected.",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Print only the severity count summary instead of full findings.",
    )
    parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Deduplicate findings that share identical check_id and evidence.",
    )
    parser.add_argument(
        "--severity",
        choices=("info", "low", "medium", "high", "critical"),
        default="info",
        help="Minimum finding severity to display (default: info).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write the generated report.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_check_names(raw: str | None, known_names: set[str]) -> tuple[set[str] | None, list[str]]:
    """Parse comma-separated check names and return (valid_set, unknown_names)."""
    if not raw:
        return None, []
    requested = {item.strip() for item in raw.split(",") if item.strip()}
    unknown = sorted(requested - known_names)
    return requested, unknown


def main(argv: list[str] | None = None) -> int:
    """Run the audit CLI and print or save the report."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        print("Registered audit checks:")
        for name, _fn in REGISTERED_CHECKS:
            print(f"  - {name}")
        return 0

    known_names = {name for name, _fn in REGISTERED_CHECKS}
    selected_checks, unknown_sel = _parse_check_names(args.checks, known_names)
    excluded_checks, unknown_exc = _parse_check_names(args.exclude_checks, known_names)
    unknown = sorted(set(unknown_sel) | set(unknown_exc))
    if unknown:
        print(f"Unknown check(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    min_severity = Severity(args.severity.upper())
    findings = filter_findings(
        run_all_checks(selected=selected_checks, excluded=excluded_checks),
        min_severity,
    )
    if args.dedupe:
        findings = deduplicate_findings(findings)

    if args.summary_only:
        rendered = format_summary(findings)
    elif args.format == "json":
        rendered = format_json(findings)
    elif args.format == "markdown":
        rendered = format_markdown(findings)
    elif args.format == "html":
        rendered = format_html(findings)
    elif args.format == "csv":
        rendered = format_csv(findings)
    else:
        rendered = format_terminal(findings)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        if not args.quiet:
            print(f"Report written to {args.output}")
    else:
        print(rendered, end="")

    if args.fail_on_high and any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings):
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

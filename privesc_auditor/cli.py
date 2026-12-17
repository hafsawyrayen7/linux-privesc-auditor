"""Command-line interface for Linux PrivEsc & Hardening Auditor."""

import argparse
from pathlib import Path

from privesc_auditor import __version__
from privesc_auditor.checks import run_all_checks
from privesc_auditor.reporter import format_json, format_markdown, format_terminal


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="privesc-auditor",
        description="Audit common Linux privilege escalation vectors and output structured reports.",
    )
    parser.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output report format (default: terminal).",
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


def main(argv: list[str] | None = None) -> int:
    """Run the audit CLI and print or save the report."""
    parser = build_parser()
    args = parser.parse_args(argv)

    findings = run_all_checks()

    if args.format == "json":
        rendered = format_json(findings)
    elif args.format == "markdown":
        rendered = format_markdown(findings)
    else:
        rendered = format_terminal(findings)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered, end="")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Report formatters for terminal, JSON, and Markdown outputs."""

import json
from collections import Counter
from datetime import datetime, timezone

from privesc_auditor.models import Finding, Severity


def format_terminal(findings: list[Finding]) -> str:
    """Render findings as a human-readable terminal report."""
    lines = ["=== Linux PrivEsc & Hardening Auditor ===", f"Total findings: {len(findings)}", ""]
    for finding in findings:
        lines.append(f"[{finding.severity.value}] ({finding.check_id} | {finding.mitre_id}) {finding.title}")
        lines.append(f"  Evidence:    {finding.evidence}")
        lines.append(f"  Remediation: {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_json(findings: list[Finding]) -> str:
    """Render findings as formatted JSON."""
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(findings: list[Finding]) -> str:
    """Render findings as a structured Markdown pentest/audit report."""
    counts = Counter(f.severity for f in findings)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Linux Privilege Escalation & Hardening Audit Report",
        "",
        f"**Generated:** {timestamp}  ",
        f"**Total Findings:** {len(findings)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
    ]

    for severity in Severity:
        lines.append(f"| {severity.value} | {counts.get(severity, 0)} |")

    lines.extend(["", "## Detailed Findings", ""])

    for finding in findings:
        lines.extend(
            [
                f"### [{finding.severity.value}] {finding.check_id}: {finding.title}",
                f"- **MITRE ATT&CK:** `{finding.mitre_id}`",
                f"- **Description:** {finding.description}",
                f"- **Evidence:** `{finding.evidence}`",
                f"- **Remediation:** {finding.remediation}",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"

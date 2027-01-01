"""Report formatters for terminal, JSON, Markdown, and HTML outputs."""

import csv
import html
import io
import json
from collections import Counter
from datetime import datetime, timezone

from privesc_auditor.models import Finding, Severity

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Remove duplicate findings sharing the same (check_id, evidence) pair."""
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.check_id, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def sort_findings_by_severity(findings: list[Finding]) -> list[Finding]:
    """Return findings sorted from CRITICAL down to INFO."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id))


def format_terminal(findings: list[Finding]) -> str:
    """Render findings as a human-readable terminal report."""
    ordered = sort_findings_by_severity(findings)
    lines = ["=== Linux PrivEsc & Hardening Auditor ===", f"Total findings: {len(ordered)}", ""]
    for finding in ordered:
        lines.append(f"[{finding.severity.value}] ({finding.check_id} | {finding.mitre_id}) {finding.title}")
        lines.append(f"  Evidence:    {finding.evidence}")
        lines.append(f"  Remediation: {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_summary(findings: list[Finding]) -> str:
    """Render a compact severity count summary for quick terminal triage."""
    counts = Counter(f.severity for f in findings)
    lines = ["=== Audit Severity Summary ===", f"Total findings: {len(findings)}"]
    for sev in Severity:
        lines.append(f"  {sev.value:<8}: {counts.get(sev, 0)}")
    return "\n".join(lines) + "\n"


def format_json(findings: list[Finding]) -> str:
    """Render findings as formatted JSON."""
    ordered = sort_findings_by_severity(findings)
    counts = Counter(f.severity for f in ordered)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(ordered),
        "severity_counts": {sev.value: counts.get(sev, 0) for sev in Severity},
        "findings": [finding.to_dict() for finding in ordered],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(findings: list[Finding]) -> str:
    """Render findings as a structured Markdown pentest/audit report."""
    ordered = sort_findings_by_severity(findings)
    counts = Counter(f.severity for f in ordered)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Linux Privilege Escalation & Hardening Audit Report",
        "",
        f"**Generated:** {timestamp}  ",
        f"**Total Findings:** {len(ordered)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
    ]

    for severity in Severity:
        lines.append(f"| {severity.value} | {counts.get(severity, 0)} |")

    lines.extend(["", "## Detailed Findings", ""])

    for finding in ordered:
        lines.extend(
            [
                f"### [{finding.severity.value}] {finding.check_id}: {finding.title}",
                f"- **MITRE ATT&CK:** [`{finding.mitre_id}`]({finding.mitre_url})",
                f"- **Description:** {finding.description}",
                f"- **Evidence:** `{finding.evidence}`",
                f"- **Remediation:** {finding.remediation}",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def format_html(findings: list[Finding]) -> str:
    """Render findings as a self-contained HTML audit report."""
    ordered = sort_findings_by_severity(findings)
    counts = Counter(f.severity for f in ordered)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    summary_rows = "\n".join(
        f"<tr><td>{sev.value}</td><td>{counts.get(sev, 0)}</td></tr>"
        for sev in Severity
    )

    cards: list[str] = []
    for finding in ordered:
        cards.append(
            "<div class='card'>"
            f"<h3><span class='badge {finding.severity.value.lower()}'>{finding.severity.value}</span> "
            f"{html.escape(finding.check_id)}: {html.escape(finding.title)}</h3>"
            f"<p><strong>MITRE ATT&amp;CK:</strong> <a href='{html.escape(finding.mitre_url)}' "
            f"target='_blank' rel='noopener noreferrer'><code>{html.escape(finding.mitre_id)}</code></a></p>"
            f"<p><strong>Description:</strong> {html.escape(finding.description)}</p>"
            f"<p><strong>Evidence:</strong> <code>{html.escape(finding.evidence)}</code></p>"
            f"<p><strong>Remediation:</strong> {html.escape(finding.remediation)}</p>"
            "</div>"
        )

    cards_html = "\n".join(cards) if cards else "<p>No findings matched the selected filter.</p>"

    return (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        "<title>Linux PrivEsc &amp; Hardening Audit Report</title>\n"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1e293b;background:#f8fafc;}"
        "table{border-collapse:collapse;width:280px;margin-bottom:1.5rem;background:#fff;}"
        "th,td{border:1px solid #cbd5e1;padding:0.4rem 0.75rem;text-align:left;}"
        ".card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:1rem;margin-bottom:1rem;}"
        ".badge{padding:0.15rem 0.5rem;border-radius:4px;color:#fff;font-size:0.8rem;}"
        ".critical{background:#991b1b;}.high{background:#dc2626;}.medium{background:#d97706;}.low{background:#2563eb;}.info{background:#475569;}"
        "code{background:#f1f5f9;padding:0.1rem 0.35rem;border-radius:4px;}"
        "</style>\n</head>\n<body>\n"
        "<h1>Linux Privilege Escalation &amp; Hardening Audit Report</h1>\n"
        f"<p><strong>Generated:</strong> {html.escape(timestamp)} | <strong>Total Findings:</strong> {len(findings)}</p>\n"
        "<h2>Severity Summary</h2>\n<table><tr><th>Severity</th><th>Count</th></tr>\n"
        f"{summary_rows}\n</table>\n"
        f"<h2>Detailed Findings</h2>\n{cards_html}\n"
        "</body>\n</html>\n"
    )


def format_csv(findings: list[Finding]) -> str:
    """Render findings as CSV for spreadsheet or issue-tracker import."""
    ordered = sort_findings_by_severity(findings)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["check_id", "severity", "mitre_id", "title", "evidence", "remediation"])
    for finding in ordered:
        writer.writerow(
            [
                finding.check_id,
                finding.severity.value,
                finding.mitre_id,
                finding.title,
                finding.evidence,
                finding.remediation,
            ]
        )
    return buffer.getvalue()

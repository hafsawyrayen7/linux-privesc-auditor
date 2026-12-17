"""Audit check registry."""

from privesc_auditor.checks.system_info import run_system_info_checks
from privesc_auditor.models import Finding


def run_all_checks() -> list[Finding]:
    """Execute all registered audit checks and return collected findings."""
    findings: list[Finding] = []
    findings.extend(run_system_info_checks())
    return findings

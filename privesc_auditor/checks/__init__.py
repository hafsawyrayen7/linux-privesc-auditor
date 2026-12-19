"""Audit check registry."""

from privesc_auditor.checks.path_hijack import run_path_hijack_checks
from privesc_auditor.checks.permissions import run_permission_checks
from privesc_auditor.checks.suid_sgid import run_suid_sgid_checks
from privesc_auditor.checks.system_info import run_system_info_checks
from privesc_auditor.models import Finding


def run_all_checks() -> list[Finding]:
    """Execute all registered audit checks and return collected findings."""
    findings: list[Finding] = []
    findings.extend(run_system_info_checks())
    findings.extend(run_permission_checks())
    findings.extend(run_path_hijack_checks())
    findings.extend(run_suid_sgid_checks())
    return findings

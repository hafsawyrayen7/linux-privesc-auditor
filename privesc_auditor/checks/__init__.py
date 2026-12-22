"""Audit check registry."""

from privesc_auditor.checks.capabilities import run_capability_checks
from privesc_auditor.checks.container_nfs import run_container_nfs_checks
from privesc_auditor.checks.cron_audit import run_cron_checks
from privesc_auditor.checks.env_secrets import run_env_secret_checks
from privesc_auditor.checks.path_hijack import run_path_hijack_checks
from privesc_auditor.checks.permissions import run_permission_checks
from privesc_auditor.checks.ssh_audit import run_ssh_checks
from privesc_auditor.checks.sudo_audit import run_sudo_checks
from privesc_auditor.checks.suid_sgid import run_suid_sgid_checks
from privesc_auditor.checks.system_info import run_system_info_checks
from privesc_auditor.checks.systemd_audit import run_systemd_checks
from privesc_auditor.models import Finding


def run_all_checks() -> list[Finding]:
    """Execute all registered audit checks and return collected findings."""
    findings: list[Finding] = []
    findings.extend(run_system_info_checks())
    findings.extend(run_permission_checks())
    findings.extend(run_path_hijack_checks())
    findings.extend(run_suid_sgid_checks())
    findings.extend(run_cron_checks())
    findings.extend(run_capability_checks())
    findings.extend(run_sudo_checks())
    findings.extend(run_ssh_checks())
    findings.extend(run_env_secret_checks())
    findings.extend(run_systemd_checks())
    findings.extend(run_container_nfs_checks())
    return findings

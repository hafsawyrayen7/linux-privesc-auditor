"""Audit check registry."""

from collections.abc import Callable

from privesc_auditor.checks.capabilities import run_capability_checks
from privesc_auditor.checks.container_nfs import run_container_nfs_checks
from privesc_auditor.checks.cron_audit import run_cron_checks
from privesc_auditor.checks.env_secrets import run_env_secret_checks
from privesc_auditor.checks.interesting_files import run_interesting_file_checks
from privesc_auditor.checks.kernel_hardening import run_kernel_hardening_checks
from privesc_auditor.checks.path_hijack import run_path_hijack_checks
from privesc_auditor.checks.permissions import run_permission_checks
from privesc_auditor.checks.ssh_audit import run_ssh_checks
from privesc_auditor.checks.sudo_audit import run_sudo_checks
from privesc_auditor.checks.suid_sgid import run_suid_sgid_checks
from privesc_auditor.checks.system_info import run_system_info_checks
from privesc_auditor.checks.systemd_audit import run_systemd_checks
from privesc_auditor.models import Finding

REGISTERED_CHECKS: tuple[tuple[str, Callable[[], list[Finding]]], ...] = (
    ("system_info", run_system_info_checks),
    ("permissions", run_permission_checks),
    ("path_hijack", run_path_hijack_checks),
    ("suid_sgid", run_suid_sgid_checks),
    ("cron_audit", run_cron_checks),
    ("capabilities", run_capability_checks),
    ("sudo_audit", run_sudo_checks),
    ("ssh_audit", run_ssh_checks),
    ("env_secrets", run_env_secret_checks),
    ("systemd_audit", run_systemd_checks),
    ("container_nfs", run_container_nfs_checks),
    ("kernel_hardening", run_kernel_hardening_checks),
    ("interesting_files", run_interesting_file_checks),
)


def run_all_checks() -> list[Finding]:
    """Execute all registered audit checks and return collected findings."""
    findings: list[Finding] = []
    for _name, check_fn in REGISTERED_CHECKS:
        findings.extend(check_fn())
    return findings

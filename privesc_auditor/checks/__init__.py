"""Audit check registry."""

from collections.abc import Callable

from privesc_auditor.checks.account_audit import run_account_checks
from privesc_auditor.checks.capabilities import run_capability_checks
from privesc_auditor.checks.container_nfs import run_container_nfs_checks
from privesc_auditor.checks.cron_audit import run_cron_checks
from privesc_auditor.checks.defense_status import run_defense_status_checks
from privesc_auditor.checks.env_secrets import run_env_secret_checks
from privesc_auditor.checks.hosts_audit import run_hosts_checks
from privesc_auditor.checks.init_scripts import run_init_script_checks
from privesc_auditor.checks.interesting_files import run_interesting_file_checks
from privesc_auditor.checks.ipc_sockets import run_ipc_socket_checks
from privesc_auditor.checks.kernel_hardening import run_kernel_hardening_checks
from privesc_auditor.checks.ld_preload_audit import run_ld_preload_checks
from privesc_auditor.checks.lib_hijack import run_lib_hijack_checks
from privesc_auditor.checks.logrotate_audit import run_logrotate_checks
from privesc_auditor.checks.mount_audit import run_mount_checks
from privesc_auditor.checks.network_services import run_network_service_checks
from privesc_auditor.checks.os_release import run_os_release_checks
from privesc_auditor.checks.pam_nss_audit import run_pam_nss_checks
from privesc_auditor.checks.path_hijack import run_path_hijack_checks
from privesc_auditor.checks.permissions import run_permission_checks
from privesc_auditor.checks.process_audit import run_process_checks
from privesc_auditor.checks.profile_audit import run_profile_checks
from privesc_auditor.checks.scheduled_dirs import run_scheduled_dir_checks
from privesc_auditor.checks.screen_polkit import run_polkit_checks
from privesc_auditor.checks.ssh_audit import run_ssh_checks
from privesc_auditor.checks.sudo_audit import run_sudo_checks
from privesc_auditor.checks.suid_sgid import run_suid_sgid_checks
from privesc_auditor.checks.system_info import run_system_info_checks
from privesc_auditor.checks.systemd_audit import run_systemd_checks
from privesc_auditor.checks.tooling_check import run_tooling_checks
from privesc_auditor.checks.web_configs import run_web_config_checks
from privesc_auditor.checks.writable_dirs import run_writable_dir_checks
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
    ("network_services", run_network_service_checks),
    ("web_configs", run_web_config_checks),
    ("tooling_check", run_tooling_checks),
    ("hosts_audit", run_hosts_checks),
    ("writable_dirs", run_writable_dir_checks),
    ("ld_preload_audit", run_ld_preload_checks),
    ("mount_audit", run_mount_checks),
    ("init_scripts", run_init_script_checks),
    ("account_audit", run_account_checks),
    ("screen_polkit", run_polkit_checks),
    ("ipc_sockets", run_ipc_socket_checks),
    ("lib_hijack", run_lib_hijack_checks),
    ("pam_nss_audit", run_pam_nss_checks),
    ("process_audit", run_process_checks),
    ("os_release", run_os_release_checks),
    ("logrotate_audit", run_logrotate_checks),
    ("defense_status", run_defense_status_checks),
    ("profile_audit", run_profile_checks),
    ("scheduled_dirs", run_scheduled_dir_checks),
)


def run_all_checks(
    selected: set[str] | None = None,
    excluded: set[str] | None = None,
) -> list[Finding]:
    """Execute registered audit checks (applying optional include/exclude sets)."""
    findings: list[Finding] = []
    for name, check_fn in REGISTERED_CHECKS:
        if selected is not None and name not in selected:
            continue
        if excluded is not None and name in excluded:
            continue
        findings.extend(check_fn())
    return findings

"""Audit /etc/cron.{hourly,daily,weekly,monthly} directories for writable scripts."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

CRON_PERIODIC_DIRS: tuple[str, ...] = (
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
)


def run_scheduled_dir_checks(directories: tuple[str, ...] = CRON_PERIODIC_DIRS) -> list[Finding]:
    """Flag writable scripts inside periodic system cron directories."""
    findings: list[Finding] = []

    for directory in directories:
        if not os.path.isdir(directory):
            continue
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue

        for name in names:
            script_path = os.path.join(directory, name)
            if os.path.isfile(script_path) and is_writable_by_non_root(script_path):
                findings.append(
                    Finding(
                        check_id="SCHED-001",
                        title=f"Writable periodic cron script: {script_path}",
                        severity=Severity.CRITICAL,
                        mitre_id="T1053.003",
                        description=(
                            f"Scripts in {directory} are executed periodically as root by run-parts. "
                            "Write access allows scheduled root command execution."
                        ),
                        evidence=f"dir={directory}, script={script_path}",
                        remediation=f"Restrict write permissions on {script_path} to root only (chmod 755 {script_path}).",
                    )
                )

    return findings

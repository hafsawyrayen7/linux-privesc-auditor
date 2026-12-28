"""Audit legacy init.d scripts and /etc/rc.local for writable boot-time commands."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def run_init_script_checks(
    rc_local_path: str = "/etc/rc.local",
    init_d_dir: str = "/etc/init.d",
) -> list[Finding]:
    """Check /etc/rc.local and /etc/init.d/* for non-root write permissions."""
    findings: list[Finding] = []

    if os.path.isfile(rc_local_path) and is_writable_by_non_root(rc_local_path):
        findings.append(
            Finding(
                check_id="INIT-001",
                title=f"Writable boot script: {rc_local_path}",
                severity=Severity.CRITICAL,
                mitre_id="T1037.004",
                description=(
                    "/etc/rc.local runs as root at system startup. A writable rc.local allows "
                    "persistent privilege escalation on reboot."
                ),
                evidence=f"path={rc_local_path}",
                remediation=f"Restrict write permissions on {rc_local_path} to root only (chmod 755 {rc_local_path}).",
            )
        )

    if os.path.isdir(init_d_dir):
        try:
            names = sorted(os.listdir(init_d_dir))
        except OSError:
            names = []

        for name in names:
            script_path = os.path.join(init_d_dir, name)
            if os.path.isfile(script_path) and is_writable_by_non_root(script_path):
                findings.append(
                    Finding(
                        check_id="INIT-002",
                        title=f"Writable init.d service script: {script_path}",
                        severity=Severity.CRITICAL,
                        mitre_id="T1037.004",
                        description="Writable init.d scripts can be modified to execute commands as root.",
                        evidence=f"path={script_path}",
                        remediation=f"Restrict write permissions on {script_path} to root only (chmod 755 {script_path}).",
                    )
                )

    return findings

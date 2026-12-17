"""Starter check: collect basic Linux host and user context safely."""

import getpass
import os
import platform

from privesc_auditor.models import Finding, Severity


def run_system_info_checks() -> list[Finding]:
    """Collect non-intrusive host, kernel, and current-user privilege context."""
    findings: list[Finding] = []

    username = getpass.getuser()
    uid = os.getuid() if hasattr(os, "getuid") else -1
    gid = os.getgid() if hasattr(os, "getgid") else -1
    kernel = platform.release()
    arch = platform.machine()
    hostname = platform.node()

    findings.append(
        Finding(
            check_id="SYS-001",
            title="Host & Execution Context Summary",
            severity=Severity.INFO,
            mitre_id="T1082",
            description=(
                "Baseline OS, kernel version, and current user privilege context. "
                "Pentesters use this to evaluate kernel exploit applicability and user scope."
            ),
            evidence=f"host={hostname}, user={username} (uid={uid}, gid={gid}), kernel={kernel}, arch={arch}",
            remediation="Keep the Linux kernel patched and follow the principle of least privilege.",
            references=("https://attack.mitre.org/techniques/T1082/",),
        )
    )

    if uid == 0:
        findings.append(
            Finding(
                check_id="SYS-002",
                title="Auditor Running as Root (UID 0)",
                severity=Severity.INFO,
                mitre_id="T1078",
                description="Current execution context already has root privileges (UID 0).",
                evidence="uid=0",
                remediation="Run routine administrative and auditing tasks under a non-root account where possible.",
            )
        )

    return findings

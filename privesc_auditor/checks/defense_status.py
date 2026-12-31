"""Discover host Mandatory Access Control (AppArmor / SELinux) defensive posture."""

import os

from privesc_auditor.models import Finding, Severity


def run_defense_status_checks(
    apparmor_profiles: str = "/sys/kernel/security/apparmor/profiles",
    selinux_enforce: str = "/sys/fs/selinux/enforce",
) -> list[Finding]:
    """Report AppArmor and SELinux enforcement status when detectable."""
    statuses: list[str] = []

    if os.path.isfile(apparmor_profiles):
        try:
            with open(apparmor_profiles, "r", encoding="utf-8", errors="replace") as handle:
                count = sum(1 for line in handle if line.strip())
            statuses.append(f"AppArmor=enabled ({count} profiles)")
        except OSError:
            statuses.append("AppArmor=present (profiles unreadable)")
    else:
        statuses.append("AppArmor=not detected")

    if os.path.isfile(selinux_enforce):
        try:
            with open(selinux_enforce, "r", encoding="utf-8", errors="replace") as handle:
                val = handle.read().strip()
            mode = "enforcing" if val == "1" else ("permissive" if val == "0" else f"state={val}")
            statuses.append(f"SELinux={mode}")
        except OSError:
            statuses.append("SELinux=present (state unreadable)")
    else:
        statuses.append("SELinux=not detected")

    return [
        Finding(
            check_id="DEF-001",
            title="Host MAC defense status (AppArmor / SELinux)",
            severity=Severity.INFO,
            mitre_id="T1518.001",
            description="Summarizes active Mandatory Access Control protections on the Linux host.",
            evidence=", ".join(statuses),
            remediation="Ensure AppArmor or SELinux is enabled and enforcing in production.",
        )
    ]

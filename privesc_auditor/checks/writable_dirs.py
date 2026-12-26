"""Check sensitive system directories for world-writable permissions missing the sticky bit."""

import os
import stat

from privesc_auditor.models import Finding, Severity

SENSITIVE_DIRS: tuple[str, ...] = (
    "/opt",
    "/usr/local/bin",
    "/var/www",
    "/etc/cron.d",
)


def check_writable_dirs(directories: tuple[str, ...] = SENSITIVE_DIRS) -> list[Finding]:
    """Flag directories that are world-writable without the sticky bit (+t)."""
    findings: list[Finding] = []

    for directory in directories:
        if not os.path.isdir(directory):
            continue
        try:
            mode = os.stat(directory).st_mode
        except OSError:
            continue

        world_writable = bool(mode & stat.S_IWOTH)
        has_sticky_bit = bool(mode & stat.S_ISVTX)

        if world_writable and not has_sticky_bit:
            findings.append(
                Finding(
                    check_id="DIR-001",
                    title=f"World-writable directory without sticky bit: {directory}",
                    severity=Severity.MEDIUM,
                    mitre_id="T1222.002",
                    description=(
                        "Any local user can create, rename, or delete files inside this directory "
                        "because it is world-writable and lacks the sticky bit."
                    ),
                    evidence=f"dir={directory}, mode={oct(stat.S_IMODE(mode))}",
                    remediation=f"Restrict write access (chmod 755 {directory}) or set sticky bit (chmod +t {directory}).",
                )
            )

    return findings


def run_writable_dir_checks() -> list[Finding]:
    """Run world-writable directory checks across sensitive paths."""
    return check_writable_dirs()

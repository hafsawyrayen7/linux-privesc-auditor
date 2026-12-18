"""Check file permissions on sensitive Linux authentication and sudo files."""

import os
import stat

from privesc_auditor.models import Finding, Severity

# Each tuple: (file_path, check_id, mitre_id, flag_if_readable, description, remediation)
SENSITIVE_FILES: tuple[tuple[str, str, str, bool, str, str], ...] = (
    (
        "/etc/passwd",
        "PERM-001",
        "T1098",
        False,
        "If a non-root user can write to /etc/passwd, they can add a new root user or remove root's password.",
        "Ensure /etc/passwd is owned by root:root with mode 644 (chmod 644 /etc/passwd).",
    ),
    (
        "/etc/shadow",
        "PERM-002",
        "T1003.008",
        True,
        "If /etc/shadow is readable or writable by non-root users, password hashes can be cracked or replaced.",
        "Restrict /etc/shadow to root:shadow with mode 640 or 600 (chmod 640 /etc/shadow).",
    ),
    (
        "/etc/sudoers",
        "PERM-003",
        "T1548.003",
        True,
        "If /etc/sudoers is readable or writable by non-root users, attackers can inspect or grant themselves sudo rights.",
        "Restrict /etc/sudoers to root:root with mode 440 (chmod 440 /etc/sudoers).",
    ),
)


def inspect_file_permissions(
    path: str,
    check_id: str,
    mitre_id: str,
    flag_if_readable: bool,
    description: str,
    remediation: str,
) -> list[Finding]:
    """Inspect a single file for dangerous read or write permissions."""
    if not os.path.exists(path):
        return []

    try:
        mode = os.stat(path).st_mode
    except OSError:
        return []

    perm_octal = oct(stat.S_IMODE(mode))
    is_non_root = hasattr(os, "geteuid") and os.geteuid() != 0

    world_writable = bool(mode & stat.S_IWOTH)
    user_writable = is_non_root and os.access(path, os.W_OK)

    world_readable = bool(mode & stat.S_IROTH)
    user_readable = is_non_root and os.access(path, os.R_OK)

    findings: list[Finding] = []

    if world_writable or user_writable:
        findings.append(
            Finding(
                check_id=f"{check_id}-W",
                title=f"Writable sensitive file: {path}",
                severity=Severity.CRITICAL,
                mitre_id=mitre_id,
                description=description,
                evidence=f"path={path}, mode={perm_octal}, writable_by_current_user={user_writable}",
                remediation=remediation,
            )
        )

    if flag_if_readable and (world_readable or user_readable):
        findings.append(
            Finding(
                check_id=f"{check_id}-R",
                title=f"Readable sensitive file: {path}",
                severity=Severity.HIGH,
                mitre_id=mitre_id,
                description=description,
                evidence=f"path={path}, mode={perm_octal}, readable_by_current_user={user_readable}",
                remediation=remediation,
            )
        )

    return findings


def run_permission_checks() -> list[Finding]:
    """Check permissions on sensitive Linux authentication and privilege files."""
    findings: list[Finding] = []
    for spec in SENSITIVE_FILES:
        findings.extend(inspect_file_permissions(*spec))
    return findings

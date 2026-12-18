"""Check the $PATH environment variable for hijacking risks."""

import os
import stat

from privesc_auditor.models import Finding, Severity


def run_path_hijack_checks(path_value: str | None = None) -> list[Finding]:
    """Inspect $PATH entries for current-directory entries or writable folders."""
    raw_path = os.environ.get("PATH", "") if path_value is None else path_value
    if not raw_path:
        return []

    findings: list[Finding] = []
    seen_dirs: set[str] = set()
    is_non_root = hasattr(os, "geteuid") and os.geteuid() != 0

    for entry in raw_path.split(os.pathsep):
        if entry in ("", "."):
            findings.append(
                Finding(
                    check_id="PATH-001",
                    title="Current directory (.) or empty entry in $PATH",
                    severity=Severity.HIGH,
                    mitre_id="T1574.007",
                    description=(
                        "Having '.' or an empty entry in $PATH tells Linux to look in the current "
                        "working directory for commands, which enables command hijacking."
                    ),
                    evidence=f"entry={entry!r} in PATH",
                    remediation="Remove '.' and empty entries from $PATH in shell and system profiles.",
                )
            )
            continue

        if entry in seen_dirs or not os.path.isdir(entry):
            continue
        seen_dirs.add(entry)

        try:
            mode = os.stat(entry).st_mode
        except OSError:
            continue

        world_writable = bool(mode & stat.S_IWOTH)
        user_writable = is_non_root and os.access(entry, os.W_OK)

        if world_writable or user_writable:
            perm_octal = oct(stat.S_IMODE(mode))
            findings.append(
                Finding(
                    check_id="PATH-002",
                    title=f"Writable directory in $PATH: {entry}",
                    severity=Severity.HIGH,
                    mitre_id="T1574.007",
                    description=(
                        "If a non-root user can write to a directory in $PATH, they can place a "
                        "malicious binary there to hijack commands run by privileged users or cron jobs."
                    ),
                    evidence=f"dir={entry}, mode={perm_octal}, writable_by_current_user={user_writable}",
                    remediation=f"Restrict write permissions on {entry} to root only (chmod 755 {entry}).",
                )
            )

    return findings

"""Audit system-wide shell startup scripts (/etc/profile, /etc/profile.d/*, /etc/bash.bashrc)."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

DEFAULT_PROFILE_FILES: tuple[str, ...] = ("/etc/profile", "/etc/bash.bashrc")
DEFAULT_PROFILE_DIR: str = "/etc/profile.d"


def run_profile_checks(
    profile_files: tuple[str, ...] = DEFAULT_PROFILE_FILES,
    profile_dir: str = DEFAULT_PROFILE_DIR,
) -> list[Finding]:
    """Flag writable system-wide shell startup scripts."""
    targets: list[str] = [p for p in profile_files if os.path.isfile(p)]

    if os.path.isdir(profile_dir):
        try:
            for name in sorted(os.listdir(profile_dir)):
                full_path = os.path.join(profile_dir, name)
                if os.path.isfile(full_path):
                    targets.append(full_path)
        except OSError:
            pass

    findings: list[Finding] = []
    for path in targets:
        if is_writable_by_non_root(path):
            findings.append(
                Finding(
                    check_id="PROF-001",
                    title=f"Writable shell startup script: {path}",
                    severity=Severity.CRITICAL,
                    mitre_id="T1546.004",
                    description=(
                        "System-wide shell profile scripts execute automatically when privileged users "
                        "open an interactive shell. Write access enables command execution as that user."
                    ),
                    evidence=f"path={path}",
                    remediation=f"Restrict write permissions on {path} to root only (chmod 644 {path}).",
                )
            )

    return findings

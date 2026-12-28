"""Audit Polkit (pkexec) SUID presence and writable Polkit rule directories."""

import os
import shutil
import stat

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

POLKIT_DIRS: tuple[str, ...] = (
    "/etc/polkit-1/localauthority",
    "/etc/polkit-1/rules.d",
)


def run_polkit_checks(
    pkexec_path: str | None = None,
    polkit_dirs: tuple[str, ...] = POLKIT_DIRS,
) -> list[Finding]:
    """Check pkexec SUID bit and Polkit rule directory permissions."""
    findings: list[Finding] = []

    target_pkexec = shutil.which("pkexec") if pkexec_path is None else pkexec_path
    if target_pkexec and os.path.isfile(target_pkexec):
        try:
            mode = os.stat(target_pkexec).st_mode
            if mode & stat.S_ISUID:
                findings.append(
                    Finding(
                        check_id="POLK-001",
                        title=f"SUID pkexec binary present: {target_pkexec}",
                        severity=Severity.INFO,
                        mitre_id="T1548.001",
                        description=(
                            "pkexec has SUID set. Ensure polkit is patched against historical "
                            "vulnerabilities (e.g., CVE-2021-4034 / PwnKit)."
                        ),
                        evidence=f"path={target_pkexec}, mode={oct(stat.S_IMODE(mode))}",
                        remediation="Keep the policykit-1 / polkit package updated to the latest vendor patch.",
                    )
                )
        except OSError:
            pass

    for directory in polkit_dirs:
        if os.path.isdir(directory) and is_writable_by_non_root(directory):
            findings.append(
                Finding(
                    check_id="POLK-002",
                    title=f"Writable Polkit policy directory: {directory}",
                    severity=Severity.HIGH,
                    mitre_id="T1548",
                    description="Writable Polkit directories may allow adding unauthorized privilege rules.",
                    evidence=f"dir={directory}",
                    remediation=f"Restrict write permissions on {directory} to root only (chmod 755 {directory}).",
                )
            )

    return findings

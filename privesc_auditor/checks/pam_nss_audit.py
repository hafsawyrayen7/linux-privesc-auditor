"""Audit PAM (/etc/pam.d/*) and NSS (/etc/nsswitch.conf) files for write permissions."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def run_pam_nss_checks(
    pam_dir: str = "/etc/pam.d",
    nsswitch_path: str = "/etc/nsswitch.conf",
) -> list[Finding]:
    """Flag writable PAM policy files or /etc/nsswitch.conf."""
    findings: list[Finding] = []
    targets: list[str] = []

    if os.path.isfile(nsswitch_path):
        targets.append(nsswitch_path)

    if os.path.isdir(pam_dir):
        try:
            for name in sorted(os.listdir(pam_dir)):
                full_path = os.path.join(pam_dir, name)
                if os.path.isfile(full_path):
                    targets.append(full_path)
        except OSError:
            pass

    for path in targets:
        if is_writable_by_non_root(path):
            findings.append(
                Finding(
                    check_id="PAM-001",
                    title=f"Writable authentication configuration: {path}",
                    severity=Severity.CRITICAL,
                    mitre_id="T1556",
                    description=(
                        "A non-root user can modify PAM or NSS authentication configuration, "
                        "enabling authentication bypass or credential capture."
                    ),
                    evidence=f"path={path}",
                    remediation=f"Restrict write permissions on {path} to root only (chmod 644 {path}).",
                )
            )

    return findings

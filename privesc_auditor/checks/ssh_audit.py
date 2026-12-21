"""Audit SSH private key permissions and sshd configuration settings."""

import os
import stat

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

PRIVATE_KEY_NAMES: tuple[str, ...] = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")


def audit_sshd_config(content: str, source: str = "/etc/ssh/sshd_config") -> list[Finding]:
    """Inspect sshd_config text for weak authentication or root-login settings."""
    findings: list[Finding] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split()
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1].lower()

        if key == "permitrootlogin" and value == "yes":
            findings.append(
                Finding(
                    check_id="SSH-001",
                    title="SSH PermitRootLogin is enabled",
                    severity=Severity.MEDIUM,
                    mitre_id="T1021.004",
                    description="Allowing direct root login over SSH increases brute-force and credential risk.",
                    evidence=f"source={source}, setting={line}",
                    remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.",
                )
            )
        elif key == "passwordauthentication" and value == "yes":
            findings.append(
                Finding(
                    check_id="SSH-002",
                    title="SSH PasswordAuthentication is enabled",
                    severity=Severity.INFO,
                    mitre_id="T1021.004",
                    description="Password-based SSH login is enabled instead of key-only authentication.",
                    evidence=f"source={source}, setting={line}",
                    remediation="Prefer SSH key authentication ('PasswordAuthentication no') where possible.",
                )
            )

    return findings


def audit_ssh_directory(ssh_dir: str) -> list[Finding]:
    """Check user ~/.ssh directory for overly permissive keys or writable authorized_keys."""
    if not os.path.isdir(ssh_dir):
        return []

    findings: list[Finding] = []

    for key_name in PRIVATE_KEY_NAMES:
        key_path = os.path.join(ssh_dir, key_name)
        if not os.path.isfile(key_path):
            continue
        try:
            mode = os.stat(key_path).st_mode
        except OSError:
            continue

        # Private keys should be 0o600 or 0o400 (no group or other permissions).
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            perm_octal = oct(stat.S_IMODE(mode))
            findings.append(
                Finding(
                    check_id="SSH-003",
                    title=f"Overly permissive SSH private key: {key_path}",
                    severity=Severity.HIGH,
                    mitre_id="T1552.004",
                    description="SSH private key is accessible to group or other users.",
                    evidence=f"path={key_path}, mode={perm_octal}",
                    remediation=f"Restrict private key permissions: chmod 600 {key_path}",
                )
            )

    auth_keys = os.path.join(ssh_dir, "authorized_keys")
    if os.path.isfile(auth_keys) and is_writable_by_non_root(auth_keys):
        # Flag only if world-writable (others can inject keys).
        try:
            mode = os.stat(auth_keys).st_mode
            if mode & stat.S_IWOTH:
                findings.append(
                    Finding(
                        check_id="SSH-004",
                        title=f"World-writable SSH authorized_keys: {auth_keys}",
                        severity=Severity.CRITICAL,
                        mitre_id="T1098.004",
                        description="Any local user can append their public key to gain SSH access.",
                        evidence=f"path={auth_keys}, mode={oct(stat.S_IMODE(mode))}",
                        remediation=f"Restrict authorized_keys permissions: chmod 600 {auth_keys}",
                    )
                )
        except OSError:
            pass

    return findings


def run_ssh_checks() -> list[Finding]:
    """Run SSH directory and sshd_config checks."""
    findings: list[Finding] = []
    ssh_dir = os.path.expanduser("~/.ssh")
    findings.extend(audit_ssh_directory(ssh_dir))

    sshd_config = "/etc/ssh/sshd_config"
    if os.path.isfile(sshd_config):
        try:
            with open(sshd_config, "r", encoding="utf-8", errors="replace") as handle:
                findings.extend(audit_sshd_config(handle.read(), source=sshd_config))
        except OSError:
            pass

    return findings

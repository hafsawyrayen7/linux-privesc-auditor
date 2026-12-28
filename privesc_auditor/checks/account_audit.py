"""Audit /etc/passwd for inline password hashes, empty passwords, and extra UID 0 accounts."""

import os

from privesc_auditor.models import Finding, Severity


def audit_passwd_text(content: str, source: str = "/etc/passwd") -> list[Finding]:
    """Parse /etc/passwd lines for legacy password hashes or unexpected UID 0 users."""
    findings: list[Finding] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 4:
            continue

        username, pw_field, uid_str = fields[0], fields[1], fields[2]

        if pw_field not in ("x", "*", "!", "!!") and not pw_field.startswith("!"):
            findings.append(
                Finding(
                    check_id="ACCT-001",
                    title=f"Non-shadowed or empty password field in {source} for '{username}'",
                    severity=Severity.CRITICAL,
                    mitre_id="T1003.008",
                    description=(
                        "Password field in /etc/passwd is not 'x' (shadowed). If empty or containing "
                        "a legacy hash, attackers may log in directly or crack the hash offline."
                    ),
                    evidence=f"source={source}, user={username}, pw_field_len={len(pw_field)}",
                    remediation="Ensure all accounts use shadowed passwords ('x' in /etc/passwd) via pwconv.",
                )
            )

        if uid_str == "0" and username != "root":
            findings.append(
                Finding(
                    check_id="ACCT-002",
                    title=f"Non-root account with UID 0 in {source}: '{username}'",
                    severity=Severity.HIGH,
                    mitre_id="T1136.001",
                    description="An account other than 'root' has UID 0 (full root privileges).",
                    evidence=f"source={source}, user={username}, uid=0",
                    remediation=f"Audit account '{username}' and remove or reassign its UID if unauthorized.",
                )
            )

    return findings


def run_account_checks(passwd_path: str = "/etc/passwd") -> list[Finding]:
    """Read /etc/passwd and run account security checks."""
    if not os.path.isfile(passwd_path):
        return []
    try:
        with open(passwd_path, "r", encoding="utf-8", errors="replace") as handle:
            return audit_passwd_text(handle.read(), source=passwd_path)
    except OSError:
        return []

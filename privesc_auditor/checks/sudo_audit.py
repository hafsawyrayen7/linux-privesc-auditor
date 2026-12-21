"""Audit non-interactive sudo privileges (sudo -n -l) for escalation paths."""

from privesc_auditor.checks.suid_sgid import RISKY_SUID_BINARIES
from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import run_command


def parse_sudo_output(output: str) -> list[Finding]:
    """Parse 'sudo -n -l' output for NOPASSWD, LD_PRELOAD, and risky commands."""
    findings: list[Finding] = []

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if "ld_preload" in line.lower() or "ld_library_path" in line.lower():
            findings.append(
                Finding(
                    check_id="SUDO-001",
                    title="Dangerous sudo env_keep setting detected",
                    severity=Severity.HIGH,
                    mitre_id="T1548.003",
                    description=(
                        "sudo preserves LD_PRELOAD or LD_LIBRARY_PATH, which allows loading a malicious "
                        "shared library when running permitted sudo commands."
                    ),
                    evidence=f"sudo_rule={line}",
                    remediation="Remove LD_PRELOAD and LD_LIBRARY_PATH from env_keep in /etc/sudoers.",
                )
            )
            continue

        if not (line.startswith("(") or "NOPASSWD:" in line):
            continue

        has_nopasswd = "NOPASSWD:" in line
        is_all = line.endswith("ALL") or " ALL" in line.split(":")[-1]
        matched_risky = [name for name in RISKY_SUID_BINARIES if f"/{name}" in line or f" {name}" in line]

        if has_nopasswd and (is_all or matched_risky):
            findings.append(
                Finding(
                    check_id="SUDO-002",
                    title="High-risk NOPASSWD sudo privilege detected",
                    severity=Severity.CRITICAL,
                    mitre_id="T1548.003",
                    description=(
                        "Current user can run ALL or a GTFOBins-capable binary via sudo without a password."
                    ),
                    evidence=f"sudo_rule={line}",
                    remediation="Remove NOPASSWD or restrict sudoers to specific non-interactive commands.",
                    references=("https://gtfobins.github.io/",),
                )
            )
        elif has_nopasswd:
            findings.append(
                Finding(
                    check_id="SUDO-003",
                    title="NOPASSWD sudo rule detected",
                    severity=Severity.HIGH,
                    mitre_id="T1548.003",
                    description="Current user can execute a sudo command without entering a password.",
                    evidence=f"sudo_rule={line}",
                    remediation="Require password authentication and audit the target script/binary.",
                )
            )
        elif matched_risky:
            findings.append(
                Finding(
                    check_id="SUDO-004",
                    title="Sudo rule allows risky GTFOBins binary",
                    severity=Severity.MEDIUM,
                    mitre_id="T1548.003",
                    description="Sudo rule grants access to a binary capable of spawning a privileged shell.",
                    evidence=f"sudo_rule={line}",
                    remediation="Replace broad binary access with a restricted wrapper script.",
                )
            )

    return findings


def run_sudo_checks() -> list[Finding]:
    """Run 'sudo -n -l' safely without hanging for a password prompt."""
    output = run_command(["sudo", "-n", "-l"], timeout=3)
    if not output:
        return []
    return parse_sudo_output(output)

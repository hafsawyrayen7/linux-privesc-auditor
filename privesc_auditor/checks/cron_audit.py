"""Audit Linux cron jobs for writable scripts and wildcard injection risks."""

import os
import shlex

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

WILDCARD_COMMANDS: tuple[str, ...] = ("tar", "rsync", "chown", "chmod")


def _parse_cron_commands(content: str) -> list[str]:
    """Extract the command part from non-comment lines in a crontab file."""
    commands: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Skip environment assignments such as PATH=... or SHELL=...
        if "=" in line.split()[0]:
            continue

        parts = line.split()
        # Standard /etc/crontab format has 5 time fields + user + command (7+ tokens)
        if len(parts) >= 7:
            commands.append(" ".join(parts[6:]))
    return commands


def audit_cron_text(content: str, source: str) -> list[Finding]:
    """Inspect crontab text for writable scripts and wildcard abuse patterns."""
    findings: list[Finding] = []

    for command in _parse_cron_commands(content):
        try:
            tokens = shlex.split(command)
        except ValueError:
            tokens = command.split()

        if not tokens:
            continue

        for token in tokens:
            if token.startswith("/") and os.path.isfile(token) and is_writable_by_non_root(token):
                findings.append(
                    Finding(
                        check_id="CRON-001",
                        title=f"Writable script referenced in cron: {token}",
                        severity=Severity.CRITICAL,
                        mitre_id="T1053.003",
                        description=(
                            "A scheduled cron job executes a script that the current user can modify. "
                            "Editing it allows arbitrary command execution as the cron job owner."
                        ),
                        evidence=f"source={source}, script={token}, command={command}",
                        remediation=f"Restrict write permissions on {token} to root only (chmod 700 {token}).",
                    )
                )

        cmd_name = os.path.basename(tokens[0])
        if cmd_name in WILDCARD_COMMANDS and "*" in command:
            findings.append(
                Finding(
                    check_id="CRON-002",
                    title=f"Wildcard usage in cron command: {cmd_name}",
                    severity=Severity.MEDIUM,
                    mitre_id="T1053.003",
                    description=(
                        f"Cron command '{cmd_name}' uses a wildcard (*). If the target folder is writable, "
                        "crafted filenames can be interpreted as command-line flags."
                    ),
                    evidence=f"source={source}, command={command}",
                    remediation="Avoid wildcards in privileged cron jobs or use '--' before file arguments.",
                )
            )

    return findings


def run_cron_checks(cron_files: tuple[str, ...] | None = None) -> list[Finding]:
    """Inspect /etc/crontab and /etc/cron.d/* for privilege escalation risks."""
    targets: list[str] = []
    if cron_files is not None:
        targets.extend(cron_files)
    else:
        targets.append("/etc/crontab")
        if os.path.isdir("/etc/cron.d"):
            try:
                for name in sorted(os.listdir("/etc/cron.d")):
                    full_path = os.path.join("/etc/cron.d", name)
                    if os.path.isfile(full_path):
                        targets.append(full_path)
            except OSError:
                pass

    findings: list[Finding] = []
    for path in targets:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            continue
        findings.extend(audit_cron_text(content, source=path))

    return findings

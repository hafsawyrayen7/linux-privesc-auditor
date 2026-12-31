"""Audit /etc/logrotate.conf and /etc/logrotate.d/* for writable configs and log directories."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def run_logrotate_checks(
    conf_path: str = "/etc/logrotate.conf",
    conf_dir: str = "/etc/logrotate.d",
) -> list[Finding]:
    """Check logrotate configuration files and referenced log directories for write access."""
    findings: list[Finding] = []
    config_files: list[str] = []

    if os.path.isfile(conf_path):
        config_files.append(conf_path)
    if os.path.isdir(conf_dir):
        try:
            for name in sorted(os.listdir(conf_dir)):
                full_path = os.path.join(conf_dir, name)
                if os.path.isfile(full_path):
                    config_files.append(full_path)
        except OSError:
            pass

    seen_dirs: set[str] = set()
    for cfg in config_files:
        if is_writable_by_non_root(cfg):
            findings.append(
                Finding(
                    check_id="LOG-001",
                    title=f"Writable logrotate configuration: {cfg}",
                    severity=Severity.CRITICAL,
                    mitre_id="T1053.003",
                    description=(
                        "logrotate runs as root via scheduled tasks. A writable logrotate config allows "
                        "adding postrotate/prerotate commands that execute as root."
                    ),
                    evidence=f"path={cfg}",
                    remediation=f"Restrict write permissions on {cfg} to root only (chmod 644 {cfg}).",
                )
            )

        try:
            with open(cfg, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.readlines()
        except OSError:
            continue

        for raw_line in lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line or "{" not in line:
                continue
            header_parts = line.split("{", 1)[0].strip().split()
            if not header_parts:
                continue
            log_pattern = header_parts[0]
            if not log_pattern.startswith("/"):
                continue
            log_dir = os.path.dirname(log_pattern)
            if not log_dir or log_dir in seen_dirs or not os.path.isdir(log_dir):
                continue
            seen_dirs.add(log_dir)

            if is_writable_by_non_root(log_dir):
                findings.append(
                    Finding(
                        check_id="LOG-002",
                        title=f"Writable log directory managed by logrotate: {log_dir}",
                        severity=Severity.HIGH,
                        mitre_id="T1053.003",
                        description=(
                            "Writable directories processed by root logrotate can be vulnerable to "
                            "symlink/logrotten-style privilege escalation."
                        ),
                        evidence=f"config={cfg}, log_dir={log_dir}",
                        remediation=f"Restrict write permissions on {log_dir} to root only (chmod 755 {log_dir}).",
                    )
                )

    return findings

"""Audit systemd service unit files and ExecStart targets for writable permissions."""

import os
import shlex

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

SYSTEMD_DIRS: tuple[str, ...] = (
    "/etc/systemd/system",
    "/lib/systemd/system",
)


def audit_service_file(path: str) -> list[Finding]:
    """Inspect a single .service file for writable unit file or ExecStart binary."""
    findings: list[Finding] = []

    if is_writable_by_non_root(path):
        findings.append(
            Finding(
                check_id="SYS-SVC-001",
                title=f"Writable systemd service file: {path}",
                severity=Severity.CRITICAL,
                mitre_id="T1543.002",
                description=(
                    "A non-root user can modify this systemd unit file and change ExecStart "
                    "to execute arbitrary commands as root on service restart."
                ),
                evidence=f"unit={path}",
                remediation=f"Restrict write permissions on {path} to root only (chmod 644 {path}).",
            )
        )

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return findings

    service_user = "root"
    exec_paths: list[str] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("User="):
            service_user = line.split("=", 1)[1].strip() or "root"
        elif line.startswith("ExecStart="):
            cmd_text = line.split("=", 1)[1].strip().lstrip("-@+!:")
            try:
                tokens = shlex.split(cmd_text)
            except ValueError:
                tokens = cmd_text.split()
            if tokens and tokens[0].startswith("/"):
                exec_paths.append(tokens[0])

    if service_user == "root":
        for exe in exec_paths:
            if os.path.isfile(exe) and is_writable_by_non_root(exe):
                findings.append(
                    Finding(
                        check_id="SYS-SVC-002",
                        title=f"Writable ExecStart target in root service: {exe}",
                        severity=Severity.CRITICAL,
                        mitre_id="T1543.002",
                        description=(
                            f"Systemd service '{path}' runs as root and executes '{exe}', "
                            "which is writable by the current user."
                        ),
                        evidence=f"unit={path}, exec={exe}, user={service_user}",
                        remediation=f"Restrict write permissions on {exe} to root only (chmod 755 {exe}).",
                    )
                )

    return findings


def run_systemd_checks(directories: tuple[str, ...] = SYSTEMD_DIRS) -> list[Finding]:
    """Scan systemd service directories for writable units or ExecStart targets."""
    findings: list[Finding] = []
    seen: set[str] = set()

    for directory in directories:
        if not os.path.isdir(directory):
            continue
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue

        for name in names:
            if not name.endswith(".service"):
                continue
            full_path = os.path.join(directory, name)
            real_path = os.path.realpath(full_path)
            if real_path in seen or not os.path.isfile(real_path):
                continue
            seen.add(real_path)
            findings.extend(audit_service_file(full_path))

    return findings

"""Audit dynamic linker (/etc/ld.so.preload and /etc/ld.so.conf*) for hijacking risks."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def audit_ld_preload(preload_path: str = "/etc/ld.so.preload") -> list[Finding]:
    """Check if /etc/ld.so.preload exists and whether it is writable."""
    if not os.path.isfile(preload_path):
        return []

    if is_writable_by_non_root(preload_path):
        return [
            Finding(
                check_id="LD-001",
                title=f"Writable dynamic linker preload file: {preload_path}",
                severity=Severity.CRITICAL,
                mitre_id="T1574.006",
                description=(
                    "A non-root user can write to /etc/ld.so.preload to force privileged binaries "
                    "to load a malicious shared library (.so)."
                ),
                evidence=f"path={preload_path}",
                remediation=f"Restrict write permissions on {preload_path} to root only (chmod 644 {preload_path}).",
            )
        ]

    return [
        Finding(
            check_id="LD-002",
            title=f"Dynamic linker preload file present: {preload_path}",
            severity=Severity.INFO,
            mitre_id="T1574.006",
            description="/etc/ld.so.preload is present on the system. Verify listed libraries are legitimate.",
            evidence=f"path={preload_path}",
            remediation=f"Audit libraries referenced inside {preload_path}.",
        )
    ]


def audit_ld_so_conf(
    conf_path: str = "/etc/ld.so.conf",
    conf_dir: str = "/etc/ld.so.conf.d",
) -> list[Finding]:
    """Check /etc/ld.so.conf* files and referenced library directories for write access."""
    findings: list[Finding] = []
    conf_files: list[str] = []

    if os.path.isfile(conf_path):
        conf_files.append(conf_path)
    if os.path.isdir(conf_dir):
        try:
            for name in sorted(os.listdir(conf_dir)):
                if name.endswith(".conf"):
                    conf_files.append(os.path.join(conf_dir, name))
        except OSError:
            pass

    seen_dirs: set[str] = set()
    for cfg in conf_files:
        if is_writable_by_non_root(cfg):
            findings.append(
                Finding(
                    check_id="LD-003",
                    title=f"Writable ld.so configuration file: {cfg}",
                    severity=Severity.CRITICAL,
                    mitre_id="T1574.006",
                    description="Writable ld.so config allows adding untrusted shared library search paths.",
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
            entry = raw_line.split("#", 1)[0].strip()
            if not entry or entry.startswith("include ") or entry in seen_dirs:
                continue
            seen_dirs.add(entry)
            if os.path.isdir(entry) and is_writable_by_non_root(entry):
                findings.append(
                    Finding(
                        check_id="LD-004",
                        title=f"Writable library directory in ld.so.conf: {entry}",
                        severity=Severity.HIGH,
                        mitre_id="T1574.006",
                        description="A writable shared library directory allows planting malicious .so files.",
                        evidence=f"config={cfg}, dir={entry}",
                        remediation=f"Restrict write permissions on {entry} to root only (chmod 755 {entry}).",
                    )
                )

    return findings


def run_ld_preload_checks() -> list[Finding]:
    """Run dynamic linker preload and ld.so.conf checks."""
    findings: list[Finding] = []
    findings.extend(audit_ld_preload())
    findings.extend(audit_ld_so_conf())
    return findings

"""Check Python sys.path library directories for non-root write permissions."""

import os
import sys

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def check_python_lib_paths(paths: list[str] | None = None) -> list[Finding]:
    """Flag writable system Python library directories (excluding user home directories)."""
    target_paths = sys.path if paths is None else paths
    home_dir = os.path.expanduser("~")
    findings: list[Finding] = []
    seen: set[str] = set()

    for raw_path in target_paths:
        if not raw_path or raw_path in seen or not os.path.isdir(raw_path):
            continue
        seen.add(raw_path)

        real_path = os.path.realpath(raw_path)
        if real_path.startswith(home_dir):
            continue

        if is_writable_by_non_root(real_path):
            findings.append(
                Finding(
                    check_id="LIB-001",
                    title=f"Writable Python library directory: {real_path}",
                    severity=Severity.HIGH,
                    mitre_id="T1574.001",
                    description=(
                        "A system Python library path is writable by the current user. Privileged "
                        "Python scripts importing modules from this path can be hijacked."
                    ),
                    evidence=f"dir={real_path}",
                    remediation=f"Restrict write permissions on {real_path} to root only (chmod 755 {real_path}).",
                )
            )

    return findings


def run_lib_hijack_checks() -> list[Finding]:
    """Run Python library path hijacking checks."""
    return check_python_lib_paths()

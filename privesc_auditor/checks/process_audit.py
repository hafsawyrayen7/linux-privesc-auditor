"""Check running root processes for writable executable binaries on disk."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root


def _read_proc_uid(status_path: str) -> int | None:
    """Return the effective UID from /proc/<pid>/status, or None if unreadable."""
    try:
        with open(status_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("Uid:"):
                    fields = line.split()
                    if len(fields) >= 3:
                        return int(fields[2])
    except (OSError, ValueError):
        return None
    return None


def run_process_checks(proc_root: str = "/proc") -> list[Finding]:
    """Scan /proc/<pid> for UID 0 processes whose executable binary is writable."""
    if not os.path.isdir(proc_root):
        return []

    findings: list[Finding] = []
    seen_exes: set[str] = set()

    try:
        pids = sorted(name for name in os.listdir(proc_root) if name.isdigit())
    except OSError:
        return []

    for pid in pids:
        status_path = os.path.join(proc_root, pid, "status")
        exe_link = os.path.join(proc_root, pid, "exe")
        if _read_proc_uid(status_path) != 0:
            continue

        try:
            exe_path = os.path.realpath(exe_link)
        except OSError:
            continue

        if not exe_path or exe_path in seen_exes or not os.path.isfile(exe_path):
            continue
        seen_exes.add(exe_path)

        if is_writable_by_non_root(exe_path):
            findings.append(
                Finding(
                    check_id="PROC-001",
                    title=f"Root process executes writable binary: {exe_path}",
                    severity=Severity.CRITICAL,
                    mitre_id="T1574",
                    description=(
                        f"Process PID {pid} runs as UID 0 using '{exe_path}', which is writable by "
                        "the current user."
                    ),
                    evidence=f"pid={pid}, exe={exe_path}",
                    remediation=f"Restrict write permissions on {exe_path} to root only (chmod 755 {exe_path}).",
                )
            )

    return findings

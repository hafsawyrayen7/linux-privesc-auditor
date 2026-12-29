"""Detect writable tmux/screen session sockets and shared UNIX sockets."""

import os
import stat

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

SOCKET_SEARCH_DIRS: tuple[str, ...] = ("/tmp", "/var/run/screen", "/var/tmp")


def scan_ipc_sockets(directories: tuple[str, ...] = SOCKET_SEARCH_DIRS) -> list[Finding]:
    """Scan common temporary and screen directories for writable UNIX sockets."""
    findings: list[Finding] = []
    current_uid = os.getuid() if hasattr(os, "getuid") else -1

    for base_dir in directories:
        if not os.path.isdir(base_dir):
            continue
        try:
            with os.scandir(base_dir) as scan:
                entries = sorted(scan, key=lambda e: e.name)
        except OSError:
            continue

        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue

            if not stat.S_ISSOCK(st.st_mode):
                continue

            # Flag sockets owned by another user (e.g., root) that are writable by us.
            if st.st_uid != current_uid and is_writable_by_non_root(entry.path):
                findings.append(
                    Finding(
                        check_id="SOCK-001",
                        title=f"Writable UNIX socket owned by UID {st.st_uid}: {entry.path}",
                        severity=Severity.HIGH,
                        mitre_id="T1563",
                        description=(
                            "A UNIX socket (such as a shared tmux/screen session or service IPC socket) "
                            "is owned by another user and writable by the current user."
                        ),
                        evidence=f"socket={entry.path}, owner_uid={st.st_uid}, mode={oct(stat.S_IMODE(st.st_mode))}",
                        remediation=f"Restrict socket permissions to its owner only (chmod 600 {entry.path}).",
                    )
                )

    return findings


def run_ipc_socket_checks() -> list[Finding]:
    """Run UNIX socket permission checks."""
    return scan_ipc_sockets()

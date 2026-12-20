"""Shared helper functions for command execution and file permission checks."""

import os
import stat
import subprocess


def run_command(command: list[str], timeout: int = 5) -> str | None:
    """Run a system command safely and return stdout, or None if unavailable/timed out."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None


def is_writable_by_non_root(path: str) -> bool:
    """Return True if a file or directory is world-writable or writable by the current non-root user."""
    if not os.path.exists(path):
        return False

    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False

    world_writable = bool(mode & stat.S_IWOTH)
    is_non_root = hasattr(os, "geteuid") and os.geteuid() != 0
    user_writable = is_non_root and os.access(path, os.W_OK)
    return world_writable or user_writable

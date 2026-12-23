"""Locate readable shell history and interesting backup/key files in common directories."""

import os

from privesc_auditor.models import Finding, Severity

HISTORY_FILES: tuple[str, ...] = ("~/.bash_history", "~/.zsh_history")
INTERESTING_EXTENSIONS: tuple[str, ...] = (".bak", ".old", ".kdbx", ".ovpn")
INTERESTING_FILENAMES: frozenset[str] = frozenset({"id_rsa", "id_ed25519", "credentials.txt", ".htpasswd"})
DEFAULT_SEARCH_DIRS: tuple[str, ...] = ("/var/backups", "/opt", "/tmp")


def check_shell_history(history_paths: tuple[str, ...] = HISTORY_FILES) -> list[Finding]:
    """Report non-empty readable shell history files without exposing raw command lines."""
    findings: list[Finding] = []
    for raw_path in history_paths:
        path = os.path.expanduser(raw_path)
        if not os.path.isfile(path):
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            continue

        if size > 0:
            findings.append(
                Finding(
                    check_id="FILE-001",
                    title=f"Readable non-empty shell history: {path}",
                    severity=Severity.INFO,
                    mitre_id="T1552.003",
                    description="Shell history files may contain previously typed passwords, tokens, or internal URLs.",
                    evidence=f"path={path}, size_bytes={size}",
                    remediation=f"Review {path} for accidental credentials and clear sensitive entries.",
                )
            )
    return findings


def scan_interesting_files(
    directories: tuple[str, ...] = DEFAULT_SEARCH_DIRS,
    max_findings: int = 20,
) -> list[Finding]:
    """Search common directories (shallow depth) for readable backup or credential files."""
    findings: list[Finding] = []

    for base_dir in directories:
        if not os.path.isdir(base_dir):
            continue
        try:
            with os.scandir(base_dir) as scan:
                entries = sorted(scan, key=lambda e: e.name)
        except OSError:
            continue

        for entry in entries:
            if len(findings) >= max_findings:
                return findings
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue

            lower_name = entry.name.lower()
            is_match = lower_name in INTERESTING_FILENAMES or lower_name.endswith(INTERESTING_EXTENSIONS)
            if is_match and os.access(entry.path, os.R_OK):
                findings.append(
                    Finding(
                        check_id="FILE-002",
                        title=f"Readable backup or credential file: {entry.path}",
                        severity=Severity.LOW,
                        mitre_id="T1552.001",
                        description="Backup, key, or database files in shared directories may expose secrets.",
                        evidence=f"path={entry.path}",
                        remediation=f"Verify {entry.path} is needed and restrict read permissions (chmod 600).",
                    )
                )

    return findings


def run_interesting_file_checks() -> list[Finding]:
    """Run shell history and interesting backup/credential file checks."""
    findings: list[Finding] = []
    findings.extend(check_shell_history())
    findings.extend(scan_interesting_files())
    return findings

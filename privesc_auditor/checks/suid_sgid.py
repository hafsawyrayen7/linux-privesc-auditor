"""Scan standard Linux binary directories for SUID and SGID executables."""

import os
import stat

from privesc_auditor.models import Finding, Severity

DEFAULT_SCAN_DIRS: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
)

# Common binaries that can spawn shells or read/write arbitrary files when SUID is set (GTFOBins).
RISKY_SUID_BINARIES: frozenset[str] = frozenset(
    {
        "awk",
        "bash",
        "cp",
        "curl",
        "dash",
        "env",
        "find",
        "gdb",
        "less",
        "more",
        "mv",
        "nano",
        "nmap",
        "perl",
        "php",
        "python",
        "python3",
        "ruby",
        "sh",
        "strace",
        "tar",
        "vi",
        "vim",
        "wget",
    }
)


def run_suid_sgid_checks(directories: tuple[str, ...] = DEFAULT_SCAN_DIRS) -> list[Finding]:
    """Scan binary directories for SUID/SGID files and flag high-risk GTFOBins."""
    findings: list[Finding] = []
    seen_real_paths: set[str] = set()

    for directory in directories:
        if not os.path.isdir(directory):
            continue

        try:
            entries = os.scandir(directory)
        except OSError:
            continue

        with entries:
            for entry in entries:
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    real_path = os.path.realpath(entry.path)
                    if real_path in seen_real_paths:
                        continue
                    seen_real_paths.add(real_path)

                    mode = entry.stat(follow_symlinks=False).st_mode
                except OSError:
                    continue

                has_suid = bool(mode & stat.S_ISUID)
                has_sgid = bool(mode & stat.S_ISGID)
                if not (has_suid or has_sgid):
                    continue

                perm_octal = oct(stat.S_IMODE(mode))
                bit_label = "SUID+SGID" if (has_suid and has_sgid) else ("SUID" if has_suid else "SGID")

                if has_suid and entry.name in RISKY_SUID_BINARIES:
                    findings.append(
                        Finding(
                            check_id="SUID-001",
                            title=f"High-risk {bit_label} binary: {entry.path}",
                            severity=Severity.HIGH,
                            mitre_id="T1548.001",
                            description=(
                                f"'{entry.name}' has the SUID bit set and is known to allow privilege "
                                "escalation or arbitrary file access (GTFOBins)."
                            ),
                            evidence=f"path={entry.path}, mode={perm_octal}, bits={bit_label}",
                            remediation=f"Remove the SUID bit if not required: chmod u-s {entry.path}",
                            references=("https://gtfobins.github.io/",),
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            check_id="SUID-002",
                            title=f"{bit_label} binary detected: {entry.path}",
                            severity=Severity.INFO,
                            mitre_id="T1548.001",
                            description=(
                                f"Executable has {bit_label} bit set. Verify it is expected and cannot be abused."
                            ),
                            evidence=f"path={entry.path}, mode={perm_octal}, bits={bit_label}",
                            remediation=f"Audit whether {entry.path} requires {bit_label}; remove with chmod u-s/g-s if unused.",
                        )
                    )

    return findings

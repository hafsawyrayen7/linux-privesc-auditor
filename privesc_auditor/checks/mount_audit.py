"""Audit /proc/mounts hardening options and /etc/fstab for exposed credentials."""

import os

from privesc_auditor.models import Finding, Severity


def audit_proc_mounts_text(content: str) -> list[Finding]:
    """Check /tmp and /var/tmp mount options for missing nosuid or noexec flags."""
    findings: list[Finding] = []
    seen: set[str] = set()

    for raw_line in content.splitlines():
        parts = raw_line.split()
        if len(parts) < 4:
            continue
        mount_point, options_str = parts[1], parts[3]
        if mount_point not in ("/tmp", "/var/tmp") or mount_point in seen:
            continue
        seen.add(mount_point)

        options = set(options_str.split(","))
        missing = [flag for flag in ("nosuid", "noexec") if flag not in options]
        if missing:
            findings.append(
                Finding(
                    check_id="MNT-001",
                    title=f"{mount_point} mounted without {'/'.join(missing)}",
                    severity=Severity.LOW,
                    mitre_id="T1082",
                    description=(
                        f"Mounting {mount_point} without {' and '.join(missing)} allows executing binaries "
                        "or honoring SUID bits placed in world-writable temporary space."
                    ),
                    evidence=f"mount={mount_point}, options={options_str}",
                    remediation=f"Consider adding nosuid,noexec,nodev to {mount_point} in /etc/fstab.",
                )
            )

    return findings


def audit_fstab_text(content: str, source: str = "/etc/fstab") -> list[Finding]:
    """Detect inline credentials (password=/passwd=) in readable /etc/fstab."""
    findings: list[Finding] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        if "password=" in lower or "passwd=" in lower:
            mount_point = line.split()[1] if len(line.split()) >= 2 else "unknown"
            findings.append(
                Finding(
                    check_id="MNT-002",
                    title=f"Inline mount credentials found in {source}",
                    severity=Severity.HIGH,
                    mitre_id="T1552.001",
                    description="Readable /etc/fstab contains inline mount password options.",
                    evidence=f"source={source}, mount_point={mount_point} (password redacted)",
                    remediation="Move mount credentials into a root-only credentials file (chmod 600).",
                )
            )

    return findings


def run_mount_checks(
    mounts_path: str = "/proc/mounts",
    fstab_path: str = "/etc/fstab",
) -> list[Finding]:
    """Run /proc/mounts and /etc/fstab security checks."""
    findings: list[Finding] = []

    for path, parser in ((mounts_path, audit_proc_mounts_text), (fstab_path, audit_fstab_text)):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                findings.extend(parser(handle.read()))
        except OSError:
            continue

    return findings

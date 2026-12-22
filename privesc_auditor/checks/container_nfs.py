"""Check for privileged container/disk group memberships and NFS no_root_squash exports."""

import os

try:
    import grp
except ImportError:  # pragma: no cover - non-POSIX fallback
    grp = None

from privesc_auditor.models import Finding, Severity

PRIVILEGED_GROUPS: frozenset[str] = frozenset({"docker", "lxd", "lxc", "disk", "adm"})


def check_privileged_groups(group_names: list[str] | None = None) -> list[Finding]:
    """Flag membership in groups that commonly allow root-level host access."""
    if group_names is None:
        if grp is None or not hasattr(os, "getgroups"):
            return []
        resolved: list[str] = []
        for gid in os.getgroups():
            try:
                resolved.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                continue
        group_names = resolved

    findings: list[Finding] = []
    for name in sorted(set(group_names)):
        if name in PRIVILEGED_GROUPS:
            severity = Severity.HIGH if name in {"docker", "lxd", "lxc", "disk"} else Severity.LOW
            findings.append(
                Finding(
                    check_id="GRP-001",
                    title=f"Current user belongs to privileged group: {name}",
                    severity=severity,
                    mitre_id="T1611",
                    description=(
                        f"Membership in the '{name}' group can allow mounting the host filesystem "
                        "or reading sensitive system logs/devices."
                    ),
                    evidence=f"group={name}",
                    remediation=f"Remove non-admin users from the '{name}' group if not strictly required.",
                )
            )
    return findings


def audit_exports_text(content: str, source: str = "/etc/exports") -> list[Finding]:
    """Inspect /etc/exports content for insecure no_root_squash NFS shares."""
    findings: list[Finding] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "no_root_squash" in line:
            findings.append(
                Finding(
                    check_id="NFS-001",
                    title="NFS export with no_root_squash enabled",
                    severity=Severity.CRITICAL,
                    mitre_id="T1068",
                    description=(
                        "no_root_squash allows a remote root user on a client machine to create "
                        "SUID root binaries inside the shared directory."
                    ),
                    evidence=f"source={source}, export={line}",
                    remediation="Replace 'no_root_squash' with 'root_squash' in /etc/exports and reload NFS.",
                )
            )

    return findings


def run_container_nfs_checks() -> list[Finding]:
    """Run privileged group and /etc/exports NFS checks."""
    findings: list[Finding] = []
    findings.extend(check_privileged_groups())

    exports_path = "/etc/exports"
    if os.path.isfile(exports_path):
        try:
            with open(exports_path, "r", encoding="utf-8", errors="replace") as handle:
                findings.extend(audit_exports_text(handle.read(), source=exports_path))
        except OSError:
            pass

    return findings

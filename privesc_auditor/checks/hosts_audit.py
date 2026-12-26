"""Audit /etc/hosts for write permissions and non-default internal host mappings."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

DEFAULT_HOST_NAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)


def audit_hosts_text(content: str, source: str = "/etc/hosts") -> list[Finding]:
    """Parse /etc/hosts content and report non-default host mappings."""
    custom_entries: list[str] = []

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip_addr, names = parts[0], parts[1:]
        if ip_addr in ("::1", "ff02::1", "ff02::2"):
            continue
        non_default = [name for name in names if name not in DEFAULT_HOST_NAMES]
        if non_default:
            custom_entries.append(f"{ip_addr} -> {', '.join(non_default)}")

    if not custom_entries:
        return []

    return [
        Finding(
            check_id="HOST-001",
            title="Custom host mappings found in /etc/hosts",
            severity=Severity.INFO,
            mitre_id="T1016",
            description=(
                "Custom entries in /etc/hosts can reveal internal services, virtual hosts, or "
                "pivot targets."
            ),
            evidence=f"source={source}, entries={'; '.join(custom_entries[:10])}",
            remediation="Verify all custom /etc/hosts entries are authorized.",
        )
    ]


def run_hosts_checks(hosts_path: str = "/etc/hosts") -> list[Finding]:
    """Check /etc/hosts permissions and non-default host mappings."""
    findings: list[Finding] = []
    if not os.path.isfile(hosts_path):
        return findings

    if is_writable_by_non_root(hosts_path):
        findings.append(
            Finding(
                check_id="HOST-002",
                title=f"Writable hosts file: {hosts_path}",
                severity=Severity.HIGH,
                mitre_id="T1557",
                description="A non-root user can modify /etc/hosts to redirect local hostname lookups.",
                evidence=f"path={hosts_path}",
                remediation=f"Restrict write permissions on {hosts_path} to root only (chmod 644 {hosts_path}).",
            )
        )

    try:
        with open(hosts_path, "r", encoding="utf-8", errors="replace") as handle:
            findings.extend(audit_hosts_text(handle.read(), source=hosts_path))
    except OSError:
        pass

    return findings

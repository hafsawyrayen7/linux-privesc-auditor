"""Parse /etc/os-release to identify Linux distribution and version."""

import os

from privesc_auditor.models import Finding, Severity


def parse_os_release(content: str, source: str = "/etc/os-release") -> list[Finding]:
    """Extract distribution PRETTY_NAME and VERSION_ID from os-release text."""
    values: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip('"').strip("'")

    pretty_name = values.get("PRETTY_NAME") or values.get("NAME")
    if not pretty_name:
        return []

    version_id = values.get("VERSION_ID", "unknown")
    return [
        Finding(
            check_id="OS-001",
            title=f"Linux distribution identified: {pretty_name}",
            severity=Severity.INFO,
            mitre_id="T1082",
            description="Identifies the Linux distribution and release for patch-level and EOL review.",
            evidence=f"source={source}, pretty_name={pretty_name}, version_id={version_id}",
            remediation="Verify the distribution release is still receiving security updates.",
        )
    ]


def run_os_release_checks(os_release_path: str = "/etc/os-release") -> list[Finding]:
    """Read /etc/os-release and report distribution details."""
    if not os.path.isfile(os_release_path):
        return []
    try:
        with open(os_release_path, "r", encoding="utf-8", errors="replace") as handle:
            return parse_os_release(handle.read(), source=os_release_path)
    except OSError:
        return []

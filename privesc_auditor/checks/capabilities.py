"""Scan Linux binaries for elevated file capabilities using getcap."""

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import run_command

DEFAULT_CAP_DIRS: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/usr/local/bin",
)

RISKY_CAPABILITIES: tuple[str, ...] = (
    "cap_setuid",
    "cap_setgid",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_sys_admin",
    "cap_sys_ptrace",
)


def parse_getcap_output(output: str) -> list[Finding]:
    """Parse getcap stdout lines into Finding objects."""
    findings: list[Finding] = []

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or ("=" not in line and " " not in line):
            continue

        # Modern getcap prints: "/usr/bin/python3.11 cap_setuid=ep"
        # Older getcap prints:  "/usr/bin/python3.11 = cap_setuid+ep"
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        binary_path, caps_text = parts[0], parts[1].lstrip("= ").strip()
        if not caps_text:
            continue

        lower_caps = caps_text.lower()
        matched_risky = [cap for cap in RISKY_CAPABILITIES if cap in lower_caps]

        if matched_risky:
            findings.append(
                Finding(
                    check_id="CAP-001",
                    title=f"Dangerous Linux capability on {binary_path}",
                    severity=Severity.HIGH,
                    mitre_id="T1548",
                    description=(
                        f"Binary has privileged capability ({', '.join(matched_risky)}) which can allow "
                        "UID switching or bypassing file permission checks."
                    ),
                    evidence=f"binary={binary_path}, capabilities={caps_text}",
                    remediation=f"Remove unnecessary capabilities: sudo setcap -r {binary_path}",
                    references=("https://gtfobins.github.io/#+capabilities",),
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="CAP-002",
                    title=f"Linux capability detected on {binary_path}",
                    severity=Severity.INFO,
                    mitre_id="T1548",
                    description="Binary has assigned Linux capabilities. Review whether they are required.",
                    evidence=f"binary={binary_path}, capabilities={caps_text}",
                    remediation=f"Audit capabilities on {binary_path} and remove if unneeded.",
                )
            )

    return findings


def run_capability_checks(directories: tuple[str, ...] = DEFAULT_CAP_DIRS) -> list[Finding]:
    """Run getcap across standard binary directories and return findings."""
    output = run_command(["getcap", "-r", *directories], timeout=8)
    if not output:
        return []
    return parse_getcap_output(output)

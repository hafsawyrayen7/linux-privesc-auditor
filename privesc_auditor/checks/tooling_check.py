"""Check which compilers and file-transfer utilities are installed on the host."""

import shutil

from privesc_auditor.models import Finding, Severity

COMPILERS: tuple[str, ...] = ("gcc", "g++", "cc", "make")
TRANSFER_TOOLS: tuple[str, ...] = ("curl", "wget", "nc", "ncat", "socat", "python3")


def run_tooling_checks(
    compilers: tuple[str, ...] = COMPILERS,
    transfer_tools: tuple[str, ...] = TRANSFER_TOOLS,
) -> list[Finding]:
    """Report available compilers and network transfer utilities."""
    found_compilers = [tool for tool in compilers if shutil.which(tool)]
    found_transfer = [tool for tool in transfer_tools if shutil.which(tool)]

    if not found_compilers and not found_transfer:
        return []

    evidence_parts: list[str] = []
    if found_compilers:
        evidence_parts.append(f"compilers=[{', '.join(found_compilers)}]")
    if found_transfer:
        evidence_parts.append(f"transfer=[{', '.join(found_transfer)}]")

    return [
        Finding(
            check_id="TOOL-001",
            title="Installed compilers and transfer utilities",
            severity=Severity.INFO,
            mitre_id="T1588.002",
            description=(
                "Lists compilers and network tools present on the system, which can be used to "
                "compile local exploits or transfer payloads."
            ),
            evidence="; ".join(evidence_parts),
            remediation="Remove unused compilers from production servers to harden post-exploitation.",
        )
    ]

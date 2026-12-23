"""Check Linux kernel sysctl hardening flags (ASLR, dmesg_restrict, ptrace_scope)."""

import os

from privesc_auditor.models import Finding, Severity

# Each tuple: (rel_path, check_id, title, unsafe_values, severity, description, remediation)
KERNEL_SYSCTLS: tuple[tuple[str, str, str, tuple[str, ...], Severity, str, str], ...] = (
    (
        "sys/kernel/randomize_va_space",
        "KERN-001",
        "ASLR is disabled (randomize_va_space=0)",
        ("0",),
        Severity.MEDIUM,
        "Address Space Layout Randomization (ASLR) is disabled, making memory corruption exploits easier.",
        "Enable full ASLR: sudo sysctl -w kernel.randomize_va_space=2",
    ),
    (
        "sys/kernel/dmesg_restrict",
        "KERN-002",
        "Unprivileged dmesg access enabled (dmesg_restrict=0)",
        ("0",),
        Severity.LOW,
        "Non-root users can read kernel ring buffer logs, which may expose kernel pointers or device info.",
        "Restrict dmesg to root: sudo sysctl -w kernel.dmesg_restrict=1",
    ),
    (
        "sys/kernel/yama/ptrace_scope",
        "KERN-003",
        "Permissive ptrace_scope allows cross-process inspection",
        ("0",),
        Severity.MEDIUM,
        "ptrace_scope=0 allows any process owned by a user to attach to and read memory from sibling processes.",
        "Restrict ptrace: sudo sysctl -w kernel.yama.ptrace_scope=1",
    ),
)


def run_kernel_hardening_checks(proc_root: str = "/proc") -> list[Finding]:
    """Inspect /proc/sys/kernel hardening settings."""
    findings: list[Finding] = []

    for rel_path, check_id, title, unsafe_values, severity, desc, remediation in KERNEL_SYSCTLS:
        full_path = os.path.join(proc_root, rel_path)
        if not os.path.isfile(full_path):
            continue

        try:
            with open(full_path, "r", encoding="utf-8", errors="replace") as handle:
                value = handle.read().strip()
        except OSError:
            continue

        if value in unsafe_values:
            findings.append(
                Finding(
                    check_id=check_id,
                    title=title,
                    severity=severity,
                    mitre_id="T1082",
                    description=desc,
                    evidence=f"path={full_path}, value={value}",
                    remediation=remediation,
                )
            )

    return findings

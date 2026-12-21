"""Detect sensitive credentials in environment variables with OPSEC-safe masking."""

import os

from privesc_auditor.models import Finding, Severity

SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "PRIVATE_KEY",
)


def mask_secret(value: str) -> str:
    """Mask a secret value so raw credentials are never printed in reports."""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}***{value[-2:]} (len={len(value)})"


def run_env_secret_checks(environ: dict[str, str] | None = None) -> list[Finding]:
    """Inspect environment variable names for potential exposed secrets."""
    env = os.environ if environ is None else environ
    findings: list[Finding] = []

    for key, value in sorted(env.items()):
        upper_key = key.upper()
        if any(marker in upper_key for marker in SENSITIVE_KEY_MARKERS) and value:
            findings.append(
                Finding(
                    check_id="ENV-001",
                    title=f"Potential secret in environment variable: {key}",
                    severity=Severity.MEDIUM,
                    mitre_id="T1552.001",
                    description=(
                        "Environment variables can be read by child processes and via /proc/<pid>/environ "
                        "for processes owned by the same user."
                    ),
                    evidence=f"var={key}, value={mask_secret(value)}",
                    remediation="Avoid storing long-lived secrets in environment variables; use a secrets manager.",
                )
            )

    return findings

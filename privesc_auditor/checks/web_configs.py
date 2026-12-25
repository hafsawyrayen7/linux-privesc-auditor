"""Check web root directories for readable config files and writable scripts."""

import os

from privesc_auditor.models import Finding, Severity
from privesc_auditor.utils import is_writable_by_non_root

DEFAULT_WEB_ROOTS: tuple[str, ...] = ("/var/www", "/srv/www")
SENSITIVE_WEB_CONFIGS: frozenset[str] = frozenset(
    {"wp-config.php", ".env", "config.php", "settings.py", "database.yml"}
)
WRITABLE_SCRIPT_EXTENSIONS: tuple[str, ...] = (".php", ".py", ".sh", ".pl")


def scan_web_configs(
    web_roots: tuple[str, ...] = DEFAULT_WEB_ROOTS,
    max_depth: int = 2,
    max_findings: int = 25,
) -> list[Finding]:
    """Walk web root directories up to max_depth for readable configs and writable scripts."""
    findings: list[Finding] = []

    for root_dir in web_roots:
        if not os.path.isdir(root_dir):
            continue

        base_depth = root_dir.rstrip(os.sep).count(os.sep)
        for current_root, dirs, files in os.walk(root_dir):
            depth = current_root.rstrip(os.sep).count(os.sep) - base_depth
            if depth >= max_depth:
                dirs[:] = []

            for name in sorted(files):
                if len(findings) >= max_findings:
                    return findings

                full_path = os.path.join(current_root, name)
                if name in SENSITIVE_WEB_CONFIGS and os.access(full_path, os.R_OK):
                    findings.append(
                        Finding(
                            check_id="WEB-001",
                            title=f"Readable web configuration file: {full_path}",
                            severity=Severity.MEDIUM,
                            mitre_id="T1552.001",
                            description=(
                                "Web configuration files often contain database passwords, API keys, "
                                "or secret salts."
                            ),
                            evidence=f"path={full_path}",
                            remediation=f"Restrict read permissions on {full_path} to the web service account only.",
                        )
                    )
                elif name.endswith(WRITABLE_SCRIPT_EXTENSIONS) and is_writable_by_non_root(full_path):
                    findings.append(
                        Finding(
                            check_id="WEB-002",
                            title=f"Writable web application script: {full_path}",
                            severity=Severity.HIGH,
                            mitre_id="T1505.003",
                            description=(
                                "A writable web script can be modified to execute code under the web "
                                "server user (e.g., www-data)."
                            ),
                            evidence=f"path={full_path}",
                            remediation=f"Remove write permissions for non-owners on {full_path} (chmod 644).",
                        )
                    )

    return findings


def run_web_config_checks() -> list[Finding]:
    """Run web configuration and script permission checks."""
    return scan_web_configs()

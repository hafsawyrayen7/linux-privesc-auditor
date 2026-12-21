"""Unit tests for sudo_audit, ssh_audit, env_secrets, and HTML reporting."""

import os
import tempfile
import unittest

from privesc_auditor.checks.env_secrets import mask_secret, run_env_secret_checks
from privesc_auditor.checks.ssh_audit import audit_ssh_directory, audit_sshd_config
from privesc_auditor.checks.sudo_audit import parse_sudo_output
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_html


class SudoSshEnvTests(unittest.TestCase):
    """Verify sudo, SSH, environment secret masking, and HTML report output."""

    def test_parse_sudo_output_flags_nopasswd_and_ld_preload(self) -> None:
        sample = (
            "Matching Defaults entries for user on host:\n"
            "    env_keep+=LD_PRELOAD\n"
            "User user may run the following commands on host:\n"
            "    (ALL : ALL) NOPASSWD: /usr/bin/find\n"
            "    (root) /usr/bin/vim\n"
        )
        findings = parse_sudo_output(sample)
        by_id = {f.check_id: f for f in findings}
        self.assertIn("SUDO-001", by_id)
        self.assertIn("SUDO-002", by_id)
        self.assertEqual(by_id["SUDO-002"].severity, Severity.CRITICAL)
        self.assertIn("SUDO-004", by_id)

    def test_ssh_audit_flags_permissive_key_and_root_login(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = os.path.join(tmpdir, "id_rsa")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write("FAKE-PRIVATE-KEY\n")
            os.chmod(key_path, 0o644)

            dir_findings = audit_ssh_directory(tmpdir)
            self.assertEqual([f.check_id for f in dir_findings], ["SSH-003"])
            self.assertEqual(dir_findings[0].severity, Severity.HIGH)

        cfg_findings = audit_sshd_config("PermitRootLogin yes\nPasswordAuthentication yes\n")
        self.assertEqual([f.check_id for f in cfg_findings], ["SSH-001", "SSH-002"])

    def test_env_secret_checks_mask_raw_secret_values(self) -> None:
        raw_secret = "SuperSecretValue12345"
        findings = run_env_secret_checks(environ={"DB_PASSWORD": raw_secret, "PATH": "/usr/bin"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "ENV-001")
        self.assertNotIn(raw_secret, findings[0].evidence)
        self.assertIn(mask_secret(raw_secret), findings[0].evidence)

    def test_format_html_escapes_content_and_renders_summary(self) -> None:
        sample = [
            Finding(
                check_id="HTML-001",
                title="Test <script>alert(1)</script>",
                severity=Severity.HIGH,
                mitre_id="T1548",
                description="Desc",
                evidence="ev",
                remediation="rem",
            )
        ]
        rendered = format_html(sample)
        self.assertIn("<!DOCTYPE html>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertNotIn("<script>alert(1)</script>", rendered)


if __name__ == "__main__":
    unittest.main()

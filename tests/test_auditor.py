"""Unit tests for Linux PrivEsc & Hardening Auditor."""

import json
import os
import tempfile
import unittest

from privesc_auditor.checks import run_all_checks
from privesc_auditor.checks.path_hijack import run_path_hijack_checks
from privesc_auditor.checks.permissions import inspect_file_permissions
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_json, format_markdown, format_terminal


class AuditorTests(unittest.TestCase):
    """Verify baseline audit checks and report formatters."""

    def test_run_all_checks_returns_system_info(self) -> None:
        findings = run_all_checks()
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "SYS-001")
        self.assertEqual(findings[0].mitre_id, "T1082")

    def test_formatters_include_finding_details(self) -> None:
        sample = [
            Finding(
                check_id="TEST-001",
                title="Sample Finding",
                severity=Severity.HIGH,
                mitre_id="T1548.001",
                description="Sample description.",
                evidence="/usr/bin/example",
                remediation="Remove SUID bit.",
            )
        ]

        terminal_out = format_terminal(sample)
        self.assertIn("TEST-001", terminal_out)
        self.assertIn("Sample Finding", terminal_out)

        markdown_out = format_markdown(sample)
        self.assertIn("## Severity Summary", markdown_out)
        self.assertIn("| HIGH | 1 |", markdown_out)

        parsed_json = json.loads(format_json(sample))
        self.assertEqual(parsed_json["total_findings"], 1)
        self.assertEqual(parsed_json["findings"][0]["severity"], "HIGH")

    def test_permissions_check_flags_world_writable_and_readable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "fake_shadow")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("root:*:19000:0:99999:7:::\n")
            os.chmod(target, 0o666)

            findings = inspect_file_permissions(
                path=target,
                check_id="PERM-TEST",
                mitre_id="T1003.008",
                flag_if_readable=True,
                description="Test description.",
                remediation="Test remediation.",
            )
            check_ids = {f.check_id for f in findings}
            self.assertIn("PERM-TEST-W", check_ids)
            self.assertIn("PERM-TEST-R", check_ids)

    def test_permissions_check_allows_read_only_when_read_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "fake_passwd")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("root:x:0:0:root:/root:/bin/bash\n")
            os.chmod(target, 0o444)

            findings = inspect_file_permissions(
                path=target,
                check_id="PERM-TEST",
                mitre_id="T1098",
                flag_if_readable=False,
                description="Test description.",
                remediation="Test remediation.",
            )
            self.assertEqual(findings, [])

    def test_path_hijack_flags_dot_and_writable_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            findings = run_path_hijack_checks(path_value=f".:{tmpdir}")
            check_ids = {f.check_id for f in findings}
            self.assertIn("PATH-001", check_ids)
            self.assertIn("PATH-002", check_ids)

    def test_path_hijack_ignores_read_only_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chmod(tmpdir, 0o555)
            try:
                findings = run_path_hijack_checks(path_value=tmpdir)
                self.assertEqual(findings, [])
            finally:
                os.chmod(tmpdir, 0o755)


if __name__ == "__main__":
    unittest.main()

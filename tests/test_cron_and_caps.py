"""Unit tests for shared utils, cron job auditing, and Linux capabilities parsing."""

import os
import sys
import tempfile
import unittest

from privesc_auditor.checks.capabilities import parse_getcap_output
from privesc_auditor.checks.cron_audit import audit_cron_text
from privesc_auditor.models import Severity
from privesc_auditor.utils import is_writable_by_non_root, run_command


class CronAndCapsTests(unittest.TestCase):
    """Verify utils, cron_audit, and capabilities checks safely."""

    def test_run_command_handles_valid_and_missing_commands(self) -> None:
        out = run_command([sys.executable, "--version"])
        self.assertIsNotNone(out)
        self.assertIn("Python", out)

        missing = run_command(["definitely_nonexistent_command_xyz_123"])
        self.assertIsNone(missing)

    def test_is_writable_by_non_root_with_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "script.sh")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(target, 0o666)
            self.assertTrue(is_writable_by_non_root(target))

            os.chmod(target, 0o444)
            if os.geteuid() != 0:
                self.assertFalse(is_writable_by_non_root(target))

    def test_audit_cron_text_flags_writable_script_and_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            script = os.path.join(tmpdir, "backup.sh")
            with open(script, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\necho ok\n")
            os.chmod(script, 0o777)

            sample_crontab = (
                "# comment line\n"
                "PATH=/usr/bin:/bin\n"
                f"* * * * * root {script}\n"
                "* * * * * root tar cf /tmp/backup.tar *\n"
            )
            findings = audit_cron_text(sample_crontab, source="/etc/crontab")
            by_id = {f.check_id: f for f in findings}
            self.assertIn("CRON-001", by_id)
            self.assertEqual(by_id["CRON-001"].severity, Severity.CRITICAL)
            self.assertIn("CRON-002", by_id)
            self.assertEqual(by_id["CRON-002"].severity, Severity.MEDIUM)

    def test_parse_getcap_output_flags_risky_and_info_capabilities(self) -> None:
        sample_output = (
            "/usr/bin/python3.11 cap_setuid=ep\n"
            "/usr/bin/ping = cap_net_raw+ep\n"
        )
        findings = parse_getcap_output(sample_output)
        by_id = {f.check_id: f for f in findings}
        self.assertIn("CAP-001", by_id)
        self.assertEqual(by_id["CAP-001"].severity, Severity.HIGH)
        self.assertIn("CAP-002", by_id)
        self.assertEqual(by_id["CAP-002"].severity, Severity.INFO)


if __name__ == "__main__":
    unittest.main()

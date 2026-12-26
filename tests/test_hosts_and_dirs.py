"""Unit tests for hosts_audit, writable_dirs, JSON severity_counts, and --summary-only."""

import contextlib
import io
import json
import os
import tempfile
import unittest

from privesc_auditor.checks.hosts_audit import audit_hosts_text
from privesc_auditor.checks.writable_dirs import check_writable_dirs
from privesc_auditor.cli import main
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_json


class HostsAndDirsTests(unittest.TestCase):
    """Verify /etc/hosts parsing, sticky-bit directory checks, and summary outputs."""

    def test_audit_hosts_text_flags_custom_entries(self) -> None:
        sample = "127.0.0.1 localhost\n10.10.10.5 internal.dev.local\n"
        findings = audit_hosts_text(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "HOST-001")
        self.assertIn("internal.dev.local", findings[0].evidence)

    def test_check_writable_dirs_requires_missing_sticky_bit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            unsafe_dir = os.path.join(tmpdir, "unsafe")
            sticky_dir = os.path.join(tmpdir, "sticky")
            os.mkdir(unsafe_dir)
            os.mkdir(sticky_dir)
            os.chmod(unsafe_dir, 0o777)
            os.chmod(sticky_dir, 0o1777)

            findings = check_writable_dirs(directories=(unsafe_dir, sticky_dir))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].check_id, "DIR-001")
            self.assertIn(unsafe_dir, findings[0].evidence)

    def test_format_json_includes_severity_counts(self) -> None:
        sample = [Finding("T-1", "Test", Severity.HIGH, "T1548", "d", "e", "r")]
        parsed = json.loads(format_json(sample))
        self.assertEqual(parsed["severity_counts"]["HIGH"], 1)
        self.assertEqual(parsed["severity_counts"]["CRITICAL"], 0)

    def test_cli_summary_only_prints_counts(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["--checks", "system_info", "--summary-only"])
        self.assertEqual(code, 0)
        self.assertIn("Audit Severity Summary", buf.getvalue())
        self.assertIn("INFO", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

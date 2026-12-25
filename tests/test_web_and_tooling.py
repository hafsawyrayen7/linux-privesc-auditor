"""Unit tests for web_configs and tooling_check modules."""

import os
import tempfile
import unittest

from privesc_auditor.checks.tooling_check import run_tooling_checks
from privesc_auditor.checks.web_configs import scan_web_configs
from privesc_auditor.models import Severity


class WebAndToolingTests(unittest.TestCase):
    """Verify web configuration scanning and compiler/transfer tool detection."""

    def test_scan_web_configs_flags_readable_config_and_writable_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "wp-config.php")
            script = os.path.join(tmpdir, "upload.php")
            with open(cfg, "w", encoding="utf-8") as handle:
                handle.write("<?php define('DB_PASSWORD', 'demo'); ?>\n")
            with open(script, "w", encoding="utf-8") as handle:
                handle.write("<?php echo 'ok'; ?>\n")
            os.chmod(script, 0o666)

            findings = scan_web_configs(web_roots=(tmpdir,))
            by_id = {f.check_id: f for f in findings}
            self.assertIn("WEB-001", by_id)
            self.assertEqual(by_id["WEB-001"].severity, Severity.MEDIUM)
            self.assertIn("WEB-002", by_id)
            self.assertEqual(by_id["WEB-002"].severity, Severity.HIGH)

    def test_run_tooling_checks_detects_python3_when_available(self) -> None:
        findings = run_tooling_checks(compilers=(), transfer_tools=("python3",))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "TOOL-001")
        self.assertIn("python3", findings[0].evidence)


if __name__ == "__main__":
    unittest.main()

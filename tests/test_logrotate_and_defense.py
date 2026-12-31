"""Unit tests for logrotate_audit and defense_status checks."""

import os
import tempfile
import unittest

from privesc_auditor.checks.defense_status import run_defense_status_checks
from privesc_auditor.checks.logrotate_audit import run_logrotate_checks
from privesc_auditor.models import Severity


class LogrotateAndDefenseTests(unittest.TestCase):
    """Verify logrotate config/directory checks and AppArmor/SELinux reporting."""

    def test_logrotate_checks_flag_writable_config_and_log_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = os.path.join(tmpdir, "app_logs")
            os.mkdir(log_dir)
            os.chmod(log_dir, 0o777)

            conf_dir = os.path.join(tmpdir, "logrotate.d")
            os.mkdir(conf_dir)
            cfg = os.path.join(conf_dir, "webapp")
            with open(cfg, "w", encoding="utf-8") as handle:
                handle.write(f"{log_dir}/*.log {{\n    daily\n}}\n")
            os.chmod(cfg, 0o666)

            findings = run_logrotate_checks(conf_path=os.path.join(tmpdir, "missing"), conf_dir=conf_dir)
            by_id = {f.check_id: f for f in findings}
            self.assertIn("LOG-001", by_id)
            self.assertEqual(by_id["LOG-001"].severity, Severity.CRITICAL)
            self.assertIn("LOG-002", by_id)
            self.assertEqual(by_id["LOG-002"].severity, Severity.HIGH)

    def test_defense_status_parses_apparmor_and_selinux_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            aa = os.path.join(tmpdir, "profiles")
            se = os.path.join(tmpdir, "enforce")
            with open(aa, "w", encoding="utf-8") as handle:
                handle.write("/usr/bin/man (enforce)\n/usr/sbin/cupsd (complain)\n")
            with open(se, "w", encoding="utf-8") as handle:
                handle.write("1\n")

            findings = run_defense_status_checks(apparmor_profiles=aa, selinux_enforce=se)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].check_id, "DEF-001")
            self.assertIn("AppArmor=enabled (2 profiles)", findings[0].evidence)
            self.assertIn("SELinux=enforcing", findings[0].evidence)


if __name__ == "__main__":
    unittest.main()

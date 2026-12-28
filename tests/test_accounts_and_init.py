"""Unit tests for init_scripts, account_audit, and screen_polkit checks."""

import os
import tempfile
import unittest

from privesc_auditor.checks.account_audit import audit_passwd_text
from privesc_auditor.checks.init_scripts import run_init_script_checks
from privesc_auditor.checks.screen_polkit import run_polkit_checks
from privesc_auditor.models import Severity


class AccountsAndInitTests(unittest.TestCase):
    """Verify boot scripts, /etc/passwd account checks, and Polkit directory checks."""

    def test_init_script_checks_flag_writable_rc_local_and_init_d(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rc_local = os.path.join(tmpdir, "rc.local")
            init_d = os.path.join(tmpdir, "init.d")
            os.mkdir(init_d)
            svc = os.path.join(init_d, "custom_svc")

            for path in (rc_local, svc):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("#!/bin/sh\n")
                os.chmod(path, 0o777)

            findings = run_init_script_checks(rc_local_path=rc_local, init_d_dir=init_d)
            self.assertEqual([f.check_id for f in findings], ["INIT-001", "INIT-002"])
            self.assertTrue(all(f.severity == Severity.CRITICAL for f in findings))

    def test_audit_passwd_text_flags_non_shadowed_pw_and_extra_uid_zero(self) -> None:
        sample = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "toor::0:0:backdoor:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        )
        findings = audit_passwd_text(sample)
        by_id = {f.check_id: f for f in findings}
        self.assertIn("ACCT-001", by_id)
        self.assertEqual(by_id["ACCT-001"].severity, Severity.CRITICAL)
        self.assertIn("ACCT-002", by_id)
        self.assertEqual(by_id["ACCT-002"].severity, Severity.HIGH)

    def test_polkit_checks_flag_suid_pkexec_and_writable_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_pkexec = os.path.join(tmpdir, "pkexec")
            with open(fake_pkexec, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(fake_pkexec, 0o4755)

            polkit_dir = os.path.join(tmpdir, "rules.d")
            os.mkdir(polkit_dir)
            os.chmod(polkit_dir, 0o777)

            findings = run_polkit_checks(pkexec_path=fake_pkexec, polkit_dirs=(polkit_dir,))
            self.assertEqual([f.check_id for f in findings], ["POLK-001", "POLK-002"])


if __name__ == "__main__":
    unittest.main()

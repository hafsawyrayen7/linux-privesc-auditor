"""Unit tests for pam_nss_audit, process_audit, and os_release checks."""

import os
import tempfile
import unittest

from privesc_auditor.checks.os_release import parse_os_release
from privesc_auditor.checks.pam_nss_audit import run_pam_nss_checks
from privesc_auditor.checks.process_audit import run_process_checks
from privesc_auditor.models import Severity


class PamProcOsTests(unittest.TestCase):
    """Verify PAM/NSS permissions, root process binary checks, and os-release parsing."""

    def test_pam_nss_checks_flag_writable_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            nss = os.path.join(tmpdir, "nsswitch.conf")
            with open(nss, "w", encoding="utf-8") as handle:
                handle.write("passwd: files\n")
            os.chmod(nss, 0o666)

            findings = run_pam_nss_checks(pam_dir=os.path.join(tmpdir, "missing"), nsswitch_path=nss)
            self.assertEqual([f.check_id for f in findings], ["PAM-001"])
            self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_process_checks_flag_root_process_with_writable_exe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proc_pid = os.path.join(tmpdir, "1234")
            os.mkdir(proc_pid)

            fake_exe = os.path.join(tmpdir, "root_daemon")
            with open(fake_exe, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(fake_exe, 0o777)

            os.symlink(fake_exe, os.path.join(proc_pid, "exe"))
            with open(os.path.join(proc_pid, "status"), "w", encoding="utf-8") as handle:
                handle.write("Name:\troot_daemon\nUid:\t0\t0\t0\t0\n")

            findings = run_process_checks(proc_root=tmpdir)
            self.assertEqual([f.check_id for f in findings], ["PROC-001"])
            self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_parse_os_release_extracts_distro_and_version(self) -> None:
        sample = 'NAME="Ubuntu"\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
        findings = parse_os_release(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "OS-001")
        self.assertIn("Ubuntu 22.04.3 LTS", findings[0].title)


if __name__ == "__main__":
    unittest.main()

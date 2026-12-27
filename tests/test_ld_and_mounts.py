"""Unit tests for ld_preload_audit and mount_audit checks."""

import os
import tempfile
import unittest

from privesc_auditor.checks.ld_preload_audit import audit_ld_preload, audit_ld_so_conf
from privesc_auditor.checks.mount_audit import audit_fstab_text, audit_proc_mounts_text
from privesc_auditor.models import Severity


class LdAndMountsTests(unittest.TestCase):
    """Verify dynamic linker hijacking and mount/fstab security checks."""

    def test_audit_ld_preload_and_conf_flags_writable_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            preload = os.path.join(tmpdir, "ld.so.preload")
            with open(preload, "w", encoding="utf-8") as handle:
                handle.write("/tmp/evil.so\n")
            os.chmod(preload, 0o666)

            preload_findings = audit_ld_preload(preload_path=preload)
            self.assertEqual([f.check_id for f in preload_findings], ["LD-001"])
            self.assertEqual(preload_findings[0].severity, Severity.CRITICAL)

            lib_dir = os.path.join(tmpdir, "custom_libs")
            os.mkdir(lib_dir)
            os.chmod(lib_dir, 0o777)

            conf = os.path.join(tmpdir, "ld.so.conf")
            with open(conf, "w", encoding="utf-8") as handle:
                handle.write(f"{lib_dir}\n")
            os.chmod(conf, 0o644)

            conf_findings = audit_ld_so_conf(conf_path=conf, conf_dir=os.path.join(tmpdir, "missing"))
            self.assertIn("LD-004", [f.check_id for f in conf_findings])

    def test_mount_and_fstab_checks_flag_missing_noexec_and_passwords(self) -> None:
        mounts_sample = "tmpfs /tmp tmpfs rw,relatime 0 0\n"
        mount_findings = audit_proc_mounts_text(mounts_sample)
        self.assertEqual([f.check_id for f in mount_findings], ["MNT-001"])
        self.assertIn("nosuid/noexec", mount_findings[0].title)

        fstab_sample = "//fileserver/share /mnt/share cifs username=bob,password=Secret123 0 0\n"
        fstab_findings = audit_fstab_text(fstab_sample)
        self.assertEqual([f.check_id for f in fstab_findings], ["MNT-002"])
        self.assertNotIn("Secret123", fstab_findings[0].evidence)


if __name__ == "__main__":
    unittest.main()

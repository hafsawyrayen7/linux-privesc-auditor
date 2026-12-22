"""Unit tests for systemd_audit and container_nfs checks."""

import os
import tempfile
import unittest

from privesc_auditor.checks.container_nfs import audit_exports_text, check_privileged_groups
from privesc_auditor.checks.systemd_audit import audit_service_file
from privesc_auditor.models import Severity


class SystemdNfsTests(unittest.TestCase):
    """Verify systemd service file, privileged group, and NFS export checks."""

    def test_audit_service_file_flags_writable_unit_and_execstart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            script = os.path.join(tmpdir, "backup.sh")
            with open(script, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\necho hi\n")
            os.chmod(script, 0o777)

            unit = os.path.join(tmpdir, "backup.service")
            with open(unit, "w", encoding="utf-8") as handle:
                handle.write(f"[Service]\nExecStart={script}\n")
            os.chmod(unit, 0o666)

            findings = audit_service_file(unit)
            by_id = {f.check_id: f for f in findings}
            self.assertIn("SYS-SVC-001", by_id)
            self.assertIn("SYS-SVC-002", by_id)
            self.assertEqual(by_id["SYS-SVC-001"].severity, Severity.CRITICAL)
            self.assertEqual(by_id["SYS-SVC-002"].severity, Severity.CRITICAL)

    def test_check_privileged_groups_flags_docker_and_lxd(self) -> None:
        findings = check_privileged_groups(["jin", "docker", "lxd"])
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.check_id == "GRP-001" for f in findings))
        self.assertTrue(all(f.severity == Severity.HIGH for f in findings))

    def test_audit_exports_text_flags_no_root_squash(self) -> None:
        sample = "# NFS exports\n/srv/share *(rw,sync,no_root_squash)\n"
        findings = audit_exports_text(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "NFS-001")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()

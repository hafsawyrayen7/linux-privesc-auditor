"""Unit tests for profile_audit, scheduled_dirs, Finding.tags, and deduplication."""

import os
import tempfile
import unittest

from privesc_auditor.checks.profile_audit import run_profile_checks
from privesc_auditor.checks.scheduled_dirs import run_scheduled_dir_checks
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import deduplicate_findings


class ProfilesAndSchedTests(unittest.TestCase):
    """Verify shell profile checks, periodic cron dirs, tags, and deduplication."""

    def test_profile_checks_flag_writable_profile_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            prof_dir = os.path.join(tmpdir, "profile.d")
            os.mkdir(prof_dir)
            script = os.path.join(prof_dir, "custom.sh")
            with open(script, "w", encoding="utf-8") as handle:
                handle.write("export FOO=bar\n")
            os.chmod(script, 0o666)

            findings = run_profile_checks(profile_files=(), profile_dir=prof_dir)
            self.assertEqual([f.check_id for f in findings], ["PROF-001"])
            self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_scheduled_dir_checks_flag_writable_cron_daily_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            daily = os.path.join(tmpdir, "cron.daily")
            os.mkdir(daily)
            job = os.path.join(daily, "cleanup")
            with open(job, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(job, 0o777)

            findings = run_scheduled_dir_checks(directories=(daily,))
            self.assertEqual([f.check_id for f in findings], ["SCHED-001"])
            self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_deduplicate_findings_and_tags_field(self) -> None:
        f1 = Finding("X-1", "Dup", Severity.LOW, "T1082", "d", "same", "r", tags=("linux",))
        f2 = Finding("X-1", "Dup", Severity.LOW, "T1082", "d", "same", "r", tags=("linux",))
        f3 = Finding("X-1", "Diff", Severity.LOW, "T1082", "d", "other", "r")

        deduped = deduplicate_findings([f1, f2, f3])
        self.assertEqual(len(deduped), 2)
        self.assertEqual(f1.to_dict()["tags"], ["linux"])


if __name__ == "__main__":
    unittest.main()

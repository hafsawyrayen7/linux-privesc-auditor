"""Unit tests for --exclude-checks CLI filtering."""

import contextlib
import io
import unittest

from privesc_auditor.cli import main


class ExcludeChecksTests(unittest.TestCase):
    """Verify --exclude-checks skips specified modules and rejects unknown ones."""

    def test_exclude_checks_skips_selected_module(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["--checks", "system_info,os_release", "--exclude-checks", "os_release"])
        self.assertEqual(code, 0)
        self.assertIn("SYS-001", buf.getvalue())
        self.assertNotIn("OS-001", buf.getvalue())

    def test_exclude_checks_rejects_unknown_name(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--exclude-checks", "does_not_exist"])
        self.assertEqual(code, 2)
        self.assertIn("Unknown check(s)", err.getvalue())


if __name__ == "__main__":
    unittest.main()

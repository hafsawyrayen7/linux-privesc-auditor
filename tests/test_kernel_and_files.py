"""Unit tests for kernel_hardening, interesting_files, and CLI --list-checks."""

import contextlib
import io
import os
import tempfile
import unittest

from privesc_auditor.checks.interesting_files import check_shell_history, scan_interesting_files
from privesc_auditor.checks.kernel_hardening import run_kernel_hardening_checks
from privesc_auditor.cli import main


class KernelAndFilesTests(unittest.TestCase):
    """Verify kernel sysctl hardening, file hunting, and --list-checks CLI flag."""

    def test_kernel_hardening_flags_insecure_sysctl_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sysctl_dir = os.path.join(tmpdir, "sys", "kernel", "yama")
            os.makedirs(sysctl_dir, exist_ok=True)

            files = {
                os.path.join(tmpdir, "sys", "kernel", "randomize_va_space"): "0\n",
                os.path.join(tmpdir, "sys", "kernel", "dmesg_restrict"): "0\n",
                os.path.join(tmpdir, "sys", "kernel", "yama", "ptrace_scope"): "0\n",
            }
            for path, content in files.items():
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(content)

            findings = run_kernel_hardening_checks(proc_root=tmpdir)
            self.assertEqual([f.check_id for f in findings], ["KERN-001", "KERN-002", "KERN-003"])

    def test_interesting_files_finds_backups_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            backup = os.path.join(tmpdir, "db.bak")
            history = os.path.join(tmpdir, ".bash_history")
            normal = os.path.join(tmpdir, "notes.txt")

            for path, text in ((backup, "dump"), (history, "ls\n"), (normal, "hi")):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)

            file_findings = scan_interesting_files(directories=(tmpdir,))
            self.assertEqual(len(file_findings), 1)
            self.assertEqual(file_findings[0].check_id, "FILE-002")

            hist_findings = check_shell_history(history_paths=(history,))
            self.assertEqual(len(hist_findings), 1)
            self.assertEqual(hist_findings[0].check_id, "FILE-001")

    def test_cli_list_checks_exits_zero_and_prints_modules(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["--list-checks"])
        self.assertEqual(code, 0)
        self.assertIn("kernel_hardening", buf.getvalue())
        self.assertIn("interesting_files", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

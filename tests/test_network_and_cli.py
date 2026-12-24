"""Unit tests for network_services, --checks filtering, and --fail-on-high."""

import contextlib
import io
import unittest

from privesc_auditor.checks.network_services import parse_proc_net_tcp
from privesc_auditor.cli import main
from privesc_auditor.models import Severity


class NetworkAndCliTests(unittest.TestCase):
    """Verify /proc/net/tcp parsing and selective CLI check execution."""

    def test_parse_proc_net_tcp_identifies_localhost_services(self) -> None:
        sample_proc_net = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 12345\n"
            "   1: 0100007F:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000   1000       0 12346\n"
            "   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000   0          0 12347\n"
        )
        findings = parse_proc_net_tcp(sample_proc_net)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].check_id, "NET-001")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("127.0.0.1:3306", findings[0].evidence)
        self.assertEqual(findings[1].check_id, "NET-002")
        self.assertIn("127.0.0.1:8888", findings[1].evidence)

    def test_cli_checks_option_runs_subset_and_rejects_unknown(self) -> None:
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            code = main(["--checks", "system_info"])
        self.assertEqual(code, 0)
        self.assertIn("SYS-001", stdout_buf.getvalue())

        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            bad_code = main(["--checks", "nonexistent_check"])
        self.assertEqual(bad_code, 2)
        self.assertIn("Unknown check(s)", stderr_buf.getvalue())

    def test_cli_fail_on_high_returns_zero_for_info_only_check(self) -> None:
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            code = main(["--checks", "system_info", "--fail-on-high"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()

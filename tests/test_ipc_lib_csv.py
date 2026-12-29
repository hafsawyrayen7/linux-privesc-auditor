"""Unit tests for ipc_sockets, lib_hijack, and CSV report formatting."""

import csv
import io
import os
import tempfile
import unittest

from privesc_auditor.checks.ipc_sockets import scan_ipc_sockets
from privesc_auditor.checks.lib_hijack import check_python_lib_paths
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_csv


class IpcLibCsvTests(unittest.TestCase):
    """Verify socket scanning, writable Python lib paths, and CSV output."""

    def test_scan_ipc_sockets_handles_empty_or_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            regular = os.path.join(tmpdir, "not_a_socket.txt")
            with open(regular, "w", encoding="utf-8") as handle:
                handle.write("ok\n")
            self.assertEqual(scan_ipc_sockets(directories=(tmpdir,)), [])

    def test_check_python_lib_paths_flags_writable_non_home_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chmod(tmpdir, 0o777)
            findings = check_python_lib_paths(paths=[tmpdir])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].check_id, "LIB-001")
            self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_format_csv_renders_header_and_sorted_rows(self) -> None:
        sample = [
            Finding("I-1", "Info", Severity.INFO, "T1082", "d", "e1", "r1"),
            Finding("C-1", "Crit", Severity.CRITICAL, "T1548", "d", "e2", "r2"),
        ]
        rendered = format_csv(sample)
        rows = list(csv.reader(io.StringIO(rendered)))
        self.assertEqual(rows[0], ["check_id", "severity", "mitre_id", "title", "evidence", "remediation"])
        self.assertEqual(rows[1][0], "C-1")
        self.assertEqual(rows[2][0], "I-1")


if __name__ == "__main__":
    unittest.main()

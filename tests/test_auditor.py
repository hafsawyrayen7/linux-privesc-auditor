"""Unit tests for Linux PrivEsc & Hardening Auditor."""

import json
import unittest

from privesc_auditor.checks import run_all_checks
from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_json, format_markdown, format_terminal


class AuditorTests(unittest.TestCase):
    """Verify baseline audit checks and report formatters."""

    def test_run_all_checks_returns_system_info(self) -> None:
        findings = run_all_checks()
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "SYS-001")
        self.assertEqual(findings[0].mitre_id, "T1082")

    def test_formatters_include_finding_details(self) -> None:
        sample = [
            Finding(
                check_id="TEST-001",
                title="Sample Finding",
                severity=Severity.HIGH,
                mitre_id="T1548.001",
                description="Sample description.",
                evidence="/usr/bin/example",
                remediation="Remove SUID bit.",
            )
        ]

        terminal_out = format_terminal(sample)
        self.assertIn("TEST-001", terminal_out)
        self.assertIn("Sample Finding", terminal_out)

        markdown_out = format_markdown(sample)
        self.assertIn("## Severity Summary", markdown_out)
        self.assertIn("| HIGH | 1 |", markdown_out)

        parsed_json = json.loads(format_json(sample))
        self.assertEqual(parsed_json["total_findings"], 1)
        self.assertEqual(parsed_json["findings"][0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()

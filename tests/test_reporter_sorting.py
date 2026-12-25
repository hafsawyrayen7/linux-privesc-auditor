"""Unit tests for severity-based sorting in report formatters."""

import unittest

from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_markdown, format_terminal, sort_findings_by_severity


class ReporterSortingTests(unittest.TestCase):
    """Verify findings are ordered from CRITICAL down to INFO."""

    def test_sort_findings_orders_critical_before_high_before_info(self) -> None:
        unsorted = [
            Finding("I-1", "Info finding", Severity.INFO, "T1082", "d", "e", "r"),
            Finding("H-1", "High finding", Severity.HIGH, "T1548", "d", "e", "r"),
            Finding("C-1", "Crit finding", Severity.CRITICAL, "T1098", "d", "e", "r"),
        ]
        ordered = sort_findings_by_severity(unsorted)
        self.assertEqual([f.check_id for f in ordered], ["C-1", "H-1", "I-1"])

        terminal_out = format_terminal(unsorted)
        self.assertLess(terminal_out.index("C-1"), terminal_out.index("H-1"))
        self.assertLess(terminal_out.index("H-1"), terminal_out.index("I-1"))

        md_out = format_markdown(unsorted)
        self.assertLess(md_out.index("C-1"), md_out.index("H-1"))


if __name__ == "__main__":
    unittest.main()

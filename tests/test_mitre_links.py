"""Unit tests for Finding.mitre_url and MITRE ATT&CK links in reports."""

import unittest

from privesc_auditor.models import Finding, Severity
from privesc_auditor.reporter import format_html, format_markdown


class MitreLinksTests(unittest.TestCase):
    """Verify MITRE ATT&CK URL generation and report hyperlink rendering."""

    def test_mitre_url_handles_base_and_subtechnique_ids(self) -> None:
        base = Finding("A", "Base", Severity.INFO, "T1082", "d", "e", "r")
        sub = Finding("B", "Sub", Severity.HIGH, "T1548.001", "d", "e", "r")

        self.assertEqual(base.mitre_url, "https://attack.mitre.org/techniques/T1082/")
        self.assertEqual(sub.mitre_url, "https://attack.mitre.org/techniques/T1548/001/")
        self.assertEqual(sub.to_dict()["mitre_url"], "https://attack.mitre.org/techniques/T1548/001/")

    def test_markdown_and_html_include_mitre_links(self) -> None:
        sample = [Finding("B", "Sub", Severity.HIGH, "T1548.001", "d", "e", "r")]
        md = format_markdown(sample)
        html_out = format_html(sample)

        self.assertIn("[`T1548.001`](https://attack.mitre.org/techniques/T1548/001/)", md)
        self.assertIn("href='https://attack.mitre.org/techniques/T1548/001/'", html_out)


if __name__ == "__main__":
    unittest.main()

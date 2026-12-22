from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from nessus_core.enums import Severity
from nessus_scan_parser import NessusXMLParser, parse_scan
from nessus_scan_report.nessus_report import write_report
from nessus_scan_report.remediation import remediation_view


class RemediationTest(TestCase):
    def render(self, hosts):
        xml = f"<NessusClientData_v2><Report>{hosts}</Report></NessusClientData_v2>"
        scan = NessusXMLParser().parse(xml.encode())
        with TemporaryDirectory() as directory:
            output = Path(directory) / "example.html"
            write_report(scan, output)
            return remediation_view(scan), output.read_text(encoding="utf-8")

    def test_group_across_plugins_preserving_duplicates_and_source_text(self):
        item = '<ReportItem severity="1" pluginID="42"><solution>A   &lt;B&gt;</solution></ReportItem>'
        view, html = self.render(f"""
            <ReportHost name="same">{item}{item}</ReportHost>
            <ReportHost name="same">
              <ReportItem severity="3" pluginID="15"><solution>A
                &lt;B&gt;</solution></ReportItem>
              <ReportItem severity="4"><solution>Other</solution></ReportItem>
              <ReportItem severity="3"><solution>Separate</solution></ReportItem>
              <ReportItem severity="0"><solution>Info only</solution></ReportItem>
              <ReportItem><solution>Unknown only</solution></ReportItem>
            </ReportHost>""")
        highest, combined, single = view["actions"]
        self.assertEqual(highest.max_level, Severity.CRITICAL)
        self.assertEqual(combined.asset_count, 2)
        self.assertEqual(combined.max_level, Severity.HIGH)
        self.assertEqual(len(combined.occurrences), 3)
        self.assertEqual(single.asset_count, 1)
        self.assertIsNone(view["missing"])
        detail = html.split('id="remediation-2"')[1].split('id="remediation-3"')[0]
        self.assertIn('A   &lt;B&gt;', detail)
        self.assertEqual(detail.count('href="#asset-1-plugin-42"'), 2)
        self.assertIn('href="#asset-2-plugin-15"', detail)
        self.assertIn('href="#plugin-15"', detail)
        self.assertNotIn('#remediation-missing', html)

    def test_no_guidance_is_not_an_action(self):
        view, html = self.render("""<ReportHost name="host">
          <ReportItem severity="3"><solution> n/A </solution></ReportItem>
          <ReportItem severity="2"/>
          <ReportItem severity="0"/>
        </ReportHost>""")
        self.assertEqual(view["actions"], [])
        self.assertEqual(view["missing_count"], 2)
        self.assertIn('href="#remediation-missing"', html)
        self.assertIn('id="remediation-missing"', html)
        self.assertIn('No solutions provided', html)

    def test_empty_report(self):
        view, html = self.render("")
        self.assertEqual(view["actions"], [])
        self.assertIsNone(view["missing"])
        self.assertIn('No Low–Critical findings.', html)

    def test_sample_totals(self):
        path = Path(__file__).resolve().parents[1] / "input_samples/example_v2.nessus"
        view = remediation_view(parse_scan(path))
        self.assertEqual(len(view["actions"]), 12)
        self.assertEqual(sum(len(group.occurrences) for group in view["actions"]), 14)
        self.assertEqual(view["missing_count"], 36)

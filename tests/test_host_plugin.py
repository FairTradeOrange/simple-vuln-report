from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from nessus_scan_report.nessus_report import parse_scan, write_report


class HostPluginReportTest(TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "scan.nessus"
            source.write_text("""<NessusClientData_v2><Report name="test">
              <ReportHost name="same-name">
                <ReportItem pluginID="42" port="80" protocol="tcp">
                  <plugin_output>  first
  &lt;script&gt; &amp; text</plugin_output>
                </ReportItem>
                <ReportItem pluginID="42" port="443" protocol="tcp">
                  <plugin_output>second</plugin_output>
                </ReportItem>
                <ReportItem pluginID="7"><plugin_output>other plugin</plugin_output></ReportItem>
                <ReportItem pluginID="0" pluginName="missing ID"/>
              </ReportHost>
              <ReportHost name="same-name">
                <ReportItem pluginID="42" port="0">
                  <description>Second host only</description>
                  <plugin_output>other host</plugin_output>
                </ReportItem>
              </ReportHost>
            </Report></NessusClientData_v2>""", encoding="utf-8")
            output = source.with_suffix(".html")
            write_report(parse_scan(source), output)
            cls.html = output.read_text(encoding="utf-8")

    def pane(self, pane_id):
        marker = f'<section class="pane" id="{pane_id}"'
        self.assertEqual(self.html.count(marker), 1)
        return self.html.split(marker)[1].split('<section class="pane"')[0]

    def test_links_from_both_views(self):
        for origin in ("asset-1", "plugin-42"):
            self.assertIn('href="#asset-1-plugin-42"', self.pane(origin))
        detail = self.pane("asset-1-plugin-42")
        self.assertIn('href="#asset-1"', detail)
        self.assertIn('href="#plugin-42"', detail)

    def test_host_and_plugin_isolation(self):
        detail = self.pane("asset-1-plugin-42")
        self.assertEqual(detail.count("<article "), 2)
        self.assertIn("80/tcp", detail)
        self.assertIn("443/tcp", detail)
        self.assertIn("  first\n  &lt;script&gt; &amp; text", detail)
        self.assertIn("second", detail)
        self.assertNotIn("other plugin", detail)
        self.assertNotIn("other host", detail)
        self.assertNotIn("Second host only", detail)
        self.assertIn("other host", self.pane("asset-2-plugin-42"))
        self.assertIn("Second host only", self.pane("asset-2-plugin-42"))
        self.assertNotIn("other host", self.pane("plugin-42"))

    def test_missing_id_and_output(self):
        detail = self.pane("asset-1-plugin-unidentified")
        self.assertIn("missing ID", detail)
        self.assertIn("No plugin output", detail)
        self.assertIn('href="#plugin-unidentified"', detail)

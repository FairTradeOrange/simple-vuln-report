"""Offline CSV integration checks. Run with uv run --locked --with playwright python tests/check_table_export.py."""

import csv
from io import StringIO
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from unittest import TestCase, main

from playwright.sync_api import sync_playwright

from nessus_scan_parser import NessusXMLParser
from nessus_scan_report.nessus_report import write_report


SAMPLE = b"""<NessusClientData_v2><Report name="CSV">
  <ReportHost name="alpha">
    <ReportItem severity="3" pluginName="nginx" pluginID="42" port="443" protocol="tcp">
      <solution>Check &quot;A;B&quot;, first.
Second line: Gr&#252;&#223;e.</solution>
      <vpr_score>0</vpr_score>
      <cvss3_base_score>7.5</cvss3_base_score>
      <plugin_output>private-output</plugin_output>
    </ReportItem>
    <ReportItem severity="1" pluginName="Other" pluginID="12" port="0"/>
  </ReportHost>
  <ReportHost name="=1+1">
    <ReportItem severity="0" pluginName="Inventory" pluginID="91"/>
  </ReportHost>
</Report></NessusClientData_v2>"""


class TableExportTest(TestCase):
    @classmethod
    def setUpClass(cls):
        engine = sync_playwright().start()
        cls.addClassCleanup(engine.stop)
        cls.browser = engine.chromium.launch(executable_path=which("chromium"))
        cls.addClassCleanup(cls.browser.close)
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            write_report(NessusXMLParser().parse(SAMPLE), output)
            cls.html = output.read_text(encoding="utf-8")

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(3000)
        self.page.set_content(self.html)
        # Keep test data out of the system clipboard.
        self.page.evaluate("""Object.defineProperty(navigator, 'clipboard', {
            configurable: true, value: {writeText: async text => { window.copied = text; }}
        })""")

    def go(self, pane):
        self.page.evaluate("id => {location.hash = id}", pane)
        self.page.locator(f"#{pane} .csv-controls").wait_for()

    def copy(self, delimiter=";"):
        self.page.evaluate("window.copied = null")
        self.page.get_by_role("button", name="Copy CSV").click()
        text = self.page.evaluate("window.copied")
        self.assertNotIn("private-output", text)
        return list(csv.reader(StringIO(text), delimiter=delimiter, strict=True))

    def test_tables_and_details_columns(self):
        for pane, count in (("overview", 2), ("assets", 2), ("technologies", 1),
                            ("vulnerabilities", 3), ("asset-1", 2), ("plugin-42", 1),
                            ("remediation", 1), ("remediation-1", 1), ("remediation-missing", 1)):
            with self.subTest(pane=pane):
                self.go(pane)
                header, *rows = self.copy()
                self.assertEqual(len(rows), count)
                self.assertNotIn("Host findings", header)
                self.assertTrue(all(len(row) == len(header) for row in rows))
                if pane == "plugin-42":
                    self.assertEqual(rows[0], ["alpha", "High", "443/tcp", "CVSS 3.x · 7.5 | VPR · 0.0"])
                if pane == "assets":
                    self.assertEqual(rows[1][0], "'=1+1")

    def test_technology_filters_and_evidence_link(self):
        self.go("technologies")
        pane = self.page.locator("#technologies")
        pane.locator("[data-select]").first.select_option(label="Web server")
        pane.locator("[data-select]").last.select_option(label="Plugin metadata")
        pane.locator("[data-search]").fill("alpha")
        self.assertEqual(self.copy()[1][0], "nginx")
        pane.locator('a[href="#technology-nginx"]').click()
        self.page.locator("#technology-nginx .csv-controls").wait_for()
        self.assertIn("Plugin metadata", self.copy()[1])
        self.page.locator('#technology-nginx a[href="#asset-1-plugin-42"]').click()
        self.page.locator("#asset-1-plugin-42 article").wait_for()

    def test_filters_and_empty_results(self):
        self.go("vulnerabilities")
        search = self.page.locator("#vulnerabilities [data-search]")
        search.fill("nginx")
        self.assertEqual(self.copy()[1:], [["nginx | #42", "High", "1", "1"]])
        self.page.locator("#vulnerabilities [data-select]").select_option(label="Low")
        self.assertTrue(self.page.locator("#vulnerabilities [data-copy]").is_disabled())
        self.assertTrue(self.page.locator("#vulnerabilities [data-download]").is_disabled())
        search.fill("")
        self.assertEqual(self.copy()[1:], [["Other | #12", "Low", "1", "1"]])

    def test_dom_order_and_formula_prefixes(self):
        self.go("assets")
        self.page.evaluate("""() => {
            const body = document.querySelector('#assets tbody');
            body.prepend(body.querySelectorAll('tr[data-row]')[1]);
        }""")
        self.assertEqual([row[0] for row in self.copy()[1:]], ["'=1+1", "alpha"])
        for value in ("+1", "-1", "@test", "＝1", "\u200b=1", "  =1"):
            with self.subTest(value=value):
                self.page.locator("#assets tbody a").first.evaluate(
                    "(element, value) => {element.textContent = value}", value
                )
                self.assertEqual(self.copy()[1][0], "'" + value.strip())

    def test_download_matches_copy(self):
        self.go("remediation")
        self.page.locator("#remediation .csv-controls select").select_option(",")
        rows = self.copy(",")
        self.assertEqual(rows[1][0], 'Check "A;B", first.\nSecond line: Grüße.')
        with self.page.expect_download() as download:
            self.page.get_by_role("button", name="Download CSV").click()
        self.assertEqual(download.value.suggested_filename, "nessus-remediation.csv")
        content = download.value.path().read_bytes()
        self.assertTrue(content.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(content.decode("utf-8-sig"), self.page.evaluate("window.copied"))

    def test_clipboard_denied(self):
        self.go("assets")
        self.page.evaluate("() => { navigator.clipboard.writeText = () => Promise.reject(new Error()); }")
        self.page.get_by_role("button", name="Copy CSV").click()
        preview = self.page.locator("dialog textarea")
        self.assertIn("alpha", preview.input_value())
        self.page.keyboard.press("Escape")
        self.page.wait_for_function("document.querySelector('dialog textarea').value === ''")


if __name__ == "__main__":
    main()

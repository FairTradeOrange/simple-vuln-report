"""Offline CSV integration checks. Run with uv run --locked --with playwright python tests/check_table_export.py."""

import csv
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase, main

from playwright.sync_api import sync_playwright

from nessus_scan_parser import NessusXMLParser
from nessus_scan_report.nessus_report import write_report
from nessus_storage import SQLiteScanRepository
from nessus_storage.library import publish_library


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
        self.load_report(self.html)

    def load_report(self, html):
        self.page.goto("about:blank")
        self.page.set_content(html)
        self.mock_clipboard()

    def mock_clipboard(self):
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

    def test_offline_library(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            archive = SQLiteScanRepository(root / "archive.sqlite")
            archive.save(NessusXMLParser().parse(SAMPLE))
            archive.save(NessusXMLParser().parse(SAMPLE.replace(b'CSV', b'Info only')
                                                .replace(b'severity="3"', b'severity="0"')
                                                .replace(b'severity="1"', b'severity="0"')))
            output = root / "library"
            publish_library(archive, output)
            # Chromium handles direct downloads outside Playwright's route interception.
            handler = partial(SimpleHTTPRequestHandler, directory=output)
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            self.addCleanup(server.server_close)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            base = f"http://127.0.0.1:{server.server_port}/"
            self.page.goto(base + "index.html")
            self.mock_clipboard()
            for width in (1440, 1001, 768, 375):
                self.page.set_viewport_size({"width": width, "height": 800})
                self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
                self.assertTrue(self.page.locator(".table-wrap").evaluate("el => el.scrollWidth <= el.clientWidth"))
            severity = self.page.locator("[data-select]")
            severity.select_option("none")
            self.assertEqual(self.copy()[1][3:], ["0"] * 5)
            severity.select_option(label="High")
            header, row = self.copy()
            self.assertNotIn("Report", header)
            self.assertEqual(row[2:], ["2", "2", "0", "1", "0", "1"])
            self.page.locator("[data-search]").fill("Info only")
            self.assertTrue(self.page.locator("[data-copy]").is_disabled())
            self.page.get_by_role("button", name="Reset").click()
            self.page.locator("[data-search]").fill("#1")
            with self.page.expect_download() as downloaded:
                self.page.locator("a[download]:visible").click()
            self.assertEqual(downloaded.value.path().read_bytes(), (output / "reports/scan-1.html").read_bytes())
            self.page.locator(".table-link:visible").click()
            self.page.wait_for_url(base + "reports/scan-1.html")
            self.go("technologies")
            self.assertEqual(self.page.locator(".pane:visible").count(), 1)
            self.assertEqual(self.page.locator(".tech-badge").inner_text(), "nginx")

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
        pane.locator('.tech-badge[href="#technology-nginx"]').click()
        self.page.locator("#technology-nginx .csv-controls").wait_for()
        self.assertIn("Plugin metadata", self.copy()[1])
        self.page.locator('#technology-nginx a[href="#asset-1-plugin-42"]').click()
        self.page.locator("#asset-1-plugin-42 article").wait_for()

    def test_large_technology_groups(self):
        hosts = "".join(f"""
          <ReportHost name="host-{i}.example.test">
            <ReportItem pluginID="42" port="443" protocol="tcp" pluginName="Inventory">
              <cpe>cpe:/a:sap:businessobjects_business_intelligence_platform -> SAP BusinessObjects Business Intelligence Platform</cpe>
              <cpe>cpe:/a:sap:widget:{i}</cpe>
              <cpe>cpe:/a:other:separate</cpe>
            </ReportItem>
          </ReportHost>""" for i in range(1, 71))
        xml = f"<NessusClientData_v2><Report>{hosts}</Report></NessusClientData_v2>"
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            write_report(NessusXMLParser().parse(xml.encode()), output)
            self.load_report(output.read_text(encoding="utf-8"))
        self.go("technologies")
        pane = self.page.locator("#technologies")
        self.assertEqual(pane.locator("tbody tr:visible").count(), 2)
        header, *rows = self.copy()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(len(row[header.index("Assets affected")].split(", ")) == 70 for row in rows))
        self.assertEqual(len(rows[1][header.index("Versions")].split(", ")), 70)
        pane.locator(".tech-toggle").click()
        self.assertEqual(pane.locator("[data-row]:visible").count(), 3)
        badge = pane.locator(".tech-badge").first
        self.assertEqual(badge.inner_text(), "SAP BusinessObjects Business Intelligence Platform")
        for width in (1440, 1101, 768, 375):
            self.page.set_viewport_size({"width": width, "height": 850})
            self.assertTrue(pane.locator(".table-wrap").evaluate("el => el.scrollWidth <= el.clientWidth"))
            self.assertLess(badge.bounding_box()["height"], 55)
            self.assertGreater(badge.bounding_box()["width"], 200)
        pane.locator(".tech-toggle").click()
        pane.locator("[data-search]").fill("host-70 businessobjects")
        self.assertEqual(self.copy()[1:], rows[:1])
        pane.locator(".numeric a:visible").click()
        self.page.locator(".pane:visible [data-search]").fill("host-70")
        self.assertEqual(len(self.copy()), 2)
        self.page.locator('.pane:visible a[href="#asset-70-plugin-42"]').click()
        self.page.locator("#asset-70-plugin-42 article").wait_for()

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

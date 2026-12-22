from pathlib import Path
from unittest import TestCase

from defusedxml.common import DTDForbidden

from nessus_core.enums import Severity
from nessus_core.models import Scan
from nessus_scan_parser import NessusXMLParser, parse_scan
from nessus_scan_report.views import report_view


class ScanModelTest(TestCase):
    def test_file_and_bytes_share_parser_and_model(self):
        parser = NessusXMLParser()
        for filename, assets, risks in (
            ("example_nessus_report.nessus", 1, 1),
            ("example_v2.nessus", 2, 50),
        ):
            with self.subTest(filename=filename):
                path = Path(__file__).resolve().parents[1] / "input_samples" / filename
                scan = parse_scan(path)
                self.assertIsInstance(scan, Scan)
                self.assertEqual(parser.parse_report(path), scan)
                self.assertEqual(parser.parse(path.read_bytes()).assets, scan.assets)
                view = report_view(scan)
                self.assertEqual(view["affected_count"], assets)
                self.assertEqual(view["risk_count"], risks)

    def test_severity_and_asset_identity(self):
        scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report>
          <ReportHost name="repeat">
            <ReportItem severity="0" pluginName="nginx"/>
            <ReportItem/><ReportItem severity="9"/>
            <ReportItem severity="1" port="0"><vpr_score>0</vpr_score></ReportItem>
          </ReportHost>
          <ReportHost name="repeat">
            <ReportItem severity="3" pluginName="nginx"/>
            <ReportItem severity="4" pluginName="nginx"/>
          </ReportHost>
        </Report></NessusClientData_v2>""")
        findings = scan.assets[0].findings
        self.assertIs(findings[0].severity, Severity.INFO)
        self.assertIs(findings[1].severity, Severity.UNKNOWN)
        self.assertIsNone(findings[1].port)
        self.assertEqual((findings[3].port, findings[3].vpr), (0, 0.0))
        view = report_view(scan)
        self.assertEqual(view["total"], 3)
        self.assertEqual(view["priority_count"], 2)
        self.assertEqual(view["unknown_count"], 2)
        self.assertEqual(view["info_count"], 1)
        self.assertEqual(view["distribution"][-1]["end"], 100)
        self.assertEqual(view["technologies"][0]["asset_count"], 2)

    def test_select_one_report(self):
        xml = b'<NessusClientData_v2><Report name="a"/><Report name="b"/></NessusClientData_v2>'
        parser = NessusXMLParser()
        for selection in (None, 0, 3):
            with self.assertRaises(ValueError):
                parser.parse(xml, selection)
        self.assertEqual(parser.parse(xml, 2).name, "b")

    def test_dtd_is_rejected(self):
        with self.assertRaises(DTDForbidden):
            NessusXMLParser().parse(b'<!DOCTYPE x><NessusClientData_v2/>')

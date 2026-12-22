from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from nessus_scan_parser import NessusXMLParser
from nessus_scan_report.nessus_report import write_report
from nessus_scan_report.technologies import parse_cpe, technology_groups, technology_view


class TechnologyTest(TestCase):
    def test_versions_and_evidence(self):
        scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report>
          <ReportHost name="repeat">
            <HostProperties><tag name="cpe-0">cpe:/a:vendor:nginx:1.0</tag></HostProperties>
            <ReportItem severity="0" pluginID="11" pluginName="nginx">
              <asset_inventory>True</asset_inventory>
              <cpe>cpe:/a:vendor:nginx:1.0
              cpe:2.3:a:vendor:nginx:2.0:*:*:*:*:*:*:*</cpe>
            </ReportItem>
          </ReportHost>
          <ReportHost name="repeat">
            <ReportItem pluginID="11"><plugin_output>nginx 3.0</plugin_output></ReportItem>
          </ReportHost>
        </Report></NessusClientData_v2>""")
        tech, = technology_view(scan)
        self.assertEqual(tech["versions"], {"1.0": 1, "2.0": 1})
        self.assertEqual(tech["unknown_count"], 1)
        self.assertEqual(tech["asset_count"], 2)
        self.assertEqual(tech["sources"], ["Host CPE", "Plugin CPE", "Plugin output"])
        self.assertEqual(len(tech["observations"]), 4)
        with TemporaryDirectory() as directory:
            dest = Path(directory) / "report.html"
            write_report(scan, dest)
            html = dest.read_text(encoding="utf-8").split('id="technology-nginx"')[1]
            self.assertIn("Plugin CPE · Inventory", html)
            self.assertIn('href="#asset-2-plugin-11"', html)

    def test_cpe_formats(self):
        self.assertIsNone(parse_cpe("invalid"))
        self.assertEqual(parse_cpe("cpe:/a:vendor:some%20product:-"), ("a", "vendor", "some product", ""))
        self.assertEqual(parse_cpe(r"cpe:2.3:o:vendor:foo\:bar:*:*:*:*:*:*:*:*"),
                         ("o", "vendor", "foo:bar", ""))

    def test_annotated_cpes_keep_original_evidence_and_share_product(self):
        scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report>
          <ReportHost name="host"><ReportItem>
            <cpe>cpe:/a:sap:businessobjects_business_intelligence_platform -> SAP BusinessObjects Business Intelligence Platform</cpe>
            <cpe>cpe:/a:SAP:BusinessObjects%20Business_Intelligence_Platform:4.3 -> Product label</cpe>
          </ReportItem></ReportHost>
        </Report></NessusClientData_v2>""")
        tech, = technology_view(scan)
        self.assertEqual(tech["name"], "SAP BusinessObjects Business Intelligence Platform")
        self.assertEqual(tech["versions"], {"4.3": 1})
        self.assertEqual(tech["asset_count"], 1)
        self.assertEqual(len(tech["vendors"]), 1)
        self.assertEqual(len(tech["observations"]), 2)
        self.assertTrue(all(" -> " in row.evidence for row in tech["observations"]))

    def test_deployments_require_matching_vendor_and_endpoints_per_asset(self):
        scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report>
          <ReportHost name="same">
            <ReportItem port="80" protocol="tcp">
              <cpe>cpe:/a:v:first:1</cpe><cpe>cpe:/a:v:second:2</cpe>
              <cpe>cpe:/a:v:single</cpe><cpe>cpe:/a:other:third</cpe>
            </ReportItem>
            <ReportItem port="443" protocol="tcp"><cpe>cpe:/a:v:swapped</cpe></ReportItem>
            <ReportItem port="80" protocol="udp"><cpe>cpe:/a:v:datagram</cpe></ReportItem>
          </ReportHost>
          <ReportHost name="same">
            <ReportItem port="443" protocol="tcp">
              <cpe>cpe:/a:v:first:1</cpe><cpe>cpe:/a:V:second:2</cpe><cpe>cpe:/a:other:third</cpe>
            </ReportItem>
            <ReportItem port="80" protocol="tcp">
              <cpe>cpe:/a:v:swapped</cpe><cpe>cpe:/a:v:another</cpe>
            </ReportItem>
          </ReportHost>
        </Report></NessusClientData_v2>""")
        groups = technology_groups(technology_view(scan))
        self.assertEqual(len(groups), 6)
        self.assertEqual([[t["name"] for t in group] for group in groups if len(group) > 1],
                         [["first", "second"]])

    def test_same_product_name_different_vendors(self):
        scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report>
          <ReportHost name="host"><ReportItem>
            <cpe>cpe:/a:one:widget:1</cpe><cpe>cpe:/a:two:widget:2</cpe>
          </ReportItem></ReportHost>
        </Report></NessusClientData_v2>""")
        techs = technology_view(scan)
        self.assertEqual(len({t["id"] for t in techs}), 2)

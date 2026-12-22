import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from wsgiref.util import setup_testing_defaults

from nessus_scan_parser import NessusXMLParser
from nessus_scan_report.nessus_report import write_report
from nessus_storage import SQLiteScanRepository
from nessus_web.application import create_app


class WebTest(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = SQLiteScanRepository(self.root / "archive.sqlite")
        self.scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report name="&lt;Example&gt;">
          <ReportHost name="internal-host">
            <ReportItem severity="4" pluginID="11"><plugin_output>private-output</plugin_output></ReportItem>
            <ReportItem severity="4" pluginID="11"/>
            <ReportItem severity="1"/><ReportItem severity="0"/><ReportItem/>
          </ReportHost>
        </Report></NessusClientData_v2>""")
        self.archive.save(self.scan)
        self.app = create_app(self.archive)

    def request(self, path, status=200, method="GET", **headers):
        environ = dict(PATH_INFO=path, REQUEST_METHOD=method, SERVER_PORT="8090",
                       HTTP_HOST="127.0.0.1:8090")
        environ.update(headers)
        setup_testing_defaults(environ)

        def start_response(code, fields):
            self.assertEqual(int(code.split()[0]), status)
            self.headers = dict(fields)

        body = b"".join(self.app(environ, start_response))
        self.assertEqual(self.headers["Cache-Control"], "no-store")
        self.assertEqual(self.headers["X-Content-Type-Options"], "nosniff")
        if method != "HEAD":
            self.assertEqual(len(body), int(self.headers["Content-Length"]))
        return body

    def test_library_and_api_only_read_summaries_and_refresh_on_request(self):
        with patch.object(self.archive, "get", side_effect=AssertionError("loaded a full scan")):
            page = self.request("/")
            self.assertIn(b"&lt;Example&gt;", page)
            self.assertIn(b'href="/reports/1"', page)
            self.assertIn(b'href="/reports/1/download"', page)
            self.assertNotIn(b"private-output", page)
            empty = NessusXMLParser().parse(b'<NessusClientData_v2><Report name="Empty"/></NessusClientData_v2>')
            self.archive.save(empty)
            self.assertIn(b'href="/reports/2"', self.request("/"))
            data = self.request("/api/reports")
            self.assertEqual(self.headers["Content-Type"], "application/json")
            self.assertNotIn(b"private-output", data)
            self.assertNotIn(b"internal-host", data)
            latest, first = json.loads(data)["reports"]
            self.assertEqual((latest["id"], latest["assets"], latest["vulnerabilities"]), (2, 0, 0))
            self.assertEqual((first["id"], first["assets"], first["vulnerabilities"]), (1, 1, 3))
            self.assertEqual(first["severity"], {"low": 1, "medium": 0, "high": 0, "critical": 2})

    def test_download_is_standalone_and_archive_is_unchanged(self):
        original = self.archive.path.read_bytes()
        page = self.request("/reports/1")
        self.assertIn(b'href="/"', page)
        self.assertIn(b'href="/reports/1/download"', page)
        self.assertIn(b'id="asset-1-plugin-11"', page)
        direct = self.root / "direct.html"
        write_report(self.scan, direct)
        self.assertEqual(self.request("/reports/1/download"), direct.read_bytes())
        self.assertEqual(self.headers["Content-Disposition"], 'attachment; filename="scan-1.html"')
        self.assertEqual(self.archive.path.read_bytes(), original)
        self.assertEqual(self.request("/reports/1", method="HEAD"), b"")
        self.assertEqual(int(self.headers["Content-Length"]), len(page))

    def test_only_local_read_requests_and_valid_routes(self):
        self.request("/", HTTP_HOST="localhost:8090")
        self.request("/", 400, HTTP_HOST="other.example")
        self.request("/", 403, HTTP_SEC_FETCH_SITE="cross-site")
        for method in ("POST", "DELETE", "PUT"):
            self.request("/reports/1", 405, method)
            self.assertEqual(self.headers["Allow"], "GET, HEAD")
        for path in ("/archive.sqlite", "/reports/0", "/reports/2/download", "/reports/-1",
                     "/reports/9223372036854775808", "/reports/1.html", "/api/reports/1"):
            with self.subTest(path=path):
                self.request(path, 404)

    def test_missing_archive_is_not_created_or_disclosed(self):
        self.app = create_app(SQLiteScanRepository(self.root / "absent.sqlite"))
        self.assertEqual(self.request("/", 503), b"Archive unavailable.")
        self.assertFalse((self.root / "absent.sqlite").exists())

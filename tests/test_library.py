from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from nessus_scan_parser import NessusXMLParser, parse_scan
from nessus_scan_report.nessus_report import write_report
from nessus_storage import SQLiteScanRepository
from nessus_storage.library import publish_library


class LibraryTest(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = SQLiteScanRepository(self.root / "archive.sqlite")
        self.output = self.root / "nested" / "public"
        self.index = self.output / "index.html"
        self.reports = self.output / "reports"
        self.scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report name="&lt;script&gt;">
          <ReportHost name="private-host">
            <ReportItem severity="4"><plugin_output>private-output</plugin_output></ReportItem>
            <ReportItem severity="0"/><ReportItem/><ReportItem severity="4"/>
          </ReportHost>
        </Report></NessusClientData_v2>""")

    def test_publish_both_samples_and_refresh(self):
        samples = Path(__file__).resolve().parents[1] / "input_samples"
        self.output.mkdir(parents=True)
        for i, name in enumerate(("example_nessus_report.nessus", "example_v2.nessus"), 1):
            scan = parse_scan(samples / name)
            self.archive.save(scan)
            direct = self.root / "direct.html"
            write_report(scan, direct)
            original = self.archive.path.read_bytes()
            self.assertEqual(publish_library(self.archive, self.output), i)
            self.assertEqual(self.archive.path.read_bytes(), original)
            self.assertEqual(direct.read_bytes(), (self.reports / f"scan-{i}.html").read_bytes())
        html = self.index.read_text(encoding="utf-8")
        self.assertLess(html.index('href="reports/scan-2.html"'), html.index('href="reports/scan-1.html"'))
        self.assertEqual({p.name for p in self.output.rglob("*")}, {
            "reports", "index.html", "scan-1.html", "scan-2.html",
        })
        publish_library(self.archive, self.output)
        self.assertEqual(self.index.read_text(encoding="utf-8"), html)

    def test_names_are_escaped_and_never_used_as_paths(self):
        scan = replace(self.scan, source='../file"><img>.nessus')
        self.archive.save(scan)
        self.archive.save(scan)
        publish_library(self.archive, self.output)
        html = self.index.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img&gt;.nessus", html)
        self.assertNotIn("private-host", html)
        self.assertNotIn("private-output", html)
        self.assertNotIn(str(self.root), html)
        self.assertEqual(html.count('<strong>2</strong>'), 2)
        self.assertEqual(len(list(self.reports.iterdir())), 2)

    def test_refuse_archive_inside_output_and_unrelated_index(self):
        self.archive.save(self.scan)
        with self.assertRaisesRegex(ValueError, "outside"):
            publish_library(self.archive, self.root)
        self.reports.mkdir(parents=True)
        self.index.write_text("unrelated", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unrelated"):
            publish_library(self.archive, self.output)
        self.assertEqual(self.index.read_text(encoding="utf-8"), "unrelated")

    def test_refuse_redirected_reports_directory(self):
        self.archive.save(self.scan)
        self.output.mkdir(parents=True)
        self.index.touch()
        self.reports.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            publish_library(self.archive, self.output)
        self.assertFalse((self.root / "scan-1.html").exists())

    def test_refuse_stale_reports_without_deleting_them(self):
        self.archive.save(self.scan)
        publish_library(self.archive, self.output)
        stale = self.reports / "scan-999.html"
        stale.write_text("unrelated", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            publish_library(self.archive, self.output)
        self.assertEqual(stale.read_text(encoding="utf-8"), "unrelated")

    def test_failed_render_leaves_previous_library_intact(self):
        self.archive.save(self.scan)
        publish_library(self.archive, self.output)
        previous = self.index.read_bytes()
        self.archive.save(self.scan)
        with patch("nessus_storage.library.write_html", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                publish_library(self.archive, self.output)
        self.assertEqual(self.index.read_bytes(), previous)
        self.assertFalse((self.reports / "scan-2.html").exists())

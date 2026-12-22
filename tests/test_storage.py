from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from nessus_scan_parser import NessusXMLParser, parse_scan
from nessus_scan_report.nessus_report import write_report
from nessus_storage import SQLiteScanRepository


class ArchiveTest(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "example #1.sqlite"
        self.archive = SQLiteScanRepository(self.path)
        self.scan = NessusXMLParser().parse(b"""<NessusClientData_v2><Report name="O'Brien">
          <ReportHost name="same">
            <ReportItem severity="0" pluginID="42" port="0"><cvss4_base_score>0</cvss4_base_score>
              <vpr_score>0</vpr_score><plugin_output>  a
 &amp; b</plugin_output></ReportItem>
            <ReportItem/><ReportItem/>
          </ReportHost>
          <ReportHost name="same"/>
        </Report></NessusClientData_v2>""")

    def test_round_trip_both_samples_and_render_exact_html(self):
        samples = Path(__file__).resolve().parents[1] / "input_samples"
        for filename in ("example_nessus_report.nessus", "example_v2.nessus"):
            with self.subTest(filename=filename):
                original = parse_scan(samples / filename)
                run_id = self.archive.save(original)
                loaded = SQLiteScanRepository(self.path).get(run_id)
                self.assertEqual(original, loaded)
                direct = self.root / "direct.html"
                exported = self.root / "archive.html"
                write_report(original, direct)
                write_report(loaded, exported)
                self.assertEqual(direct.read_bytes(), exported.read_bytes())
        self.assertEqual([run.findings for run in self.archive.list_runs()], [69, 31])

    def test_order_duplicates_zero_and_missing_values(self):
        run_id = self.archive.save(self.scan)
        other = replace(self.scan, assets=self.scan.assets[::-1])
        other_id = self.archive.save(other)
        self.assertNotEqual(run_id, other_id)
        self.assertEqual(self.archive.get(run_id), self.scan)
        self.assertEqual(self.archive.get(other_id), other)
        self.assertEqual(self.archive.list_runs()[0].findings, 3)
        with self.assertRaisesRegex(ValueError, "No stored scan"):
            self.archive.get(123456)

    def test_failed_import_is_atomic(self):
        run_id = self.archive.save(self.scan)
        duplicate = self.scan.assets[0]
        with self.assertRaises(sqlite3.IntegrityError):
            self.archive.save(replace(self.scan, assets=(duplicate, duplicate)))
        self.assertEqual(len(self.archive.list_runs()), 1)
        self.assertEqual(self.archive.get(run_id), self.scan)

    def test_read_only_commands_do_not_create_archives(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.archive.list_runs()
        self.assertFalse(self.path.exists())

    def test_unrelated_database_is_unchanged(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE unrelated (id INTEGER)")
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "Not a supported"):
            self.archive.save(self.scan)
        self.assertEqual(self.path.read_bytes(), original)

    def test_newer_schema_is_rejected(self):
        run_id = self.archive.save(self.scan)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA user_version=999")
        with self.assertRaises(ValueError):
            self.archive.get(run_id)

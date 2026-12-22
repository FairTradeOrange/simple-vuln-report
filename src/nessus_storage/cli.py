"""Import, list and export local scan snapshots without a web service."""

import argparse
from pathlib import Path
import sqlite3
import sys
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException

from nessus_scan_parser import parse_scan
from nessus_scan_report.nessus_report import write_report
from nessus_storage import SQLiteScanRepository
from nessus_storage.library import publish_library


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="Local SQLite archive path")
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("import", help="Append a scan, creating the archive if needed")
    ingest.add_argument("source", type=Path)
    ingest.add_argument("--report", type=int, help="1-based index in a multi-report export")
    commands.add_parser("list", help="List stored scans, newest first")
    export = commands.add_parser("export", help="Render a stored scan as offline HTML")
    export.add_argument("id", type=int, help="Local ID from the list command")
    export.add_argument("-o", "--output", type=Path, required=True)
    publish = commands.add_parser("publish", help="Build a local HTML library of every archived scan")
    publish.add_argument("-o", "--output", type=Path, required=True, help="Dedicated library directory")
    args = parser.parse_args()
    try:
        archive = SQLiteScanRepository(args.db)
        if args.command == "import":
            scan = parse_scan(args.source, args.report)
            run_id = archive.save(scan)
            print(f"Stored scan {run_id} ({len(scan.assets)} assets)")
        elif args.command == "list":
            print("ID  Imported (UTC)       Assets  Findings  Scan / source")
            for run in archive.list_runs():
                print(f"{run.id:2}  {run.imported_at}  {run.assets:6}  {run.findings:8}  "
                      f"{run.name!r} / {run.source!r}")
        elif args.command == "publish":
            count = publish_library(archive, args.output)
            print(f"{args.output / 'index.html'} ({count} reports)")
        else:
            if args.output.resolve() == archive.path or (
                args.output.exists() and args.output.samefile(archive.path)
            ):
                raise ValueError("The archive and HTML output must be different files.")
            scan = archive.get(args.id)
            write_report(scan, args.output)
            print(f"{args.output} ({len(scan.assets)} assets)")
    except (OSError, sqlite3.Error, ValueError, OverflowError, ParseError, DefusedXmlException) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

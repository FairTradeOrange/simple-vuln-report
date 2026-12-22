"""Generate an offline HTML report from a NessusClientData_v2 export."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from jinja2 import Environment, PackageLoader, StrictUndefined

from nessus_core.models import Scan
from nessus_scan_parser import parse_scan
from nessus_scan_report.views import report_view


_environment = Environment(
    loader=PackageLoader("nessus_scan_report", package_path=""),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def write_html(template_name: str, output: Path, **context) -> None:
    """Render a packaged template and replace the destination only on success."""
    template = _environment.get_template(template_name)
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=output.parent, delete=False
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(template.render(**context))
        temporary_path.replace(output)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def write_report(scan: Scan, output: Path) -> None:
    write_html("templates/report.html.j2", output, **report_view(scan))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Nessus XML export")
    parser.add_argument("-o", "--output", type=Path, help="HTML destination (default: source with .html)")
    parser.add_argument("--report", type=int, help="1-based Report index in a multi-report export")
    args = parser.parse_args()
    output = args.output or args.source.with_suffix(".html")

    try:
        if args.source.resolve() == output.resolve() or (
            output.exists() and args.source.samefile(output)
        ):
            raise ValueError("The input and output must be different files.")
        scan = parse_scan(args.source, args.report)
        write_report(scan, output)
    except (OSError, ValueError, ParseError, DefusedXmlException) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"{output} ({len(scan.assets)} assets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

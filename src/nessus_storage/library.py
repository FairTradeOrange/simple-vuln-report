"""Render the shared library index and publish standalone reports."""

from pathlib import Path
from tempfile import TemporaryDirectory

from nessus_core.enums import SEVERITY_LABEL, VULNERABILITY_LEVELS
from nessus_scan_report.nessus_report import render_html, write_html, write_report
from nessus_storage.repository import SQLiteScanRepository, StoredRun


def _check_destination(output: Path, filenames: set[str]) -> None:
    """Only update dedicated library directories. Never remove unrelated files."""
    if output.is_symlink():
        raise ValueError("The library directory must not be a symbolic link.")
    if not output.exists() or not any(output.iterdir()):
        return
    index = output / "index.html"
    reports = output / "reports"
    if (set(output.iterdir()) != {index, reports} or index.is_symlink() or not index.is_file()
            or reports.is_symlink() or not reports.is_dir()):
        raise ValueError("Choose an empty directory or an existing report library.")
    with index.open("rb") as stream:
        if b"<!-- Nessus report library -->" not in stream.read(128):
            raise ValueError("Refusing to overwrite an unrelated index.html.")
    for path in reports.iterdir():
        if path.name not in filenames or path.is_symlink() or not path.is_file():
            raise ValueError(f"Unexpected library entry {path}. Choose a new output directory.")


def render_library(runs: list[StoredRun], *, web: bool = False) -> str:
    return render_html("templates/library.html.j2", runs=runs, web=web,
                       levels=VULNERABILITY_LEVELS[::-1], labels=SEVERITY_LABEL)


def publish_library(archive: SQLiteScanRepository, output: Path) -> int:
    """Generate all pages locally, keeping just one scan in memory at a time."""
    if archive.path.is_relative_to(output.resolve()):
        raise ValueError("Keep the SQLite archive outside the library directory.")
    runs = archive.list_runs()
    filenames = {run.filename for run in runs}
    _check_destination(output, filenames)
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp)
        reports = stage / "reports"
        reports.mkdir(mode=0o700)
        for run in runs:
            write_report(archive.get(run.id), reports / run.filename)
        write_html(render_library(runs), stage / "index.html")

        # A failed render leaves the previous library intact. Install the index last.
        _check_destination(output, filenames)
        output.mkdir(mode=0o700, exist_ok=True)
        (output / "reports").mkdir(mode=0o700, exist_ok=True)
        for filename in filenames:
            (reports / filename).replace(output / "reports" / filename)
        (stage / "index.html").replace(output / "index.html")
    return len(runs)

"""Build the distribution and smoke-test its wheel outside the source tree."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


CHECK_IMPORTS = """
from pathlib import Path
from nessus_core.config import Paths
import nessus_core.models
from importlib.util import find_spec
assert find_spec("requests") is None
assert find_spec("waitress") is None
import nessus_api_client.nessus_api_endpoints
import nessus_api_client.nessus_api_port
import nessus_scan_parser.nessus_scan_parser
import nessus_scan_report.nessus_report
import sys
assert "nessus_storage" not in sys.modules
assert "nessus_web" not in sys.modules
assert "sqlite3" not in sys.modules

assert Paths.PROJECT_ROOT == Path.cwd()
assert (Paths.TEMPLATES_DIR / 'report.html.j2').is_file()
"""


def main() -> None:
    with TemporaryDirectory() as directory:
        work = Path(directory)
        # Without --wheel, uv builds the wheel from the source distribution.
        subprocess.run(["uv", "build", "--out-dir", work], cwd=ROOT, check=True)
        (wheel,) = work.glob("*.whl")
        venv = work / "venv"
        subprocess.run(["uv", "venv", "--python", sys.executable, venv], cwd=work, check=True)
        scripts = venv / ("Scripts" if os.name == "nt" else "bin")
        python = scripts / ("python.exe" if os.name == "nt" else "python")
        subprocess.run(["uv", "pip", "install", "--python", python, wheel], cwd=work, check=True)
        subprocess.run([python, "-I", "-c", CHECK_IMPORTS], cwd=work, check=True)
        cli = scripts / ("nessus-scan-report.exe" if os.name == "nt" else "nessus-scan-report")
        source = ROOT / "input_samples" / "example_v2.nessus"
        output = work / "report.html"
        subprocess.run([cli, source, "-o", output], cwd=work, check=True)
        html = output.read_text(encoding="utf-8")
        for marker in ('id="asset-1-plugin-24260"', '<style>', '<script>', 'function visibleCSV(', '</html>'):
            if marker not in html:
                raise AssertionError(f"Missing report content: {marker}")

        storage = scripts / ("nessus-storage.exe" if os.name == "nt" else "nessus-storage")
        archive = work / "archive.sqlite"
        command = [storage, "--db", archive]
        stored = work / "stored.html"
        subprocess.run([*command, "import", source], cwd=work, check=True)
        subprocess.run([*command, "list"], cwd=work, check=True)
        overwrite = subprocess.run(
            [*command, "export", "1", "-o", archive], cwd=work, capture_output=True
        )
        if overwrite.returncode == 0 or b"must be different files" not in overwrite.stderr:
            raise AssertionError("Expected the CLI to reject overwriting its own archive")
        subprocess.run([*command, "export", "1", "-o", stored], cwd=work, check=True)
        if stored.read_bytes() != output.read_bytes():
            raise AssertionError("HTML changed during SQLite round trip")
        library = work / "public"
        subprocess.run([*command, "publish", "--output", library], cwd=work, check=True)
        if 'href="reports/scan-1.html"' not in (library / "index.html").read_text(encoding="utf-8"):
            raise AssertionError("Library index is missing its report link")
        if (library / "reports" / "scan-1.html").read_bytes() != output.read_bytes():
            raise AssertionError("Published report differs from the direct export")

        web = scripts / ("nessus-web.exe" if os.name == "nt" else "nessus-web")
        missing = subprocess.run([web, "--db", archive], cwd=work, capture_output=True, timeout=10)
        if missing.returncode != 2 or b"--extra web" not in missing.stderr:
            raise AssertionError("Expected a web installation hint without the optional server")
        subprocess.run(
            ["uv", "pip", "install", "--python", python, f"nessus-scan-report[web] @ {wheel.as_uri()}"],
            cwd=work, check=True,
        )
        subprocess.run(
            [python, "-I", "-c", "import waitress, nessus_web.application, importlib.util; "
             "assert importlib.util.find_spec('requests') is None"],
            cwd=work, check=True,
        )

        subprocess.run(
            ["uv", "pip", "install", "--python", python, f"nessus-scan-report[api] @ {wheel.as_uri()}"],
            cwd=work,
            check=True,
        )
        subprocess.run(
            [python, "-I", "-c", "from nessus_api_client.nessus_api_client import NessusClient"],
            cwd=work,
            check=True,
        )


if __name__ == "__main__":
    main()

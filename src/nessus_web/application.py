"""A small WSGI application. Only archive IDs select reports."""

import json
import re
import sqlite3

from nessus_core.enums import VULNERABILITY_LEVELS
from nessus_scan_report.nessus_report import render_report
from nessus_storage.library import render_library
from nessus_storage.repository import RunNotFound, SQLiteScanRepository, StoredRun


def _summary(run: StoredRun) -> dict:
    return {
        "id": run.id,
        "name": run.name,
        "source": run.source,
        "imported_at": run.imported_at.replace(" ", "T") + "Z",
        "assets": run.assets,
        "vulnerabilities": run.vulnerabilities,
        "severity": {level.name.lower(): run.counts[level] for level in VULNERABILITY_LEVELS},
    }


def create_app(archive: SQLiteScanRepository):
    """Keep the repository path, opening a fresh read-only connection for each request."""
    def application(environ, start_response):
        method = environ["REQUEST_METHOD"]

        def respond(text, status="200 OK", content_type="text/plain; charset=utf-8", extra=()):
            body = text.encode("utf-8")
            start_response(status, [
                ("Content-Type", content_type),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
                ("Referrer-Policy", "no-referrer"),
                *extra,
            ])
            return [] if method == "HEAD" else [body]

        port = environ["SERVER_PORT"]
        suffix = "" if port == "80" else f":{port}"
        host = environ.get("HTTP_HOST", "").lower()
        if host not in (f"127.0.0.1{suffix}", f"localhost{suffix}"):
            return respond("Invalid host.", "400 Bad Request")
        if environ.get("HTTP_SEC_FETCH_SITE") not in (None, "none", "same-origin"):
            return respond("Local requests only.", "403 Forbidden")
        if method not in ("GET", "HEAD"):
            return respond("Read only.", "405 Method Not Allowed", extra=[("Allow", "GET, HEAD")])

        path = environ["PATH_INFO"]
        try:
            if path == "/":
                html = render_library(archive.list_runs(), web=True)
                return respond(html, content_type="text/html; charset=utf-8")
            if path == "/api/reports":
                reports = [_summary(run) for run in archive.list_runs()]
                return respond(json.dumps({"reports": reports}), content_type="application/json")
            match = re.fullmatch(r"/reports/([1-9][0-9]{0,18})(/download)?", path)
            if match and (run_id := int(match[1])) < 2**63:
                scan = archive.get(run_id)
                if match[2]:
                    return respond(render_report(scan), content_type="text/html; charset=utf-8",
                                   extra=[("Content-Disposition", f'attachment; filename="scan-{run_id}.html"')])
                return respond(render_report(scan, web_id=run_id), content_type="text/html; charset=utf-8")
        except RunNotFound:
            pass
        except (sqlite3.Error, ValueError, OSError):
            return respond("Archive unavailable.", "503 Service Unavailable")
        return respond("Not found.", "404 Not Found")

    return application

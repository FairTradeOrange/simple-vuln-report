"""Browse an existing SQLite archive locally in read-only mode."""

import argparse
from pathlib import Path
import sqlite3
import sys

from nessus_storage import SQLiteScanRepository
from nessus_web.application import create_app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="Existing SQLite archive")
    parser.add_argument("--host", choices=("127.0.0.1", "localhost"), default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090, help="Local port (default 8090)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        from waitress import create_server
    except ModuleNotFoundError:
        parser.error("Install the web extra with 'uv sync --locked --extra web' or 'pip install .[web]'.")

    try:
        archive = SQLiteScanRepository(args.db)
        archive.list_runs()  # Validate the archive before listening.
        # Always bind the numeric loopback address, even for the localhost alias.
        server = create_server(create_app(archive), host="127.0.0.1", port=args.port,
                               threads=2, max_request_body_size=1024, expose_tracebacks=False)
        print(f"Read-only library at http://{args.host}:{args.port}/ (Ctrl+C to stop)", flush=True)
        server.run()
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

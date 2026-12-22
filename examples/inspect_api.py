"""Explore the Nessus client's read methods. Only --live enables network access."""

import argparse
import json
import os
import sys
from dataclasses import asdict
from urllib.parse import urlsplit

from requests import RequestException, Response, Session

from nessus_api_client.nessus_api_client import NessusClient
from nessus_core.errors import RemoteAPIError


class DemoSession(Session):
    """Replace the HTTP transport, keeping the real client's JSON mapping."""

    def send(self, request, **kwargs):
        path = urlsplit(request.url).path
        if path == "/scans":
            data = {"scans": [{"id": 42, "name": "Demo", "status": "completed", "folder_id": 3}]}
        elif path == "/scans/42/history":
            data = {"history": [{"id": 101, "status": "completed", "creation_date": 1710000000}]}
        elif path == "/scans/42" and request.path_url in (path, path + "?history_id=101"):
            data = {"info": {"name": "Demo", "status": "completed"},
                    "hosts": [{"host_id": 1}], "vulnerabilities": []}
        else:
            data = {"error": "Unknown demo ID"}
        response = Response()
        response.status_code = 404 if "error" in data else 200
        response._content = json.dumps(data).encode()
        response.request = request
        response.url = request.url
        print("GET", request.path_url, "→", response.status_code)
        print("Demo JSON:", json.dumps(data, indent=2))
        return response


class ReadSession(Session):
    """One bounded GET, without retries or forwarding the API header on redirects."""

    def request(self, method, url, **kwargs):
        if method != "GET":
            raise ValueError("Only GET is allowed")
        kwargs.update(timeout=(5, 30), allow_redirects=False)
        # FOR TESTING ONLY: ignore TLS verification. Use NESSUS_CA_BUNDLE to override.
        response = super().request(method, url, verify=False, **kwargs)
        path = response.request.path_url.removeprefix(self.base_path)
        print("GET", path, "→", response.status_code)
        return response


def live_client(session):
    # Read all three values from one explicit set of names. Never mix credential sets.
    required = ("NESSUS_API_URL", "NESSUS_API_KEY", "NESSUS_API_SECRET")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        raise SystemExit("Missing environment variables: " + ", ".join(missing))
    url = os.environ["NESSUS_API_URL"].strip()
    key = os.environ["NESSUS_API_KEY"]
    secret = os.environ["NESSUS_API_SECRET"]
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment):
        raise ValueError("Invalid API settings")
    session.base_path = parts.path.rstrip("/")
    session.verify = os.getenv("NESSUS_CA_BUNDLE") or True
    return NessusClient(url, key, secret, session)


def inspect(client, args):
    if args.command == "scans":
        scans = client.list_scans()
        if not args.live:
            return [asdict(scan) for scan in scans]
        return [{"id": s.id, "status": s.status, "folder_id": s.folder_id} for s in scans]
    if args.command == "history":
        runs = client.list_scan_history(args.scan_id)
        if not args.live:
            return [asdict(run) for run in runs]
        return [{"history_id": h.history_id, "status": h.status, "creation_date": h.creation_date}
                for h in runs]

    details = client.scan_details(args.scan_id, history_id=args.history_id)
    if not isinstance(details, dict):
        raise ValueError("Expected a JSON object")
    # Missing and empty arrays are different. Do not print host or finding values.
    return {
        "fields": {name: type(value).__name__ for name, value in details.items()},
        "status": (details.get("info") or {}).get("status"),
        "returned_rows": {name: len(details[name]) for name in ("hosts", "vulnerabilities")
                          if isinstance(details.get(name), list)},
    }


def positive_id(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("IDs must be positive integers")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="use credentials provided by fnox")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("scans")
    commands.add_parser("history").add_argument("scan_id", type=positive_id)
    details = commands.add_parser("details")
    details.add_argument("scan_id", type=positive_id)
    details.add_argument("--history-id", type=positive_id)
    args = parser.parse_args()

    try:
        with (ReadSession() if args.live else DemoSession()) as session:
            if args.live:
                client = live_client(session)
            else:
                client = NessusClient("https://demo.invalid", "demo", "demo", session)
            result = inspect(client, args)
            print("Live summary" if args.live else "Python result", json.dumps(result, indent=2), sep="\n")
        return 0
    except RemoteAPIError as exc:
        # RemoteAPIError.__str__ includes response text. Keep it out of the terminal.
        print(f"HTTP {exc.status}. Check permissions, URL and IDs.", file=sys.stderr)
    except RequestException as exc:
        print(f"Request failed ({type(exc).__name__}). Check TLS and connectivity.", file=sys.stderr)
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        print("Check fnox variables, HTTPS URL, CA bundle and API response format.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

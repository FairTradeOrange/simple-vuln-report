"""Append-only snapshots of parsed scans. No HTML or original XML is stored."""

from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3

from nessus_core.enums import VULNERABILITY_LEVELS, Severity
from nessus_core.models import Asset, Finding, Scan


APPLICATION_ID = 0x4E535352  # NSSR
SCHEMA_VERSION = 1

SCHEMA = (
    """CREATE TABLE scan_runs (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL, source TEXT NOT NULL,
        imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE assets (
        run_id INTEGER NOT NULL REFERENCES scan_runs(id),
        position INTEGER NOT NULL, id INTEGER NOT NULL,
        name TEXT NOT NULL, ip TEXT NOT NULL, target TEXT NOT NULL, os TEXT NOT NULL,
        system_type TEXT NOT NULL, credentialed TEXT NOT NULL,
        started TEXT NOT NULL, finished TEXT NOT NULL, cpe TEXT NOT NULL,
        PRIMARY KEY (run_id, id), UNIQUE (run_id, position)
    )""",
    """CREATE TABLE findings (
        run_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, position INTEGER NOT NULL,
        plugin_id INTEGER, name TEXT NOT NULL, family TEXT NOT NULL,
        severity INTEGER NOT NULL CHECK (severity BETWEEN -1 AND 4),
        port INTEGER, protocol TEXT NOT NULL, service TEXT NOT NULL,
        cves TEXT NOT NULL, cpe TEXT NOT NULL, synopsis TEXT NOT NULL,
        solution TEXT NOT NULL, plugin_output TEXT NOT NULL,
        cvss_version TEXT, cvss_score REAL, vpr REAL,
        description TEXT NOT NULL, asset_inventory INTEGER NOT NULL,
        PRIMARY KEY (run_id, asset_id, position),
        FOREIGN KEY (run_id, asset_id) REFERENCES assets(run_id, id)
    )""",
)


class RunNotFound(ValueError):
    """The archive is valid but does not contain the requested run."""


@dataclass(frozen=True)
class StoredRun:
    id: int
    imported_at: str
    name: str
    source: str
    assets: int
    counts: Counter[Severity]

    @property
    def findings(self) -> int:
        return self.counts.total()

    @property
    def vulnerabilities(self) -> int:
        return sum(self.counts[level] for level in VULNERABILITY_LEVELS)

    @property
    def filename(self) -> str:
        return f"scan-{self.id}.html"


def _finding_values(run_id: int, asset: Asset):
    for index, f in enumerate(asset.findings):
        version, score = f.cvss or (None, None)
        yield (
            run_id, asset.id, index, f.plugin_id, f.name, f.family, int(f.severity),
            f.port, f.protocol, f.service, json.dumps(f.cves), json.dumps(f.cpe),
            f.synopsis, f.solution, f.plugin_output, version, score, f.vpr,
            f.description, f.asset_inventory,
        )


def _read_finding(row: sqlite3.Row) -> Finding:
    return Finding(
        plugin_id=row["plugin_id"], name=row["name"], family=row["family"],
        severity=Severity(row["severity"]), port=row["port"], protocol=row["protocol"],
        service=row["service"], cves=tuple(json.loads(row["cves"])),
        cpe=tuple(json.loads(row["cpe"])), synopsis=row["synopsis"], solution=row["solution"],
        plugin_output=row["plugin_output"], description=row["description"], vpr=row["vpr"],
        cvss=(row["cvss_version"], row["cvss_score"]) if row["cvss_score"] is not None else None,
        asset_inventory=bool(row["asset_inventory"]),
    )


class SQLiteScanRepository:
    def __init__(self, path: Path):
        self.path = path.resolve()

    @contextmanager
    def _connect(self, *, write: bool = False):
        if write:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            try:
                self.path.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        mode = "rw" if write else "ro"
        with closing(sqlite3.connect(f"{self.path.as_uri()}?mode={mode}", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA trusted_schema = OFF")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                app = db.execute("PRAGMA application_id").fetchone()[0]
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if write and app == version == 0 and not db.execute("SELECT 1 FROM sqlite_schema").fetchone():
                    for statement in SCHEMA:
                        db.execute(statement)
                    db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                elif app != APPLICATION_ID or version != SCHEMA_VERSION:
                    raise ValueError("Not a supported Nessus report archive.")
                yield db

    def save(self, scan: Scan) -> int:
        """Store one immutable snapshot in a single transaction."""
        with self._connect(write=True) as db:
            run_id = db.execute(
                "INSERT INTO scan_runs (name, source) VALUES (?, ?)", (scan.name, scan.source)
            ).lastrowid
            for index, asset in enumerate(scan.assets):
                db.execute(
                    """INSERT INTO assets (run_id, position, id, name, ip, target, os,
                       system_type, credentialed, started, finished, cpe)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (run_id, index, asset.id, asset.name, asset.ip, asset.target, asset.os,
                     asset.system_type, asset.credentialed, asset.started, asset.finished,
                     json.dumps(asset.cpe)),
                )
                db.executemany(
                    """INSERT INTO findings (run_id, asset_id, position, plugin_id, name, family,
                       severity, port, protocol, service, cves, cpe, synopsis, solution, plugin_output,
                       cvss_version, cvss_score, vpr, description, asset_inventory)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    _finding_values(run_id, asset),
                )
            return run_id

    def list_runs(self) -> list[StoredRun]:
        """Read library metadata and severity counts in one snapshot, without plugin output."""
        with self._connect() as db:
            counts = defaultdict(Counter)
            for run_id, severity, count in db.execute("""
                SELECT run_id, severity, count(*) FROM findings GROUP BY run_id, severity
            """):
                counts[run_id][Severity(severity)] = count
            return [StoredRun(*row, counts[row["id"]]) for row in db.execute("""
                SELECT id, imported_at, name, source,
                       (SELECT count(*) FROM assets WHERE run_id = r.id)
                FROM scan_runs AS r ORDER BY id DESC
            """)]

    def get(self, run_id: int) -> Scan:
        with self._connect() as db:
            run = db.execute("SELECT name, source FROM scan_runs WHERE id = ?", (run_id,)).fetchone()
            if run is None:
                raise RunNotFound(f"No stored scan with ID {run_id}.")
            findings = defaultdict(list)
            for row in db.execute(
                "SELECT * FROM findings WHERE run_id = ? ORDER BY asset_id, position", (run_id,)
            ):
                findings[row["asset_id"]].append(_read_finding(row))

            assets = []
            for row in db.execute("SELECT * FROM assets WHERE run_id = ? ORDER BY position", (run_id,)):
                assets.append(Asset(
                    id=row["id"], name=row["name"], ip=row["ip"], target=row["target"],
                    os=row["os"], system_type=row["system_type"], credentialed=row["credentialed"],
                    started=row["started"], finished=row["finished"], cpe=tuple(json.loads(row["cpe"])),
                    findings=tuple(findings[row["id"]]),
                ))
            return Scan(run["name"], run["source"], tuple(assets))

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

from nessus_core.enums import Severity


@dataclass(frozen=True)
class ScanSummary:
    """
    Represents a summary of a scan, including its metadata and properties.

    Attributes:
        id (int): The remote Nessus scan ID, serving as the primary key.
        name (str): The name of the scan.
        status (Optional[str]): The current status of the scan (e.g., completed, running).
        owner (Optional[str]): The owner of the scan.
        created (Optional[int]): The creation timestamp of the scan in epoch seconds.
        last_modified (Optional[int]): The last modification timestamp in epoch seconds.
        folder_id (Optional[int]): The ID of the folder containing the scan.
    """
    id: int                             # remote Nessus scan id -> primary key
    name: str
    status: Optional[str] = None
    owner: Optional[str] = None
    created: Optional[int] = None       # epoch seconds
    last_modified: Optional[int] = None
    folder_id: Optional[int] = None


@dataclass(frozen=True)
class ScanFolder:
    """
    Represents a folder from the Nessus API, storing its properties and state in an immutable format.

    Attributes:
        id (int): The unique identifier of the folder.
        name (str): The name of the folder.
        type (Optional[str]): The type of the folder (e.g., default, custom).
        unread_count (Optional[int]): The number of unread items in the folder.
    """
    id: int
    name: str
    type: Optional[str] = None
    unread_count: Optional[int] = None

@dataclass(frozen=True)
class ScanDetails:
    scan_id: int
    name: str
    status: str
    history_id: int | None
    host_count: int | None

@dataclass(frozen=True)
class ScanMetadata:
    """
    Represents a scan with its metadata and statistics.

    Attributes:
        id (int): The unique identifier of the scan.
        file_hash (str): The hash of the scan file.
        name (str): The name of the scan.
        type (Optional[str]): The type of the scan (e.g., full, incremental).
        start (Optional[str]): The start time of the scan.
        end (Optional[str]): The end time of the scan.
        hosts_total (Optional[int]): The total number of hosts scanned.
        hosts_up (Optional[int]): The number of hosts that were up during the scan.
    """
    id: int
    file_hash: str
    name: str
    type: Optional[str] = None
    start: Optional[str] = None
    end: Optional[str] = None
    hosts_total: Optional[int] = None
    hosts_up: Optional[int] = None


@dataclass(frozen=True)
class ScanHistory:
    """
    Represents a single historical run of a scan.

    Attributes:
        history_id (int): The unique identifier for the scan history.
        status (Optional[str]): The status of the scan during this historical run.
        creation_date (Optional[int]): The creation timestamp of the scan history in epoch seconds.
        last_modified (Optional[int]): The last modification timestamp in epoch seconds.
    """
    history_id: int
    uuid: Optional[str] = None
    status: Optional[str] = None
    creation_date: Optional[int] = None
    last_modified: Optional[int] = None

@dataclass(frozen=True)
class Finding:
    """One ReportItem. Identical records still represent separate export rows."""

    plugin_id: int | None
    name: str
    family: str
    severity: Severity
    port: int | None
    protocol: str
    service: str
    cves: tuple[str, ...]
    cpe: tuple[str, ...]
    synopsis: str
    solution: str
    plugin_output: str
    cvss: tuple[str, float] | None
    vpr: float | None
    description: str = ""
    asset_inventory: bool = False


@dataclass(frozen=True)
class Asset:
    """One ReportHost. Its identifier is local to this report."""

    id: int
    name: str
    ip: str
    target: str
    os: str
    system_type: str
    credentialed: str
    started: str
    finished: str
    findings: tuple[Finding, ...]
    cpe: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scan:
    name: str
    source: str
    assets: tuple[Asset, ...]


@dataclass(frozen=True)
class ParsedKPIs:
    """
    Represents the parsed key performance indicators (KPIs) of a scan.

    Attributes:
        summary_total_findings (int): The total number of findings in the scan.
        summary_total_hosts (int): The total number of hosts scanned.
        summary_hosts_with_vulnerabilities (int): The number of hosts with vulnerabilities.
        average_cvss (Optional[float]): The average CVSS score of the findings.
        distinct_vulns (int): The number of distinct vulnerabilities found.
    """
    summary_total_findings: int
    summary_total_hosts: int
    summary_hosts_with_vulnerabilities: int
    average_cvss: Optional[float] = None
    distinct_vulns: int = 0


@dataclass(frozen=True)
class ScanVulnerabilityCounts:
    """
    Represents the counts of vulnerabilities by severity level in a scan.

    Attributes:
        info (int): The count of informational findings.
        low (int): The count of low-severity findings.
        medium (int): The count of medium-severity findings.
        high (int): The count of high-severity findings.
        critical (int): The count of critical-severity findings.
    """
    info: int
    low: int
    medium: int
    high: int
    critical: int

@dataclass(frozen=True)
class ScanVulnerabilityCountsHistory:
    """
    Represents the counts of vulnerabilities by severity level in a scan.

    Attributes:
        info (int): The count of informational findings.
        low (int): The count of low-severity findings.
        medium (int): The count of medium-severity findings.
        high (int): The count of high-severity findings.
        critical (int): The count of critical-severity findings.
    """
    info: int
    low: int
    medium: int
    high: int
    critical: int
    report_date: int  # epoch seconds

class ScanComplianceCounts:
    """
    Represents the counts of compliance checks by status in a scan.
    """

    total: int
    passed: int
    warning: int
    failed: int


class HostCompliance:
    """
    Host compliance summary.
    """

    host_id: int
    hostname: str
    plugin_id: int
    plugin_name: str
    plugin_family: str
    count: int
    severity_index: int  # The severity index order of the plugin.
    severity: int

class HostVulnerability:
    """
    Host vulnerability summary.
    """

    host_id: int
    hostname: str
    plugin_id: int
    plugin_name: str
    plugin_family: str
    count: int
    vuln_index: int  # The index of the vulnerability plugin.
    severity_index: int  # The severity index order of the plugin.
    severity: int

class Vulnerability:
    """
    Vulnerability summary.
    """

    plugin_id: int
    plugin_name: str
    plugin_family: str
    count: int
    vuln_index: int  # The index of the vulnerability plugin.
    severity_index: int  # The severity index order of the plugin.


class History:
    """
    Scan history summary.
    """

    history_id: int
    uuid: str
    owner_id: int
    status: str
    creation_date: int  # epoch seconds
    last_modified: int  # epoch seconds

class Remediation:
    """
    Remediation summary.
    """

    value: int
    remediation: str
    hosts: int # The number of hosts affected.
    vulns: int # The number of vulnerabilities associated with the remedy.

class Note:
    """
    Specific information related to the outcome of the scan.
    """

    title: str
    message: str
    severity: int

class Host:
    """
    Host summary.
    """

    host_id: int
    host_index: str
    hostname: str
    severity: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    totalchecksconsidered: int
    numchecksconsidered: int
    score: int


@dataclass(frozen=True)
class Migration:
    """
    Represents a database migration.

    Attributes:
        version (int): The version number of the migration.
        path (Path): The file path to the migration script.
    """
    version: int
    path: Path

@dataclass(frozen=True)
class Subnet: # entspricht teilweise Nessus „Folder“
    """
    Represents a subnet, partially corresponding to a Nessus folder.

    Attributes:
        id (int): The remote folder ID from Nessus.
        name (str): The name of the subnet.
        cidr (str): The CIDR notation of the subnet.
        institute (Optional[str]): The institute associated with the subnet.
    """
    id: int  # remote folder id von Nessus
    name: str
    cidr: str
    institute: Optional[str] = None

@dataclass
class ConfluencePublishOptions:
    confluence_server_url: str
    confluence_space_key: str
    confluence_parent_page: str
    confluence_publish: bool = True
    confluence_publish_token: Optional[str] = None
    confluence_server_user: Optional[str] = None
    confluence_server_pass: Optional[str] = None

    def to_overrides(self) -> dict[str, Any]:
        d = asdict(self)
        # None-Werte entfernen
        return {k: v for k, v in d.items() if v is not None}
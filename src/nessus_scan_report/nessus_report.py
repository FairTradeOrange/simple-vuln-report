"""Generate an offline HTML report from a NessusClientData_v2 export."""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import cast
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import iterparse
from jinja2 import Environment, PackageLoader, StrictUndefined

from nessus_scan_report.config import PROJ_ROOT

SEVERITIES = ("Unknown", "Info", "Low", "Medium", "High", "Critical")
CRITICALITY = ("Low", "Medium", "High", "Critical")
VULNERABILITY_LEVELS = range(2, len(SEVERITIES))
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# Known technologies mapped to patterns matched against plugin names, CPE
# identifiers, service names and plugin output text.  Patterns are matched
# case-insensitively; the first matching technology wins for a given finding.
TECH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in [
        ("nginx", r"\bnginx\b"),
        ("Apache HTTP Server", r"\bapache\s+http|\bapache\b.*\bserver\b|\bhttpd\b"),
        ("Microsoft IIS", r"\bmicrosoft\s+iis\b|\biis\s+\d"),
        ("Apache Tomcat", r"\btomcat\b"),
        ("PHP", r"\bphp\b(?!.*myadmin)"),
        ("phpMyAdmin", r"\bphpmyadmin\b"),
        ("MySQL", r"\bmysql\b"),
        ("MariaDB", r"\bmariadb\b"),
        ("PostgreSQL", r"\bpostgres(?:ql)?\b"),
        ("Redis", r"\bredis\b"),
        ("MongoDB", r"\bmongodb\b"),
        ("GitLab", r"\bgitlab\b"),
        ("Gitea", r"\bgitea\b"),
        ("Jenkins", r"\bjenkins\b"),
        ("WordPress", r"\bwordpress\b"),
        ("Drupal", r"\bdrupal\b"),
        ("Joomla", r"\bjoomla\b"),
        ("OpenSSH", r"\bopenssh\b"),
        ("OpenSSL", r"\bopenssl\b"),
        ("ISC BIND", r"\bisc\s+bind\b|\bbind\s+\d"),
        ("Postfix", r"\bpostfix\b"),
        ("Dovecot", r"\bdovecot\b"),
        ("Exim", r"exim\b"),
        ("Microsoft SQL Server", r"\bmicrosoft\s+sql\s+server\b|\bmssql\b"),
        ("Oracle Database", r"\boracle\s+(?:db|database)\b"),
        ("Samba", r"\bsamba\b"),
        ("Docker", r"\bdocker\b"),
        ("Kubernetes", r"\bkubernetes\b|\bk8s\b"),
        ("Elasticsearch", r"\belasticsearch\b"),
        ("RabbitMQ", r"\brabbitmq\b"),
        ("HAProxy", r"\bhaproxy\b"),
        ("Varnish", r"\bvarnish\b"),
        ("Lighttpd", r"\blighttpd\b"),
        ("Caddy", r"\bcaddy\b"),
        ("Traefik", r"\btraefik\b"),
        ("vsftpd", r"\bvsftpd\b"),
        ("ProFTPD", r"\bproftpd\b"),
        ("Microsoft Exchange", r"\bmicrosoft\s+exchange\b"),
        ("VMware ESXi", r"\bvmware\s+esxi\b|\besxi\b"),
        ("Node.js", r"\bnode\.?js\b"),
        ("ASP.NET", r"\basp\.net\b"),
        ("ColdFusion", r"\bcoldfusion\b"),
        ("SharePoint", r"\bsharepoint\b"),
        ("Confluence", r"\bconfluence\b"),
        ("Jira", r"\bjira\b"),
    ]
]


@dataclass(frozen=True)
class Finding:
    """One ReportItem. Identical records still represent separate export rows."""

    plugin_id: int | None
    name: str
    family: str
    severity: int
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


@dataclass(frozen=True)
class Scan:
    name: str
    source: str
    assets: tuple[Asset, ...]


def field(element: Element, *names: str) -> str:
    for name in names:
        value = (element.findtext(name) or "").strip()
        if value:
            return value
    return ""


def integer(value: str, minimum: int, maximum: int) -> int | None:
    if re.fullmatch(r"[0-9]{1,12}", value):
        number = int(value)
        if minimum <= number <= maximum:
            return number
    return None


def score(value: str) -> float | None:
    try:
        number = float(value)
    except ValueError:
        return None
    return number if 0 <= number <= 10 else None


def read_finding(item: Element) -> Finding:
    plugin_id = integer(item.get("pluginID", ""), 1, 999_999_999_999)
    severity = integer(item.get("severity", ""), 0, 4)
    cvss = None
    for version, tag in (
        ("4.0", "cvss4_base_score"),
        ("3.x", "cvss3_base_score"),
        ("2.0", "cvss_base_score"),
    ):
        value = score(field(item, tag))
        if value is not None:
            cvss = (version, value)
            break

    cves = {
        identifier.upper()
        for tag in item.findall("cve")
        for identifier in CVE_PATTERN.findall(tag.text or "")
    }
    cpe = tuple(sorted({
        (tag.text or "").strip()
        for tag in item.findall("cpe")
        if (tag.text or "").strip()
    }))
    vpr = score(field(item, "vpr_score"))
    if vpr is None:
        vpr = score(field(item, "vulnerability_priority_rating"))

    return Finding(
        plugin_id=plugin_id,
        name=item.get("pluginName", "").strip() or field(item, "plugin_name"),
        family=item.get("pluginFamily", "").strip(),
        severity=severity + 1 if severity is not None else 0,
        port=integer(item.get("port", ""), 0, 65_535),
        protocol=item.get("protocol", "").strip().lower(),
        service=item.get("svc_name", "").strip(),
        cves=tuple(sorted(cves)),
        cpe=cpe,
        synopsis=field(item, "synopsis"),
        solution=field(item, "solution"),
        description=field(item, "description"),
        plugin_output=(item.findtext("plugin_output") or "").strip("\r\n"),
        cvss=cvss,
        vpr=vpr,
    )


def read_asset(host: Element, asset_id: int) -> Asset:
    properties = {
        tag.get("name"): (tag.text or "").strip()
        for tag in host.findall("HostProperties/tag")
    }
    target = host.get("name", "").strip()
    ip = ""
    for candidate in (properties.get("host-ip", ""), target):
        try:
            ip = str(ip_address(candidate))
            break
        except ValueError:
            continue

    name = properties.get("host-fqdn") or properties.get("hostname") or target
    return Asset(
        id=asset_id,
        name=name or ip or f"Asset {asset_id}",
        ip=ip,
        target=target,
        os=properties.get("operating-system") or properties.get("os", ""),
        system_type=properties.get("system-type", ""),
        credentialed=properties.get("Credentialed_Scan", ""),
        started=properties.get("HOST_START", ""),
        finished=properties.get("HOST_END", ""),
        findings=tuple(read_finding(item) for item in host.findall("ReportItem")),
    )


def parse_scan(source: Path, report_number: int | None = None) -> Scan:
    """Read one direct Report, releasing each processed host from the XML tree."""
    stack: list[Element] = []
    report_count = 0
    selected = report_number or 1
    name = ""
    assets: list[Asset] = []

    with source.open("rb") as stream:
        for event, node in iterparse(stream, ("start", "end"), forbid_dtd=True):
            if event == "start":
                stack.append(node)
                if len(stack) == 1 and node.tag != "NessusClientData_v2":
                    raise ValueError("Expected a NessusClientData_v2 export.")
                if len(stack) == 2 and node.tag == "Report":
                    report_count += 1
                    if report_count == selected:
                        name = node.get("name", "").strip()
                continue

            if len(stack) == 3:
                parent = stack[-2]
                if parent.tag == "Report" and report_count == selected:
                    if node.tag == "ReportHost":
                        assets.append(read_asset(node, len(assets) + 1))
                parent.remove(node)
            if len(stack) == 2:
                stack[0].remove(node)
            stack.pop()

    if not report_count:
        raise ValueError("The export contains no Report element.")
    if report_number is None and report_count > 1:
        raise ValueError(f"The export contains {report_count} reports. Select one with --report N.")
    if selected > report_count:
        raise ValueError(f"Report {selected} does not exist. The export contains {report_count}.")
    return Scan(name or source.stem, source.name, tuple(assets))


def asset_view(asset: Asset) -> dict:
    levels = Counter(finding.severity for finding in asset.findings)
    services: dict[tuple[int, str], set[str]] = defaultdict(set)
    findings = sorted(asset.findings, key=lambda finding: -finding.severity)
    by_plugin: dict[int | None, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_plugin[finding.plugin_id].append(finding)
        if finding.port:
            labels = services[finding.port, finding.protocol]
            if finding.service:
                labels.add(finding.service)

    return {
        "asset": asset,
        "max_level": max(levels, default=None),
        "risk_count": sum(levels[level] for level in VULNERABILITY_LEVELS),
        "priority_count": levels[4] + levels[5],
        "services": [
            (port, protocol, ", ".join(sorted(names)))
            for (port, protocol), names in sorted(services.items())
        ],
        "findings": findings,
        "by_plugin": by_plugin,
    }


def plugin_view(plugin_id: int | None, occurrences: list[tuple[Asset, Finding]]) -> dict:
    ordered = sorted(occurrences, key=lambda pair: -pair[1].severity)
    findings = [finding for _, finding in ordered]
    levels = sorted({finding.severity for finding in findings}, reverse=True)
    view = {
        "id": plugin_id,
        "name": "Findings without a plugin ID",
        "family": "",
        "synopsis": "",
        "solution": "",
        "cves": sorted({cve for finding in findings for cve in finding.cves}),
        "occurrences": ordered,
        "asset_count": len({asset.id for asset, _ in ordered}),
        "levels": levels,
        "max_level": levels[0],
    }
    if plugin_id is not None:
        view["name"] = next((finding.name for finding in findings if finding.name), f"Plugin {plugin_id}")
        for attribute in ("family", "synopsis", "solution"):
            view[attribute] = next(
                (value for finding in findings if (value := getattr(finding, attribute))), ""
            )
    return view


def detect_technologies(finding: Finding) -> list[str]:
    """Return the list of known technology names detected in one finding."""
    haystacks = [finding.name, finding.family, finding.service, finding.plugin_output]
    haystacks.extend(finding.cpe)
    haystack = " ".join(haystacks)
    return [name for name, pattern in TECH_PATTERNS if pattern.search(haystack)]


def technology_view(assets: list[dict]) -> list[dict]:
    """Aggregate detected technologies across all assets.

    Returns a list of dicts sorted by asset count (desc) then name, each with
    ``name``, ``asset_count``, ``assets`` (list of asset names) and
    ``endpoints`` (list of ``port/protocol`` strings where seen).
    """
    tech_assets: dict[str, dict[str, set[str]]] = defaultdict(lambda: {"assets": set(), "endpoints": set()})
    for row in assets:
        asset_name = row["asset"].name
        for finding in row["findings"]:
            for tech in detect_technologies(finding):
                entry = tech_assets[tech]
                entry["assets"].add(asset_name)
                if finding.port:
                    endpoint = f"{finding.port}/{finding.protocol}" if finding.protocol else str(finding.port)
                    entry["endpoints"].add(endpoint)

    technologies = [
        {
            "name": name,
            "asset_count": len(data["assets"]),
            "assets": sorted(data["assets"]),
            "endpoints": sorted(data["endpoints"]),
        }
        for name, data in tech_assets.items()
    ]
    technologies.sort(key=lambda t: (-cast(int, t["asset_count"]), cast(str, t["name"]).casefold()))
    return technologies


def report_view(scan: Scan) -> dict:
    occurrences: dict[int, list[tuple[Asset, Finding]]] = defaultdict(list)
    unidentified: list[tuple[Asset, Finding]] = []
    totals: Counter[int] = Counter()
    assets = sorted(
        (asset_view(asset) for asset in scan.assets),
        key=lambda row: (-row["priority_count"], -row["risk_count"], row["asset"].name.casefold()),
    )
    for row in assets:
        for finding in row["findings"]:
            matching = unidentified if finding.plugin_id is None else occurrences[finding.plugin_id]
            matching.append((row["asset"], finding))
            totals[finding.severity] += 1

    plugins = sorted(
        (plugin_view(plugin_id, items) for plugin_id, items in occurrences.items()),
        key=lambda row: (-row["max_level"], -row["asset_count"], -len(row["occurrences"]), row["id"]),
    )
    top_plugins = [row for row in plugins if row["max_level"] in VULNERABILITY_LEVELS][:5]
    if unidentified:
        plugins.append(plugin_view(None, unidentified))
    total = sum(totals.values())-totals[1]

    # Severity Distribution
    # ---------------------
    distribution = []
    cumulative = 0
    #for level in reversed(range(len(SEVERITIES))):
    for level in reversed(VULNERABILITY_LEVELS):
        count = totals[level]
        start = 100 * cumulative / total if total else 0
        cumulative += count
        end = 100 * cumulative / total if total else 0
        distribution.append({"level": level, "count": count, "start": start, "end": end})

    return {
        "scan": scan,
        "assets": assets,
        "plugins": plugins,
        "technologies": technology_view(assets),
        "plugin_count": len(occurrences),
        "unidentified_count": len(unidentified),
        "top_plugins": top_plugins,
        "info_count": totals[1],
        "unknown_count": totals[0],
        "distribution": distribution,
        "total": total,
        "risk_count": sum(totals[level] for level in VULNERABILITY_LEVELS),
        "affected_count": sum(row["risk_count"] > 0 for row in assets),
        "priority_count": totals[4] + totals[5],
        "severities": SEVERITIES,
    }


def write_report(scan: Scan, output: Path) -> None:
    environment = Environment(
        loader=PackageLoader("nessus_scan_report", package_path=""),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template("templates/report.html.j2")
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=output.parent, delete=False
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(template.render(**report_view(scan)))
        temporary_path.replace(output)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Nessus XML export")
    parser.add_argument("-o", "--output", type=Path, help="HTML destination (default: source with .html)")
    parser.add_argument("--report", type=int, help="1-based Report index in a multi-report export")
    args = parser.parse_args()
    output = args.output or args.source.with_suffix(".html")

    try:
        if args.report is not None and args.report < 1:
            raise ValueError("--report must be at least 1.")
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

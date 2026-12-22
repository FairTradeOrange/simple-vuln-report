"""Read Nessus XML files and in-memory exports using the same streaming parser."""

import re
from collections.abc import Iterable
from io import BytesIO
from ipaddress import ip_address
from pathlib import Path
from typing import BinaryIO
from xml.etree.ElementTree import Element

from defusedxml.ElementTree import iterparse

from nessus_core.enums import Severity
from nessus_core.models import Asset, Finding, Scan

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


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


def cpe_values(tags: Iterable[Element]) -> tuple[str, ...]:
    return tuple(sorted({
        line.strip()
        for tag in tags
        for line in (tag.text or "").splitlines()
        if line.strip()
    }))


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
    vpr = score(field(item, "vpr_score"))
    if vpr is None:
        vpr = score(field(item, "vulnerability_priority_rating"))

    return Finding(
        plugin_id=plugin_id,
        name=item.get("pluginName", "").strip() or field(item, "plugin_name"),
        family=item.get("pluginFamily", "").strip(),
        severity=Severity(severity) if severity is not None else Severity.UNKNOWN,
        port=integer(item.get("port", ""), 0, 65_535),
        protocol=item.get("protocol", "").strip().lower(),
        service=item.get("svc_name", "").strip(),
        cves=tuple(sorted(cves)),
        cpe=cpe_values(item.findall("cpe")),
        asset_inventory=field(item, "asset_inventory").casefold() in {"true", "1", "yes"},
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
        cpe=cpe_values(
            tag for tag in host.findall("HostProperties/tag")
            if re.fullmatch(r"cpe(?:-[0-9]+)?", tag.get("name", ""))
        ),
        findings=tuple(read_finding(item) for item in host.findall("ReportItem")),
    )


def parse_scan(source: Path, report_number: int | None = None) -> Scan:
    with source.open("rb") as stream:
        return _parse_stream(stream, source.name, report_number)


def _parse_stream(stream: BinaryIO, source: str, report_number: int | None) -> Scan:
    """Read one direct Report, releasing each processed host from the XML tree."""
    if report_number is not None and report_number < 1:
        raise ValueError("--report must be at least 1.")
    stack: list[Element] = []
    report_count = 0
    selected = report_number or 1
    name = ""
    assets: list[Asset] = []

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
    return Scan(name or Path(source).stem, source, tuple(assets))


class NessusXMLParser:
    """File and byte-oriented entry points returning the same Scan model."""

    def can_handle(self, path: str) -> bool:
        return path.lower().endswith((".nessus", ".xml"))

    def parse(self, xml_bytes: bytes, report_number: int | None = None) -> Scan:
        return _parse_stream(BytesIO(xml_bytes), "export.nessus", report_number)

    def parse_report(self, path: str | Path, report_number: int | None = None) -> Scan:
        return parse_scan(Path(path), report_number)

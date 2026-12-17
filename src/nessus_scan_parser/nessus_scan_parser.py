from pathlib import Path
from typing import Any, Optional

from defusedxml import ElementTree as ET

from nessus_core.enums import severity_from_str
from nessus_core.models import Finding, ParsedHost, ParsedResult, Severity


def _to_int(v: Optional[str]) -> Optional[int]:
    try:
        return int(v) if v not in (None, "",) else None
    except ValueError:
        return None

def _to_float(v: Optional[str]) -> Optional[float]:
    try:
        return float(v) if v not in (None, "",) else None
    except ValueError:
        return None

class NessusXMLParser:
    """
    Parser for Nessus XML scan reports.

    This class is responsible for parsing Nessus XML reports and extracting relevant
    information into structured data. The main purpose of the parser is to convert
    the XML data into a more manageable format suitable for further analysis or
    processing. It extracts host information, vulnerabilities, and their associated
    details from the XML structure.

    The parser supports recognizing findings, calculating summary statistics, and
    aggregating relevant information about hosts and their vulnerabilities.
    """
    _XPATH_REPORT_HOST = ".//ReportHost"
    _XPATH_HOST_PROPS_TAG = "./HostProperties/tag"
    _XPATH_REPORT_ITEM = "./ReportItem"

    def can_handle(self, path: str) -> bool:
        return path.endswith((".nessus", ".xml"))

    def parse(self, xml_bytes: bytes) -> ParsedResult:
        root = ET.fromstring(xml_bytes)
        findings: list[Finding] = []
        hosts: list[ParsedHost] = []

        for host in root.findall(self._XPATH_REPORT_HOST):
            host_name = host.get("name") or ""
            props = self._parse_host_properties(host)

            ip = props.get("host-ip", "") or ""
            fqdn = props.get("host-fqdn", "") or ""
            os_name = props.get("operating-system", "") or ""

            #hosts.append(ParsedHost(ip=ip, hostname=host_name or fqdn or None, os=os_name or None))
            # Prefer FQDN:
            hosts.append(ParsedHost(ip=ip, hostname=fqdn or host_name or None, os=os_name or None))


            for report_item in host.findall(self._XPATH_REPORT_ITEM):
                finding = self._parse_finding(
                    report_item=report_item,
                    host_name=host_name,
                    ip=ip,
                    fqdn=fqdn,
                    os_name=os_name,
                )
                findings.append(finding)

        total_findings = len(findings)
        total_hosts = len(hosts)
        hosts_with_high = len({f.host for f in findings if f.severity >= Severity.HIGH})

        return ParsedResult(
            summary_total_findings=total_findings,
            summary_total_hosts=total_hosts,
            summary_hosts_with_vulnerabilities=hosts_with_high,
            findings=findings,
            hosts=hosts,
        )

    def _parse_host_properties(self, host) -> dict[str, str]:
        """
        Build a normalized map of host properties from HostProperties/tag entries.
        Empty names are ignored.
        """
        props: dict[str, str] = {}
        for tag in host.findall(self._XPATH_HOST_PROPS_TAG):
            name = tag.get("name") or ""
            value = (tag.text or "").strip()
            if name:
                props[name] = value
        return props

    def _parse_finding(
        self,
        *,
        report_item,
        host_name: str,
        ip: str,
        fqdn: str,
        os_name: str,
    ) -> Finding:
        severity = severity_from_str(report_item.get("severity", "0"))
        plugin_id = _to_int(report_item.get("pluginID"))
        plugin_name = report_item.get("pluginName", "") or ""
        port = _to_int(report_item.get("port"))
        protocol = report_item.get("protocol", None)

        cvss = self._parse_cvss(report_item)
        description_text = (report_item.findtext("description") or "").strip() or None
        solution_text = (report_item.findtext("solution") or "").strip() or None

        return Finding(
            host=self._select_host_identifier(host_name, fqdn, ip),
            ip=ip,
            name=plugin_name,
            severity=severity,
            cvss=cvss,
            port=port,
            proto=protocol,
            plugin_id=plugin_id,
            fqdn=fqdn or None,
            os=os_name or None,
            description=description_text,
            solution=solution_text,
        )

    def _parse_cvss(self, report_item) -> Optional[float]:
        """
        Prefer CVSS v3 base score; fallback to v2. Returns None if missing/invalid.
        """
        raw = (
            report_item.findtext("cvss3_base_score")
            or report_item.findtext("cvss_base_score")
            or ""
        ).strip()
        return _to_float(raw)

    def _select_host_identifier(self, host_name: str, fqdn: str, ip: str) -> str:
        """
        Select a stable, user-friendly host identifier with sensible fallbacks.
        """
        return host_name or fqdn or ip

    def parse_report(self,path: str | Path) -> dict[str, Any]:
        root = ET.parse(path).getroot()  # <NessusClientData_v2>
        assert root is not None
        pol = root.find("Policy")
        rep = root.find("Report")

        def text(node, tag, default=""):
            x = node.find(tag) if node is not None else None
            return x.text.strip() if x is not None and x.text else default
        report: dict[str, Any] = {
            "name": rep.get("name") if rep is not None else "",
            "policy": {
                "name": text(pol, "policyName"),
                "owner": text(pol, "policyOwner"),
            },
            "hosts": [],
            "findings": [],
        }

        if rep is not None:
            for rh in rep.findall("ReportHost"):
                host = {"name": rh.get("name", ""), "props": {}, "items": []}
                for tag in rh.findall("./HostProperties/tag"):
                    k = tag.get("name");
                    v = tag.text or ""
                    if k: host["props"][k] = v
                for ri in rh.findall("ReportItem"):
                    item = {
                        "plugin_id": ri.get("pluginID"),
                        "plugin_name": ri.get("pluginName"),
                        "port": ri.get("port"),
                        "svc": ri.get("svc_name"),
                        "protocol": ri.get("protocol"),
                        "severity": int(ri.get("severity", "0")),
                        "cvss_base": (ri.findtext("cvss3_base_score") or
                                      ri.findtext("cvss_base_score")),
                        "risk_factor": ri.findtext("risk_factor"),
                        "synopsis": ri.findtext("synopsis"),
                        "description": ri.findtext("description"),
                        "solution": ri.findtext("solution"),
                        "see_also": [x.text for x in ri.findall("see_also")] or [],
                        "cve": [x.text for x in ri.findall("cve")] or [],
                        "output": ri.findtext("plugin_output"),
                    }
                    host["items"].append(item)
                    report["findings"].append({**item, "host": host["name"]})
                report["hosts"].append(host)
        # optionale Aggregationen
        sev_count = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
        for f in report["findings"]:
            sev_count[int(f["severity"])] += 1
        report["kpis"] = {"by_severity": sev_count, "total_findings": len(report["findings"])}
        return report
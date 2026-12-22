"""Aggregate shared scan objects for the report template."""

import re
from collections import Counter, defaultdict
from typing import cast

from nessus_core.enums import SEVERITY_LABEL, VULNERABILITY_LEVELS, Severity
from nessus_core.models import Asset, Finding, Scan
from nessus_scan_report.remediation import remediation_view

# Known technologies mapped to patterns matched against plugin names, CPE
# identifiers, service names and plugin output text.  Patterns are matched
# case-insensitively; one finding may mention multiple technologies.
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
        "priority_count": levels[Severity.HIGH] + levels[Severity.CRITICAL],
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
    tech_assets: dict[str, dict[int, str]] = defaultdict(dict)
    endpoints: dict[str, set[str]] = defaultdict(set)
    for row in assets:
        asset = row["asset"]
        for finding in row["findings"]:
            for tech in detect_technologies(finding):
                tech_assets[tech][asset.id] = asset.name
                if finding.port:
                    endpoint = f"{finding.port}/{finding.protocol}" if finding.protocol else str(finding.port)
                    endpoints[tech].add(endpoint)

    technologies = [
        {
            "name": name,
            "asset_count": len(names),
            "assets": sorted(names.values()),
            "endpoints": sorted(endpoints[name]),
        }
        for name, names in tech_assets.items()
    ]
    technologies.sort(key=lambda t: (-cast(int, t["asset_count"]), cast(str, t["name"]).casefold()))
    return technologies


def report_view(scan: Scan) -> dict:
    occurrences: dict[int, list[tuple[Asset, Finding]]] = defaultdict(list)
    unidentified: list[tuple[Asset, Finding]] = []
    totals: Counter[Severity] = Counter()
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
    total = sum(totals[level] for level in VULNERABILITY_LEVELS)

    # Severity Distribution
    # ---------------------
    distribution = []
    cumulative = 0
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
        "remediation": remediation_view(scan),
        "plugin_count": len(occurrences),
        "unidentified_count": len(unidentified),
        "top_plugins": top_plugins,
        "info_count": totals[Severity.INFO],
        "unknown_count": totals[Severity.UNKNOWN],
        "distribution": distribution,
        "total": total,
        "risk_count": total,
        "affected_count": sum(row["risk_count"] > 0 for row in assets),
        "priority_count": totals[Severity.HIGH] + totals[Severity.CRITICAL],
        "severities": SEVERITY_LABEL,
    }

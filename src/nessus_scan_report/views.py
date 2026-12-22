"""Aggregate shared scan objects for the report template."""

from collections import Counter, defaultdict

from nessus_core.enums import SEVERITY_LABEL, VULNERABILITY_LEVELS, Severity
from nessus_core.models import Asset, Finding, Scan
from nessus_scan_report.remediation import remediation_view
from nessus_scan_report.technologies import technology_groups, technology_view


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

    technologies = technology_view(scan)
    return {
        "scan": scan,
        "assets": assets,
        "plugins": plugins,
        "technologies": technologies,
        "tech_groups": technology_groups(technologies),
        "tech_categories": sorted({tech["category"] for tech in technologies}),
        "tech_sources": sorted({source for tech in technologies for source in tech["sources"]}),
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

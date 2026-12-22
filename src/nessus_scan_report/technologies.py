"""Build a passive product inventory from a single Nessus export."""

import re
from collections import defaultdict
from dataclasses import dataclass
from itertools import chain
from urllib.parse import unquote

from nessus_core.models import Asset, Finding, Scan

# Known technologies mapped to patterns matched against plugin names,
# service names and plugin output text.  Patterns are matched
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


CATEGORIES = {
    "Web server": ("nginx", "Apache HTTP Server", "Microsoft IIS", "Lighttpd", "Caddy"),
    "Application server": ("Apache Tomcat", "ColdFusion"),
    "Runtime": ("PHP", "Node.js", "ASP.NET"),
    "Database": ("MySQL", "MariaDB", "PostgreSQL", "Redis", "MongoDB", "Microsoft SQL Server",
                 "Oracle Database", "Elasticsearch"),
    "Web application": ("phpMyAdmin", "GitLab", "Gitea", "Jenkins", "WordPress", "Drupal",
                        "Joomla", "SharePoint", "Confluence", "Jira"),
    "Network service": ("OpenSSH", "ISC BIND", "Samba", "vsftpd", "ProFTPD"),
    "Mail": ("Postfix", "Dovecot", "Exim", "Microsoft Exchange"),
    "Infrastructure": ("Docker", "Kubernetes", "VMware ESXi", "RabbitMQ"),
    "Proxy": ("HAProxy", "Varnish", "Traefik"),
    "Library": ("OpenSSL",),
}
CATEGORY = {name: category for category, names in CATEGORIES.items() for name in names}
PRODUCTS = {name.casefold().replace(" ", "_"): name for name in CATEGORY}
PRODUCTS.update({"http_server": "Apache HTTP Server", "httpd": "Apache HTTP Server",
                 "iis": "Microsoft IIS", "tomcat": "Apache Tomcat", "node.js": "Node.js"})


@dataclass(frozen=True)
class Observation:
    asset: Asset
    source: str
    finding: Finding | None = None
    vendor: str = ""
    version: str = ""
    evidence: str = ""


def parse_cpe(value: str) -> tuple[str, str, str, str] | None:
    """Extract inventory fields from CPE URI and formatted string bindings."""
    # Nessus can append a display label to a CPE, even when no version is present.
    value = value.partition("->")[0].strip()
    if value.startswith("cpe:/"):
        fields = [unquote(field) for field in value[5:].split(":", 4)]
    elif value.startswith("cpe:2.3:"):
        fields = [re.sub(r"\\(.)", r"\1", field)
                  for field in re.split(r"(?<!\\):", value[8:], maxsplit=4)]
    else:
        return None
    if len(fields) < 3 or fields[0] not in ("a", "o", "h") or fields[2] in ("", "-", "*"):
        return None
    part, vendor, product = fields[:3]
    version = fields[3] if len(fields) > 3 else ""
    return part, vendor if vendor not in ("*", "-") else "", product, version if version not in ("*", "-") else ""


def observations(asset: Asset):
    """Prefer a structured product match over a text match in the same finding."""
    for finding in chain((None,), asset.findings):
        structured = set()
        has_os = False
        for value in (finding.cpe if finding else asset.cpe):
            parsed = parse_cpe(value)
            if not parsed:
                continue
            part, vendor, product, version = parsed
            has_os |= part == "o"
            name = " ".join(product.replace("_", " ").split())
            if not name:
                continue
            if part == "a":
                name = PRODUCTS.get(name.casefold().replace(" ", "_"), name)
            category = {"o": "Operating system", "h": "Hardware"}.get(part, CATEGORY.get(name, "Application"))
            if vendor.casefold() == "ietf":
                category = "Standard"
            structured.add(name)
            source = "Plugin CPE" if finding else "Host CPE"
            yield name, category, Observation(asset, source, finding, vendor, version, value)

        if finding is None:
            if asset.os and not has_os:
                yield asset.os, "Operating system", Observation(asset, "Host OS", evidence=asset.os)
            continue

        fields = (("Plugin metadata", finding.name), ("Service", finding.service),
                  ("Plugin output", finding.plugin_output), ("Plugin metadata", finding.family))
        for name, pattern in TECH_PATTERNS:
            if name in structured:
                continue
            for source, text in fields:
                if pattern.search(text):
                    yield name, CATEGORY[name], Observation(asset, source, finding)
                    break


def product_label(name: str, rows: list[Observation]) -> str:
    """Prefer a readable CPE label only when it names this product."""
    if name not in CATEGORY:
        for row in rows:
            label = row.evidence.partition("->")[2].strip()
            if label and label.casefold() in (name.casefold(), f"{row.vendor} {name}".casefold()):
                return label
    return name


def technology_view(scan: Scan) -> list[dict]:
    groups = defaultdict(list)
    names = {}
    for asset in scan.assets:
        for name, category, observation in observations(asset):
            # Keep unrelated, uncatalogued products from different vendors separate.
            vendor_key = "" if name in CATEGORY else observation.vendor.casefold()
            identity = name.casefold(), category, vendor_key
            names.setdefault(identity, name)
            groups[identity].append(observation)

    technologies = []
    used_ids = set()
    for identity, rows in sorted(groups.items()):
        name = names[identity]
        _, category, _ = identity
        slug = re.sub("[^a-z0-9]+", "-", name.lower()).strip("-")[:64] or "product"
        key = slug
        suffix = 1
        while key in used_ids:
            suffix += 1
            key = f"{slug}-{suffix}"
        used_ids.add(key)

        assets = {row.asset.id: row.asset for row in rows}
        versions = defaultdict(set)
        known = set()
        endpoints = set()
        for row in rows:
            if row.version:
                versions[row.version].add(row.asset.id)
                known.add(row.asset.id)
            if row.finding and row.finding.port:
                port = str(row.finding.port)
                endpoints.add(port + "/" + row.finding.protocol if row.finding.protocol else port)
        technologies.append({
            "id": key, "name": product_label(name, rows), "category": category,
            "vendors": sorted({row.vendor.casefold(): row.vendor for row in rows if row.vendor}.values()),
            "versions": {v: len(ids) for v, ids in sorted(versions.items())},
            "unknown_count": len(assets) - len(known),
            "asset_count": len(assets),
            "assets": list(assets.values()),
            "endpoints": sorted(endpoints),
            "sources": sorted({row.source for row in rows}),
            "observations": rows,
        })
    return sorted(technologies, key=lambda tech: (-tech["asset_count"], tech["name"].casefold()))


def technology_groups(technologies: list[dict]) -> list[list[dict]]:
    """Collapse shared deployments visually without pooling product evidence or versions."""
    groups = defaultdict(list)
    for tech in technologies:
        if not tech["vendors"]:
            # Text hints alone do not identify a common vendor.
            groups[tech["id"]].append(tech)
            continue
        locations = frozenset(
            (row.asset.id, row.finding.port if row.finding else None,
             row.finding.protocol if row.finding else "")
            for row in tech["observations"]
        )
        groups[frozenset(v.casefold() for v in tech["vendors"]), locations].append(tech)
    return list(groups.values())

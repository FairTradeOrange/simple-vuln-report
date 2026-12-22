"""Group exported guidance while retaining every underlying finding."""

from collections import defaultdict
from dataclasses import dataclass

from nessus_core.enums import VULNERABILITY_LEVELS, Severity
from nessus_core.models import Asset, Finding, Scan


@dataclass(frozen=True)
class RemediationGroup:
    solution: str | None
    occurrences: list[tuple[Asset, Finding]]
    asset_count: int
    max_level: Severity

    @classmethod
    def from_occurrences(cls, solution: str | None, items: list[tuple[Asset, Finding]]) -> "RemediationGroup":
        ordered = sorted(items, key=lambda pair: -pair[1].severity)
        return cls(solution, ordered, len({asset.id for asset, _ in items}), ordered[0][1].severity)


def remediation_view(scan: Scan) -> dict:
    groups: dict[str, list[tuple[Asset, Finding]]] = defaultdict(list)
    missing = []
    for asset in scan.assets:
        for finding in asset.findings:
            if finding.severity not in VULNERABILITY_LEVELS:
                continue
            # Normalize whitespace only. Case, versions and punctuation can change a fix.
            key = " ".join(finding.solution.split())
            if key.casefold() in {"", "n/a", "na", "none", "not applicable"}:
                missing.append((asset, finding))
            else:
                groups[key].append((asset, finding))

    actions = [
        RemediationGroup.from_occurrences(items[0][1].solution, items)
        for items in groups.values()
    ]
    actions.sort(key=lambda action: (-action.max_level, -action.asset_count, -len(action.occurrences)))
    return {
        "actions": actions,
        "missing": RemediationGroup.from_occurrences(None, missing) if missing else None,
        "missing_count": len(missing),
    }

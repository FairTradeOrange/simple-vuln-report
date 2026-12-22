from enum import IntEnum


class Severity(IntEnum):
    """Severity levels for vulnerability findings."""

    UNKNOWN = -1
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

VULNERABILITY_LEVELS = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)

SEVERITY_LABEL = {
    Severity.UNKNOWN: "Unknown",
    Severity.INFO: "Info",
    Severity.LOW: "Low",
    Severity.MEDIUM: "Medium",
    Severity.HIGH: "High",
    Severity.CRITICAL: "Critical",
}

SEVERITY_SORT = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.UNKNOWN]

def cvss_to_severity(cvss: float | str) -> Severity:
    """CVSS v3/v3.1 Schwellenwerte → Severity (NVD-konform). None/invalid → INFO."""
    try:
        # convert to float, if possible
        x = float(cvss)
    except (TypeError, ValueError):
        return Severity.INFO
    if x <= 0:
        return Severity.INFO
    if x <= 3.9:
        return Severity.LOW
    if x <= 6.9:
        return Severity.MEDIUM
    if x <= 8.9:
        return Severity.HIGH
    if x <= 10.0:
        return Severity.CRITICAL
    # out-of-range absichern
    return Severity.INFO

def severity_from_str(s: str) -> Severity:
    """Akzeptiert '0..4', 'info..critical' (case-insens.), sonst UNKNOWN."""
    if s is None:
        return Severity.UNKNOWN
    try:
        i = int(s)
        if i in range(0, 5):
            return Severity(i)
    except (TypeError, ValueError):
        pass
    s = str(s).strip().lower()
    mapping = {
        "info": Severity.INFO,
        "information": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "med": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
        "crit": Severity.CRITICAL,
    }
    return mapping.get(s, Severity.UNKNOWN)

from dataclasses import dataclass

@dataclass(frozen=True)
class Endpoint:
    name: str
    method: str
    template: str  # kanonisch

    def format_path(self, **path_vars) -> str:
        return self.template.format(**path_vars)

# Sammlung
SCANS_LIST            = Endpoint("SCANS_LIST", "GET",  "/scans")
FOLDERS_LIST          = Endpoint("FOLDERS_LIST", "GET", "/folders")
SCAN_DETAILS          = Endpoint("SCAN_DETAILS", "GET", "/scans/{scan_id}")
EXPORT_REQUEST        = Endpoint("EXPORT_REQUEST", "POST","/scans/{scan_id}/export")
EXPORT_STATUS         = Endpoint("EXPORT_STATUS", "GET", "/scans/{scan_id}/export/{file_id}/status")
EXPORT_DOWNLOAD       = Endpoint("EXPORT_DOWNLOAD","GET","/scans/{scan_id}/export/{file_id}/download")
SCAN_HISTORY_LIST     = Endpoint("SCAN_HISTORY_LIST", "GET","/scans/{scan_id}/history")
SCAN_HISTORY_DETAILS  = Endpoint("SCAN_HISTORY_DETAILS","GET","/scans/{scan_id}/history/{history_id}")

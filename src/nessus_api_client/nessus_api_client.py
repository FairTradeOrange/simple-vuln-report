import json
from typing import Optional

from requests import Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from nessus_core.errors import RemoteAPIError
from nessus_core.models import ScanFolder, ScanHistory, ScanSummary


def build_session(ca_bundle: str | None = None, timeout: float = 30.0) -> Session:
    s = Session()
    retry = Retry(
        total=5, backoff_factor=0.3,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET","POST"])
    )
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.verify = ca_bundle if ca_bundle else True
    s.headers.update({"Content-Type":"application/json"})
    # Optional Default-Timeout via wrapper:
    # s.request = _with_default_timeout(s.request, timeout)
    return s

def _with_default_timeout(request_func, timeout):
    def wrapper(method, url, **kwargs):
        if "timeout" not in kwargs:
            kwargs["timeout"] = timeout
        return request_func(method, url, **kwargs)
    return wrapper



class NessusClient:
    """
    Client for interacting with the Nessus API.

    This class provides methods to interact with the Nessus API for managing scans,
    folders, and exporting scan results. It requires authentication using an access
    key and secret key, and communicates via HTTP using a provided session object.

    :ivar base_url: The base URL of the Nessus API, without a trailing slash.
    :type base_url: str
    :ivar session: The HTTP session used for API requests, configured with the
        necessary headers for authentication.
    :type session: Session
    """

    #def __init__(self, base_url: str, http: HttpClient): # neuer Client Test
    def __init__(self, base_url: str, access_key: str, secret_key: str, session: Session):
        self.base_url = base_url.rstrip("/")
        self.session  = session
        #self.http = http # neuer Client Test
        self.session.headers.update({
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}"
        })

    def list_scans(self) -> list[ScanSummary]:
        r = self.session.get(f"{self.base_url}/scans")
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=f"{self.base_url}/scans", body=r.text)
        scans = r.json().get("scans", [])
        return [
            ScanSummary(
                id=s["id"], name=s.get("name",""),
                status=s.get("status"), owner=s.get("owner"),
                created=s.get("creation_date"), last_modified=s.get("last_modification_date"),
                folder_id=s.get("folder_id")  # ensure filtering by subnet works
            )
            for s in scans
        ]

    def list_folders(self) -> list[ScanFolder]:
        r = self.session.get(f"{self.base_url}/folders")
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=f"{self.base_url}/folders", body=r.text)
        folders = r.json().get("folders", [])
        return [
            ScanFolder(
                id=s["id"], name=s.get("name", ""),
                unread_count=s.get("unread_count"), type=s.get("type"),
            )
            for s in folders
        ]

    def list_history(self, scan_id: int) -> list[ScanHistory]:
        r = self.session.get(f"{self.base_url}/scans/{scan_id}/history")
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=f"{self.base_url}/scans/{scan_id}/history", body=r.text)
        history = r.json().get("history", [])
        return [
            ScanHistory(
                history_id=h["id"],
                status=h.get("status"),
                creation_date=h.get("creation_date"),
                uuid=h.get("uuid"),
                last_modified=h.get("last_modification_date"),
            )
            for h in history
        ]

    def scan_details(self, scan_id: int, history_id: Optional[int] = None, limit: Optional[int] = None) -> dict:
        """
        Returns details for the given scan.

        HTTP REQUEST: GET /scans/{scan_id}

        Path Parameters
        :param scan_id: Identifier of the scan to retrieve.

        Query Parameters
        :param history_id: Optional ID of the scan history to retrieve. If not provided, the latest scan results are returned.
        :param limit: Optional maximum number of hosts to include in the response. Default is 1000.
        :return:
        """
        params = {}
        if history_id is not None:
            params["history_id"] = history_id
        if limit is not None:
            params["limit"] = limit

        url = f"{self.base_url}/scans/{scan_id}"
        r = self.session.get(url, params=params or None)
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        return r.json()


    #def request_export(self, scan_id: int, *, format: str = "nessus", chapters: str = "vuln_hosts_summary") -> int:
    def request_export(self, scan_id: int, *, export_format: str = "nessus", chapters: Optional[str] = "vuln_hosts_summary",
                       history_id: Optional[int] = None) -> int:
        """
        Request an export for a scan in the given format.

        HTTP REQUEST: POST /scans/{scan_id}/export

        This is a thin wrapper around the ``/scans/{id}/export`` endpoint.  Nessus
        supports multiple export formats such as ``nessus`` (XML) and ``html``.
        By default the existing behaviour of exporting to the ``.nessus`` format is
        preserved.  The ``chapters`` parameter is kept for compatibility with the
        Nessus API which requires it for certain formats (e.g. HTML).

        Parameters
        ----------

        Path Parameters:
        :param scan_id: Identifier of the scan to export.

        Query Parameters:
        :param history_id: Optional ID of the scan history to export. If not provided, the latest scan results are exported.

        Request Payload
        :param export_format:  The file format to use (``"nessus"``, ``"html"``, ``"pdf"``, ``"csv"``, or ``"db"``).
        :param chapters: [DEPRECATED] The chapters to include in the export (expecting a semi-colon delimited string comprised of some combination of the following options: ``"vuln_hosts_summary"``, ``"vuln_by_host"``, ``"compliance_exec"``, ``"remediations"``, ``"vuln_by_plugin"``, ``"compliance"``)
        :param filters: An object containing filters to apply to the exported scan report.
        :param filter.search_type: The type of search to be used (``"and"`` , ``"or"`` ).
        :param template_id: The identifier integer of the template to be used.

        Filters are used as an optional payload parameter filters, and are passed as an object:

        filters: {
            "filter.FILTER_NUMBER.quality`": operator,
            "filter.FILTER_NUMBER.filter": identifier,
            "filter.FILTER_NUMBER.value": value,
            "filter.search_type": identifier
        }

        Example:

        filters: {
            "filter.0.quality":"gt",
            "filter.0.filter":"cvss_base_score",
            "filter.0.value":"2",
            "filter.1.quality":"date-gt",
            "filter.1.filter":"plugin_modification_date",
            "filter.1.value":"2011-02-01",
            "filter.search_type":"and"
        }

        :return: ID of the generated export file.
        """
        payload = {"format": export_format}
        if chapters is not None:
            payload["chapters"] = chapters
        if history_id is not None:
            payload["history_id"] = f"{history_id}"
        url = f"{self.base_url}/scans/{scan_id}/export"
        r = self.session.post(url, data=json.dumps(payload))
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        result = r.json()
        if "file" not in result:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        return result["file"]

    def export_status(self, scan_id: int, file_id: int) -> str:
        """
        Check the file status of an exported scan. When an export has been requested,
         it is necessary to poll this endpoint until a "ready" status is returned,
         at which point the file is complete and can be downloaded using the export download endpoint.

        HTTP REQUEST: GET /scans/{scan_id}/export/{file_id}/status

        :param scan_id : integer
            1. The ID of the scan to check the export status for.
        :param file_id: integer
            2. The ID of the export file to check the status for.  (Included in response from /scans/{scan_id}/export).
        :return: "status": {string}
        """

        # neuer Client Test
        #path = endpoints.EXPORT_STATUS.format_path(scan_id=scan_id, file_id=file_id)
        #return self.s.get_json(
        #    path,
        #    endpoint_template=endpoints.EXPORT_STATUS.template,
        #    path_vars={"scan_id": scan_id, "file_id": file_id},
        #)
        url = f"{self.base_url}/scans/{scan_id}/export/{file_id}/status"
        r = self.session.get(url)
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        result = r.json()
        if "status" not in result:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        return result["status"]

    def download_export(self, scan_id: int, file_id: int) -> bytes:
        """
        Download the exported scan file.

        HTTP REQUEST: GET /scans/{scan_id}/export/{file_id}/download

        :param scan_id : integer
            1. The ID of the scan to download the export from.
        :param file_id: integer
            2. The ID of the export file to download.  (Included in response from /scans/{scan_id}/export).
        :return:
        """

        url = f"{self.base_url}/scans/{scan_id}/export/{file_id}/download"
        r = self.session.get(url)
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        return r.content

    #def list_scan_history(self, scan_id: int) -> List[int]:
    #    """
    #    Retrieve the history entries for a specific scan.

#        :param scan_id: ID of the scan.
 #       :return: List of history IDs.
  #      """
   #     r = self.session.get(f"{self.base_url}/scans/{scan_id}/history")
    ##    if r.status_code != 200:
    #        raise RemoteAPIError(f"GET /scans/{scan_id}/history -> {r.status_code}")
    #    history = r.json().get("history", [])
    #    return [h.get("id") or h.get("history_id") for h in history]

    def list_scan_history(self, scan_id: int) -> list[ScanHistory]:
        url = f"{self.base_url}/scans/{scan_id}/history"
        r = self.session.get(url)
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)
        history = r.json().get("history", [])
        return [
            ScanHistory(
                history_id=h.get("history_id") or h.get("id"),
                uuid=h.get("uuid"),
                status=h.get("status"),
                creation_date=h.get("creation_date"),
                last_modified=h.get("last_modification_date"),
            )
            for h in history
        ]

    def get_history_detail(self, scan_id: int, history_id: int) -> tuple[Optional[int], Optional[str]]:
        """
        Retrieve timestamp and status for a specific history entry.

        :param scan_id: ID of the scan.
        :param history_id: ID of the history entry.
        :return: Tuple of (timestamp, status).
        """
        url = f"{self.base_url}/scans/{scan_id}/history/{history_id}"
        r = self.session.get(url)
        if r.status_code != 200:
            raise RemoteAPIError(status=r.status_code, url=url, body=r.text)

        response = r.json()
        info = response.get("history", response)

        # Some Nessus versions return a history collection instead of one object.
        if isinstance(info, list):
            info = next(
                (
                    item for item in info
                    if isinstance(item, dict)
                    and (item.get("id") == history_id or item.get("history_id") == history_id)
                ),
                {},
            )
        if not isinstance(info, dict):
            info = {}

        timestamp = (
            info.get("last_modification_date")
            or info.get("creation_date")
            or info.get("timestamp")
        )
        status = info.get("status")
        return timestamp, status
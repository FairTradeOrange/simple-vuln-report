class TLSValidationError(Exception): ...
class ExportTimeoutError(Exception): ...

class RemoteAPIError(Exception):
    def __init__(self, status: int, url: str, body: str):
        super().__init__(f"HTTP {status} for {url}: {body[:300]}")
        self.status, self.url, self.body = status, url, body
       
class ApiError(Exception):
    """Basisfehler für API‑Probleme."""



class AuthError(ApiError):
    pass

class NotFound(ApiError):
    pass

class RateLimited(ApiError):
    pass

class ServerError(ApiError):
    pass
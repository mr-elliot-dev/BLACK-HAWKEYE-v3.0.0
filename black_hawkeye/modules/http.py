"""HTTP response and security-header inspection."""

from __future__ import annotations

import urllib.error
import urllib.request

from black_hawkeye.config import ScanConfig
from black_hawkeye.models import Finding, ScanResult

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "Clickjacking protection",
    "referrer-policy": "Referrer Policy",
}


def run(target: str, result: ScanResult, config: ScanConfig) -> None:
    """Fetch a small response from HTTPS then HTTP, without following redirects."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/"
        request = urllib.request.Request(url, headers={"User-Agent": config.user_agent}, method="GET")
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=config.timeout) as response:
                headers = {k.lower(): v for k, v in response.headers.items()}
                body = response.read(config.max_body_bytes)
                status = response.status
        except urllib.error.HTTPError as exc:
            headers = {k.lower(): v for k, v in exc.headers.items()}
            status = exc.code
            body = b""
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            result.errors.append(f"HTTP {url}: {exc}")
            continue
        result.add(Finding("http", "HTTP response", "info", f"Received HTTP {status} from {url}.",
                           {"url": url, "status": status, "server": headers.get("server"),
                            "content_type": headers.get("content-type"), "body_bytes_read": len(body)}))
        missing = [label for key, label in SECURITY_HEADERS.items() if key not in headers]
        if missing:
            result.add(Finding("http", "Missing security headers", "low",
                               "One or more recommended response headers were not observed.",
                               {"missing": missing, "url": url}))
        return


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirect chains during assessment."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None

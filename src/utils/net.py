from __future__ import annotations
from typing import Tuple
import requests
from ..config import settings
from .url import is_private_host, normalize_url

HEADERS = {"User-Agent": settings.user_agent}
ALLOWED_SCHEMES = {"http", "https"}

class FetchError(Exception): ...
class TooLargeError(FetchError): ...
class ContentTypeError(FetchError): ...  # kept for compatibility

def _looks_html(ct: str) -> bool:
    ct = (ct or "").lower()
    return ("text/html" in ct) or ("application/xhtml+xml" in ct)

def head_then_get(url: str) -> Tuple[str, bytes, str, dict]:
    """
    Robust fetch:
      * HEAD (follow redirects) — but if HEAD is missing/wrong, fall back to GET.
      * If HTML → stream full body with size guard.
      * If non-HTML → return final_url, b"", content_type, headers (no error).
    Always returns (final_url, body, content_type, headers).
    """
    url = normalize_url(url)
    scheme = url.split(":", 1)[0].lower()
    if scheme not in ALLOWED_SCHEMES:
        raise FetchError("Unsupported URL scheme")

    host = requests.utils.urlparse(url).hostname or ""
    if settings.block_private_ips and is_private_host(host):
        # Still allow classification via URL features/policy, but signal block to caller
        raise FetchError("Blocked private/loopback address")

    s = requests.Session()
    s.max_redirects = settings.max_redirects

    final = url
    ctype = ""
    headers = {}

    # Try HEAD first
    try:
        h = s.head(url, allow_redirects=True,
                   timeout=(settings.connect_timeout, settings.read_timeout),
                   headers=HEADERS)
        final = h.url
        ctype = (h.headers.get("Content-Type") or "").lower()
        headers = {k.lower(): v for k, v in h.headers.items()}
    except requests.RequestException:
        # tolerate HEAD failure
        pass

    # If HEAD failed or lied, probe with a small GET to detect HTML
    try:
        with s.get(final, allow_redirects=True, stream=True,
                   timeout=(settings.connect_timeout, settings.read_timeout),
                   headers=HEADERS) as r:
            r.raise_for_status()
            hdr_ct = (r.headers.get("Content-Type") or ctype).lower()
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            if not _looks_html(hdr_ct):
                # non-HTML: return headers and no body
                return r.url, b"", hdr_ct or "application/octet-stream", hdrs

            # HTML → stream with size guard
            buf = bytearray()
            for chunk in r.iter_content(chunk_size=8192):
                if chunk:
                    buf.extend(chunk)
                    if len(buf) > settings.max_bytes:
                        raise TooLargeError("Response exceeds max bytes")
            body = bytes(buf)
            return r.url, body, hdr_ct or "text/html", hdrs
    except requests.RequestException as e:
        # If GET failed but we have a HEAD content-type that looks HTML, surface that
        if _looks_html(ctype):
            return final, b"", ctype, headers
        raise FetchError(str(e))

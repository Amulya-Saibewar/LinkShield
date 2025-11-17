from __future__ import annotations
import os, time, requests
from typing import Dict, Any, Optional

# Google Safe Browsing v4 endpoint
SB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"

# Tiny in-memory cache to avoid spamming the API (URL -> (expiry_ts, result_dict))
_CACHE: dict[str, tuple[float, dict]] = {}

# Which threat types we care about
_THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]
_PLATFORM_TYPES = ["ANY_PLATFORM"]
_ENTRY_TYPES = ["URL"]

def _cache_get(url: str) -> Optional[dict]:
    item = _CACHE.get(url)
    if not item:
        return None
    exp, data = item
    if time.time() > exp:
        _CACHE.pop(url, None)
        return None
    return data

def _cache_set(url: str, data: dict, ttl_sec: int = 6 * 3600) -> None:
    _CACHE[url] = (time.time() + ttl_sec, data)

def _gsb_key() -> str:
    # Accept both names for convenience; prefer PG_GSB_API_KEY.
    return os.getenv("PG_SAFE_BROWSING_KEY") 

def safe_browsing(url: str, timeout: float = 3.0) -> dict:
    """
    Returns:
      {
        "gsb_status": "disabled" | "clear" | "hit" | "error",
        "gsb_threat": str | None   # e.g., "SOCIAL_ENGINEERING" when hit
      }
    Never raises.
    """
    key = _gsb_key().strip()
    if not key:
        return {"gsb_status": "disabled", "gsb_threat": None}

    cached = _cache_get(url)
    if cached is not None:
        return cached

    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": _THREAT_TYPES,
            "platformTypes": _PLATFORM_TYPES,
            "threatEntryTypes": _ENTRY_TYPES,
            "threatEntries": [{"url": url}],
        },
    }

    try:
        r = requests.post(SB_URL.format(key=key), json=payload, timeout=timeout)
        r.raise_for_status()
        data = r.json() or {}
        matches = data.get("matches") or []
        if matches:
            # grab the first threat type (GSB can return multiple)
            threat = matches[0].get("threatType") or "match"
            out = {"gsb_status": "hit", "gsb_threat": threat}
        else:
            out = {"gsb_status": "clear", "gsb_threat": None}
    except Exception:
        out = {"gsb_status": "error", "gsb_threat": None}

    _cache_set(url, out)
    return out

def feeds_check(url: str) -> Dict[str, Any]:
    """
    Aggregate all external reputation feeds here.
    You can add PhishTank/URLHaus later following the same pattern:
      - xyz_status: clear|hit|disabled|error
      - xyz_threat: str|None
    """
    out: Dict[str, Any] = {}
    out.update(safe_browsing(url))
    return out

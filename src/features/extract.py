from __future__ import annotations
from typing import Dict, Any
from urllib.parse import urlparse
from datetime import datetime, timezone
import ipaddress

from ..utils.url import (
    extract_domain,
    idn_decode,
    has_mixed_script,
    brand_lookalike_score,
    has_punycode,
    is_suspicious_tld,
    count_digits,
    is_private_host,  # use to flag private IP hosts
)
from ..analysis.html_analyzer import analyze_html
from ..analysis.tls_checks import tls_profile
from ..analysis.rdap import rdap_lookup, dns_profile

# Keep this list simple; expand via lexicons later.
SUS_WORDS = {"login", "verify", "update", "secure", "bank", "wallet", "account"}


def _is_ip_literal(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except Exception:
        return False


def basic_url_features(url: str) -> Dict[str, Any]:
    """
    Pure URL-derived features (safe even if fetch fails).
    Extra high-precision risk flags used by policy:
      - punycode, suspicious_tld, digits_in_host
      - host_is_ip, host_private_ip
    """
    p = urlparse(url)
    host = idn_decode(p.hostname or "")
    path = p.path or "/"

    dom = extract_domain(host) if host else ""
    feats = {
        # handy context in reasons:
        "url": url,
        "host": host,
        "domain": dom,

        # numeric URL features
        "url_len": len(url),
        "host_len": len(host),
        "path_len": len(path),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "has_at": int("@" in url),
        "num_subdirs": path.count("/"),
        "sus_words": sum(1 for w in SUS_WORDS if w in url.lower()),
        "tld_len": len(dom.split(".")[-1]) if dom else 0,
        "mixed_script": int(has_mixed_script(host)),
        "brand_sim": brand_lookalike_score(host),
        "scheme_https": int(p.scheme.lower() == "https"),

        # extra risk flags
        "punycode": int(has_punycode(host)),
        "suspicious_tld": int(is_suspicious_tld(host)),
        "digits_in_host": count_digits(host),
        "host_is_ip": int(_is_ip_literal(host)),
        "host_private_ip": int(is_private_host(host)),
    }
    return feats


def enrich_features(url: str, html_bytes: bytes) -> Dict[str, Any]:
    """
    HTML + network-derived features. Safe to call with html_bytes=b"".
      - TLS profile (or defaults when not HTTPS)
      - DNS profile
      - RDAP summary
      - domain_age_days (derived from RDAP events)
    """
    feats: Dict[str, Any] = {}

    # Static HTML heuristics (handles empty bytes gracefully)
    feats.update(analyze_html(url, html_bytes or b""))

    # TLS posture
    if url.lower().startswith("https://"):
        feats.update(tls_profile(url))
    else:
        feats["tls_version"] = None
        feats["san_match"] = False

    # DNS profile (best-effort)
    host = (urlparse(url).hostname or "")
    feats.update(dns_profile(host))

    # RDAP (best-effort) and domain age derivation
    rd = rdap_lookup(host)
    feats.update(rd)

    # Derive domain_age_days from RDAP events if present
    age_days = None
    try:
        events = rd.get("events") or []
        created_dt = None
        for e in events:
            action = str(e.get("eventAction", "")).lower()
            if action in {"registration", "creation", "registered", "created"}:
                d = e.get("eventDate")
                if d:
                    try:
                        created_dt = datetime.fromisoformat(d.replace("Z", "+00:00"))
                        break
                    except Exception:
                        pass
        if created_dt is not None:
            age_days = (datetime.now(timezone.utc) - created_dt).days
    except Exception:
        age_days = None

    if age_days is not None:
        feats["domain_age_days"] = age_days

    return feats

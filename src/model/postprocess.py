from __future__ import annotations
from typing import Dict, Any, Tuple, List
from rapidfuzz.distance import Levenshtein
from ..utils.url import extract_domain

_BRANDS = {
    "paypal.com","apple.com","google.com","facebook.com","amazon.com",
    "microsoft.com","netflix.com","instagram.com","whatsapp.com","linkedin.com",
}

def _sld(host: str) -> str:
    parts = (host or "").lower().split(".")
    return parts[-2] if len(parts) >= 2 else (host or "").lower()

def _brand_hit(host: str) -> Tuple[str, int]:
    sld = _sld(host)
    best = ("", 99)
    for b in _BRANDS:
        d = Levenshtein.distance(sld, _sld(b))
        if d < best[1]:
            best = (_sld(b), d)
    return best

def apply_policy(prob: float, label: str, R: Dict[str, Any]) -> Tuple[float, str, List[str]]:
    """
    Deterministic guardrails. Key fixes:
      * Never default all HTTP pages to ~0.62 blindly.
      * Private IP over HTTP => phish.
      * Shady TLD + login wording => at least uncertain; often phish.
      * Official brand domains are exempt from lookalike penalties.
    """
    hits: List[str] = []

    def floor(pmin: float):
        nonlocal prob
        if prob < pmin:
            prob = pmin

    # Reputation (Safe Browsing)
    if R.get("safe_browsing") is True:
        hits += ["gsb_hit"]
        floor(0.90); label = "phish"

    # Core fields
    https      = int(R.get("scheme_https", 0))
    is_http    = (https == 0)
    ctype      = (R.get("content_type") or "").lower()
    is_html    = ctype.startswith("text/html") or "html" in ctype

    pw         = int(R.get("password_fields", 0))
    forms      = int(R.get("form_count", 0))
    offdom     = int(R.get("off_domain_posts", 0))
    mismatch   = int(R.get("mismatch_links", 0))
    urgency    = int(R.get("urgency_hits", 0))
    puny       = int(R.get("punycode", 0))
    mixed      = int(R.get("mixed_script", 0))
    tldbad     = int(R.get("suspicious_tld", 0))
    digits     = int(R.get("digits_in_host", 0))
    tls_err    = bool(R.get("tls_error", False))
    san_ok     = bool(R.get("san_match", True))
    brand_sim  = float(R.get("brand_sim", 0.0) or 0.0)
    age_days   = R.get("domain_age_days", None)
    host       = (R.get("host") or R.get("domain") or "").lower()
    reg_dom    = extract_domain(host) if host else ""
    is_official_brand = reg_dom in _BRANDS
    private_ip = bool(R.get("private_ip", False))
    sus_words  = int(R.get("sus_words", 0))

    # A) Private IP over HTTP  → decisive
    if is_http and private_ip:
        hits += ["private_ip_over_http"]
        floor(0.96); label = "phish"

    # B) HTTP baseline (refined)
    if is_http:
        hits += ["cleartext_http"]
        if pw > 0:
            hits += ["password_over_http"]
            floor(0.95); label = "phish"
        elif (forms > 0 or is_html):
            hits += ["forms_or_html_over_http"]
            floor(0.70)
            if label == "benign": label = "uncertain"
        else:
            # Only use this mild floor when truly nothing else is known
            # If other risks exist (tld/puny/mixed/brand/sus_words), we’ll escalate below.
            floor(0.62)
            if label == "benign": label = "uncertain"

    # C) Off-domain + password (HTTP or HTTPS)
    if offdom > 0 and pw > 0:
        hits += ["off_domain_form_with_password"]
        floor(0.90); label = "phish"

    # D) Homograph / look-alike (skip official brands)
    if puny or mixed:
        hits += ["homograph_like"]
        if pw > 0 or offdom > 0:
            floor(0.80); label = "phish"
        else:
            floor(0.75)
            if label == "benign": label = "uncertain"

    if not is_official_brand:
        if brand_sim > 0.93 and not san_ok:
            hits += ["brand_lookalike_high_no_san"]
            floor(0.88); 
            if label == "benign": label = "uncertain"
        elif brand_sim > 0.90:
            hits += ["brand_lookalike_high"]
            floor(0.80)
            if label == "benign": label = "uncertain"
        elif brand_sim > 0.86:
            hits += ["brand_lookalike_med"]
            floor(0.70)
            if label == "benign": label = "uncertain"

        if host:
            brand, dist = _brand_hit(host)
            if dist == 1:
                hits += [f"brand_edit_distance_1:{brand}"]
                floor(0.85)
                if label == "benign": label = "uncertain"
            elif dist == 2 and (pw > 0 or offdom > 0):
                hits += [f"brand_edit_distance_2:{brand}"]
                floor(0.82)
                if label == "benign": label = "uncertain"

    # E) Domain/TLD posture
    if tldbad:
        hits += ["suspicious_tld"]
        # escalate more if combined with login wording
        if sus_words >= 1:
            floor(0.88)
            if label != "phish": label = "uncertain"
        else:
            floor(0.70)
            if label == "benign": label = "uncertain"

    if digits >= 4:
        hits += ["digits_in_host>=4"]
        floor(0.66)
        if label == "benign": label = "uncertain"

    if isinstance(age_days, (int, float)) and 0 <= age_days < 14:
        hits += ["young_domain<14d"]
        floor(0.72)
        if label == "benign": label = "uncertain"

    # F) TLS posture
    if tls_err:
        hits += ["tls_error"]
        floor(0.70)
        if label == "benign": label = "uncertain"

    if https == 1 and not R.get("hsts", False) and (pw > 0 or offdom > 0):
        hits += ["no_hsts_with_login"]
        floor(0.70)
        if label == "benign": label = "uncertain"

    # Finalize from probability
    if prob >= 0.90:
        label = "phish"
    elif prob >= 0.60 and label == "benign":
        label = "uncertain"

    return float(prob), label, hits






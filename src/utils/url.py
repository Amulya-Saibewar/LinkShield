# src/utils/url.py
from __future__ import annotations
from typing import Iterable
import socket, ipaddress
import idna
import tldextract
from rapidfuzz.distance import JaroWinkler

# Common brands for similarity scoring (registered domains)
COMMON_BRANDS = {
    "google.com", "facebook.com", "paypal.com", "apple.com", "microsoft.com",
    "amazon.com", "netflix.com", "linkedin.com", "instagram.com", "whatsapp.com",
}

# Heuristic: any of these mixed with ASCII letters → likely homograph attempt
MIXED_SCRIPTS = set(
    "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
    "ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩ"
    "Δϵϑϰϕϱϡ"
)

# Known-shady TLDs (tune to your data/region)
SUSPICIOUS_TLDS = {
    "zip", "xyz", "top", "work", "loan", "men", "click", "link","paypai",
    "country", "stream", "kim", "rest", "gq", "ml", "cf", "tk",
}


def normalize_url(url: str) -> str:
    """Trim whitespace; safe on None."""
    return (url or "").strip()


def is_ip_literal(host: str) -> bool:
    """True if host parses directly as an IP literal (v4/v6)."""
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except Exception:
        return False


def is_private_host(host: str) -> bool:
    """
    DNS-resolve host and test whether the resolved address is private/loopback/
    reserved/link-local. If resolution fails, return False (not private).
    """
    try:
        addr = socket.gethostbyname(host)
        ip = ipaddress.ip_address(addr)
        return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local
    except Exception:
        return False


def extract_domain(host: str) -> str:
    """
    Return the registered domain (e.g., 'sub.paypal.com' -> 'paypal.com').
    Falls back to the raw host on failure.
    """
    ext = tldextract.extract(host or "")
    return ext.registered_domain or (host or "")


def idn_decode(host: str) -> str:
    """Decode Punycode to Unicode; on error, return original."""
    try:
        return idna.decode(host)
    except idna.IDNAError:
        return host


def has_mixed_script(host: str) -> bool:
    """
    True if host mixes ASCII letters with selected Cyrillic/Greek chars.
    Cheap homograph heuristic; works before fetching any page.
    """
    h = host or ""
    ascii_alpha = any("a" <= c.lower() <= "z" for c in h)
    foreign = any(c in MIXED_SCRIPTS for c in h)
    return ascii_alpha and foreign


def brand_lookalike_score(host: str, brands: Iterable[str] = COMMON_BRANDS) -> float:
    """
    Jaro–Winkler similarity between the host's registered domain and known brands.
    Returns in [0,1]. Use with policy guards to avoid penalizing official brand domains.
    """
    dom = extract_domain(host or "")
    if not dom:
        return 0.0
    return max(JaroWinkler.similarity(dom, b) for b in brands)


def has_punycode(host: str) -> bool:
    """Detect 'xn--' prefix anywhere in the host."""
    return "xn--" in (host or "").lower()


def is_suspicious_tld(host: str) -> bool:
    """True if the registered domain has a TLD we consider shady."""
    dom = extract_domain(host or "")
    tld = dom.split(".")[-1] if dom else ""
    return tld in SUSPICIOUS_TLDS


def count_digits(s: str) -> int:
    """Count digits in a string (useful for hostname entropy features)."""
    return sum(ch.isdigit() for ch in (s or ""))

from __future__ import annotations
from bs4 import BeautifulSoup
from typing import Dict, Any, List, Tuple
import re, hashlib

URGENCY = {"verify", "validate", "urgent", "suspend", "update account", "login to continue", "password reset"}


def simhash(tokens: List[str], bits: int = 64) -> int:
    v = [0]*bits
    for t in tokens:
        h = int(hashlib.md5(t.encode("utf-8")).hexdigest(), 16)
        for i in range(bits):
            v[i] += 1 if ((h >> i) & 1) else -1
    out = 0
    for i, val in enumerate(v):
        if val > 0:
            out |= (1 << i)
    return out




def hamming(a: int, b: int) -> int:
    return ((a ^ b).bit_count())




def analyze_html(url: str, html: bytes) -> Dict[str, Any]:
    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text(" ", strip=True).lower()


    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    pw_fields = soup.select('input[type="password"]')

    page_https = url.lower().startswith("https://")
    # Off-domain actions
    off_domain_posts ,downgrade_posts = 0, 0
    for f in forms:
        action = (f.get("action") or "").strip()
        if action.startswith("http"):
            host = action.split("/",3)[2]
            if host and (host not in url):
                off_domain_posts += 1
            if page_https and action.lower().startswith("http://"):
                downgrade_posts += 1


    hidden_inputs = len(soup.select('input[type="hidden"]'))


    mismatch_links = 0
    for a in soup.find_all("a"):
        label = (a.get_text(" ", strip=True) or "").lower()
        href = (a.get("href") or "").strip()
        if href.startswith("http") and label:
            host = href.split("/",3)[2]
            if host not in label and any(x in label for x in ["paypal","google","facebook","amazon","apple","bank","netflix"]):
                mismatch_links += 1


    overlays = len(soup.select(".modal, .popup, [role='dialog']"))
    has_meta_refresh = bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}))


    tokens = [t.name for t in soup.find_all(True)] + re.findall(r"[A-Za-z0-9_]+", text)
    dom_hash = simhash(tokens)


    urgency_hits = sum(1 for term in URGENCY if term in text)


    return {
        "form_count": len(forms),
        "input_count": len(inputs),
        "password_fields": len(pw_fields),
        "hidden_inputs": hidden_inputs,
        "off_domain_posts": off_domain_posts,
        "downgrade_posts": downgrade_posts,
        "mismatch_links": mismatch_links,
        "overlays": overlays,
        "meta_refresh": has_meta_refresh,
        "urgency_hits": urgency_hits,
        "dom_simhash": dom_hash,
    }
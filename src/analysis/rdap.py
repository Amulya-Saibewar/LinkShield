from __future__ import annotations
import json,os
import requests
from typing import Dict, Any
import dns.resolver
from datetime import datetime
from ..config import settings
from ..utils.url import extract_domain

CACHE="var/cache/rdap.json"

def _osmakedirs(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    
def _cache_get(key: str):
    try:
        with open(CACHE, "r", encoding="utf-8") as f:
            for line in f:
                obj = json.loads(line)
                if obj.get("key") == key:
                    return obj.get("value")
    except FileNotFoundError:
        return None
    
def _cache_set(key: str, value: Dict[str, Any]):
    _osmakedirs(CACHE)
    with open(CACHE, "a", encoding="utf-8") as f:
        f.write(json.dumps({"key": key, "value": value})+"\n")
        

def _domain_age_days(events) -> int | None:
    ts = None
    for ev in events or []:
        if ev.get("eventAction") in {"registration","creation"}:
            try:
                ts = datetime.fromisoformat(ev.get("eventDate").replace("Z","+00:00"))
                break
            except Exception:
                pass
    if not ts:
        return None
    return int((datetime.now(timezone.utc) - ts).total_seconds() // 86400)


def rdap_lookup(host: str) -> Dict[str, Any]:
    dom = extract_domain(host)
    key = f"rdap:{dom}"
    v = _cache_get(key)
    if v: return v
    url = settings.rdap_endpoint.rstrip("/") + "/" + dom
    try:
        r = requests.get(url, timeout=settings.rdap_timeout)
        data = r.json()
        out = {
            "domain": dom,
            "events": data.get("events", []),
            "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", [])],
            "status": data.get("status", []),
        }
        out["domain_age_days"] = _domain_age_days(out["events"]) # NEW
        _cache_set(key, out)
        return out
    except Exception:
        return {"domain": dom, "rdap_error": True}
    
def dns_profile(host: str) -> Dict[str, Any]:
    res = dns.resolver.Resolver()
    out = {"A_count":0, "MX_count":0, "NS_count":0, "A_ttl":None}
    try:
        a = res.resolve(host, "A")
        out["A_count"] = len(a)
        try:
            out["A_ttl"] = a.rrset.ttl
        except Exception:
            pass
    except Exception:
        pass
    try:
        out["MX_count"] = len(res.resolve(host, "MX"))
    except Exception:
        pass
    try:
        out["NS_count"] = len(res.resolve(host, "NS"))
    except Exception:
        pass
    return out
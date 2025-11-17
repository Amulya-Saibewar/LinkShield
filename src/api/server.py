# src/api/server.py
from __future__ import annotations
from typing import Dict, Any, Tuple, List
from urllib.parse import urlparse
import time

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from ..utils.net import head_then_get, FetchError
from ..utils.url import extract_domain
from ..features.extract import basic_url_features, enrich_features
from ..adapters.feeds import feeds_check
from ..model.infer import predict_proba_from_reasons
from ..model.postprocess import apply_policy
from ..storage.store import save_scan, purge_old
from ..alerts.cluster import cluster_key, spike_detect
from ..config import settings

app = FastAPI(title="PhishGuard API")

# --- CORS (dev; tighten in prod) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=False,
)

# --- Token bucket per client IP ---
_buckets: dict[str, "Bucket"] = {}

class Bucket:
    def __init__(self, rate_per_min: int):
        self.capacity = rate_per_min
        self.tokens = rate_per_min
        self.ts = time.time()
    def consume(self, n: int = 1) -> bool:
        now = time.time()
        self.tokens = min(self.capacity, self.tokens + (now - self.ts) * (self.capacity / 60.0))
        self.ts = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    from fastapi.responses import JSONResponse
    ip = request.client.host if request.client else "local"
    bucket = _buckets.setdefault(ip, Bucket(settings.ratelimit_per_min))
    if not bucket.consume():
        return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
    return await call_next(request)

# --- Circuit breaker (soft) ---
_breakers: dict[str, dict] = {}  # domain -> {fails, opened_until}

def breaker_allow(domain: str) -> bool:
    st = _breakers.get(domain)
    return True if not st else (time.time() >= st.get("opened_until", 0))

def breaker_fail(domain: str):
    st = _breakers.setdefault(domain, {"fails": 0, "opened_until": 0})
    st["fails"] += 1
    if st["fails"] >= 5:
        st["opened_until"] = time.time() + 60  # 60s cooldown

def breaker_success(domain: str):
    _breakers.pop(domain, None)

# --- Schemas ---
class ScanRequest(BaseModel):
    url: str
    mode: str = "deep"  # default deep so popup shows more signal

class ScanResponse(BaseModel):
    label: str
    probability: float
    reasons: dict
    cluster_id: str | None
    alert: str | None

# --- Helpers ---
def _fallback_explain(r: Dict[str, Any]) -> List[str]:
    """
    Lightweight, model-agnostic explanation list.
    (If you later add SHAP, you can replace/augment this.)
    """
    hits: List[str] = []
    if int(r.get("scheme_https", 0)) == 0:
        hits.append("cleartext_http")
    if int(r.get("password_fields", 0)) > 0:
        hits.append("password_fields>0")
    if int(r.get("off_domain_posts", 0)) > 0:
        hits.append("off_domain_posts>0")
    if int(r.get("mismatch_links", 0)) > 0:
        hits.append("mismatch_links>0")
    if int(r.get("urgency_hits", 0)) > 0:
        hits.append("urgency_keywords")
    if int(r.get("mixed_script", 0)) > 0 or int(r.get("punycode", 0)) > 0:
        hits.append("homograph_like")
    if float(r.get("brand_sim", 0.0) or 0.0) > 0.9:
        hits.append("brand_lookalike")
    if int(r.get("suspicious_tld", 0)) > 0:
        hits.append("suspicious_tld")
    if int(r.get("digits_in_host", 0)) >= 4:
        hits.append("hostname_many_digits")
    if r.get("gsb_status") == "hit" or r.get("safe_browsing") is True:
        hits.append("gsb_match")
    return hits[:8]

def assemble_reasons(target_url: str, html: bytes, response_headers: dict | None, mode: str, ctype_hint: str | None) -> dict:
    # Base URL features
    reasons = dict(basic_url_features(target_url))

    # add host + domain so postprocess/policy can reason about brands/lookalikes
    h = urlparse(target_url).hostname or ""
    reasons["host"] = h
    reasons["domain"] = extract_domain(h)

    # HSTS + content-type
    if response_headers is not None:
        reasons["hsts"] = ("strict-transport-security" in response_headers)
    else:
        reasons["hsts"] = False
    reasons["content_type"] = (ctype_hint or "unknown").split(";")[0] if ctype_hint else "unknown"

    # Deep features (safe even if html == b"")
    if mode == "deep":
        try:
            reasons.update(enrich_features(target_url, html or b""))
        except Exception:
            reasons["enrich_error"] = True

    return reasons

# --- API ---
@app.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest):
    # Circuit-breaker pre-check on original host
    host = req.url.split("/", 3)[2] if "://" in req.url else req.url
    dom = extract_domain(host or "")
    if not breaker_allow(dom):
        # Soft-fail: still return a result with URL-only features
        reasons = assemble_reasons(req.url, b"", None, req.mode, "unknown")
        reasons["fetch_note"] = "breaker_open"
        # Feeds (URL-only) still useful
        try:
            reasons.update(feeds_check(req.url))
        except Exception:
            pass
        prob, label = predict_proba_from_reasons(reasons)
        prob, label, hits = apply_policy(prob, label, reasons)
        reasons["policy_hits"] = hits
        reasons.setdefault("explain_top", _fallback_explain(reasons))
        cid = cluster_key(req.url)
        save_scan(req.url, dom, label, prob, cid)
        purge_old()
        return ScanResponse(label=label, probability=prob, reasons=reasons, cluster_id=cid, alert=None)

    # Fetch (robust, non-fatal on failure)
    fetched = False
    try:
        # NOTE: your utils.net.head_then_get returns (final_url, body, ctype, headers)
        final_url, html, ctype, headers = head_then_get(req.url)
        breaker_success(dom)
        fetched = True
    except FetchError:
        breaker_fail(dom)
        final_url, html, ctype, headers = req.url, b"", "unknown/blocked", None

    # Build reasons (never raises)
    reasons = assemble_reasons(final_url, html, headers if headers is not None else None, req.mode, ctype)
    if not fetched:
        reasons["fetch_note"] = "network_blocked_or_protected"

    # External reputation feeds (best-effort)
    try:
        reasons.update(feeds_check(final_url))
    except Exception:
        pass

    # Predict + policy
    prob, label = predict_proba_from_reasons(reasons)
    prob, label, hits = apply_policy(prob, label, reasons)
    reasons["policy_hits"] = hits
    reasons.setdefault("explain_top", _fallback_explain(reasons))

    # Cluster + alert (best effort)
    try:
        cid = cluster_key(final_url)
        alert_msg = "Spike detected in similar URLs" if spike_detect(cid) else None
    except Exception:
        cid, alert_msg = None, None

    # Persist (best-effort)
    try:
        page_host = final_url.split("/", 3)[2] if "://" in final_url else final_url
        save_scan(final_url, extract_domain(page_host or ""), label, prob, cid)
        purge_old()
    except Exception:
        pass

    return ScanResponse(
        label=label,
        probability=prob,
        reasons=reasons,
        cluster_id=cid,
        alert=alert_msg,
    )

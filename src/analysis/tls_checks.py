from __future__ import annotations
import ssl, socket, datetime
from typing import Dict, Any
from ..utils.url import extract_domain




def fetch_cert(host: str, port: int = 443, timeout: float = 3.0):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            tls_ver = ssock.version()
            cipher = ssock.cipher()
            return cert, tls_ver, cipher




def tls_profile(url: str) -> Dict[str, Any]:
    host = url.split("/",3)[2]
    try:
        cert, tls_ver, cipher = fetch_cert(host)
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        subject = cert.get("subject")
        issuer = cert.get("issuer")
        san = cert.get("subjectAltName", [])


        sans = ",".join(v for k, v in san if k == "DNS")
        dom = extract_domain(host)
        san_match = (dom in sans) or (host in sans)


        return {
            "tls_version": tls_ver,
            "cipher": cipher[0] if cipher else None,
            "san_match": san_match,
            "not_before": not_before,
            "not_after": not_after,
            "issuer": str(issuer),
        }
    except Exception:
        return {"tls_error": True}
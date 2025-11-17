from __future__ import annotations
import sqlite3, hashlib, time, os
from ..config import settings


DB = "var/scans.db"


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
id INTEGER PRIMARY KEY,
url_hash TEXT,
domain TEXT,
ts INTEGER,
label TEXT,
prob REAL,
cluster_id TEXT
);
"""


os.makedirs(os.path.dirname(DB), exist_ok=True)
conn = sqlite3.connect(DB, check_same_thread=False)
conn.execute(SCHEMA)




def url_hash(url: str) -> str:
    return hashlib.sha256((settings.salt + url).encode()).hexdigest()




def save_scan(url: str, domain: str, label: str, prob: float, cluster_id: str | None):
    conn.execute("INSERT INTO scans(url_hash,domain,ts,label,prob,cluster_id) VALUES (?,?,?,?,?,?)",
                (url_hash(url), domain, int(time.time()), label, prob, cluster_id))
    conn.commit()




def purge_old():
    cutoff = int(time.time()) - settings.retention_days*24*3600
    conn.execute("DELETE FROM scans WHERE ts < ?", (cutoff,))
    conn.commit()
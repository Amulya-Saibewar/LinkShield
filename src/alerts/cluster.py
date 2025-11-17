from __future__ import annotations
from datasketch import MinHash, MinHashLSH
from typing import List, Tuple
import re, time


_lsh = MinHashLSH(threshold=0.8, num_perm=64)
_store = {}




def shingles(s: str, k: int = 5):
    s = re.sub(r"[^a-z0-9]", "", s.lower())
    return {s[i:i+k] for i in range(max(0, len(s)-k+1))}




def cluster_key(url: str) -> str:
    m = MinHash(num_perm=64)
    for sh in shingles(url):
        m.update(sh.encode("utf-8"))
    # Query similar items
    hits = _lsh.query(m)
    if hits:
        key = hits[0]
    else:
        key = f"c{len(_store)+1}"
        _lsh.insert(key, m)
    # track counts by hour bucket
    bucket = int(time.time() // 3600)
    _store.setdefault(key, {}).setdefault(bucket, 0)
    _store[key][bucket] += 1
    return key




def spike_detect(key: str, window: int = 24, z: float = 3.0) -> bool:
    buckets = _store.get(key, {})
    ks = sorted(buckets.keys())[-window:]
    vals = [buckets[k] for k in ks]
    if len(vals) < 6:
        return False
    mean = sum(vals)/len(vals)
    var = sum((v-mean)**2 for v in vals)/len(vals)
    std = var ** 0.5
    if std == 0:
        return False
    return (vals[-1]-mean)/std > z
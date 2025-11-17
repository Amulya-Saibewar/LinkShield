from __future__ import annotations
from typing import List, Tuple
import numpy as np


try:
    import shap
except Exception:
    shap = None


# Works best for tree models; if SHAP unavailable, falls back to magnitude heuristic.


def topk_contributors(model, X_row: np.ndarray, feature_names: List[str], k: int = 3) -> List[Tuple[str, float]]:
    try:
        if shap is None:
            raise RuntimeError("no shap")
        base = getattr(getattr(model, 'named_steps', {}).get('clf', model), 'base_estimator', None)
        est = base if base is not None else model
        explainer = shap.TreeExplainer(est)
        vals = explainer.shap_values(X_row.reshape(1, -1))
        contrib = np.abs(vals[0])
    except Exception:
        contrib = np.abs(X_row)
    idx = np.argsort(contrib)[::-1][:k]
    return [(feature_names[i], float(contrib[i])) for i in idx]
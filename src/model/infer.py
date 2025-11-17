# src/model/infer.py
from __future__ import annotations
from typing import Dict, List, Tuple
import json, os
import numpy as np
from joblib import load
from ..config import settings

_model = None
_schema: List[str] | None = None

def load_model():
    global _model
    if _model is None:
        _model = load(settings.model_path)
    return _model

def load_schema(path: str = "models/feature_names.json") -> List[str]:
    global _schema
    if _schema is None:
        if not os.path.exists(path):
            raise RuntimeError(
                f"Feature schema not found at {path}. Retrain (it writes feature_names.json) "
                "or provide a JSON array of feature names matching the trained model."
            )
        with open(path, "r", encoding="utf-8") as f:
            _schema = json.load(f)
    return _schema

def _numeric(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float, np.number)):
        return float(v)
    try:
        return float(v)
    except Exception:
        return 0.0

def vectorize_from_reasons(reasons: Dict[str, object]) -> np.ndarray:
    cols = load_schema()
    return np.array([_numeric(reasons.get(c, 0.0)) for c in cols], dtype=float)

def predict_proba_from_reasons(reasons: Dict[str, object]) -> Tuple[float, str]:
    x = vectorize_from_reasons(reasons).reshape(1, -1)
    model = load_model()
    p = float(model.predict_proba(x)[0][1])
    # abstain band
    if p < settings.abstain_low:
        label = "benign"
    elif p > settings.abstain_high:
        label = "phish"
    else:
        label = "uncertain"
    return p, label

def _get_xgb_from_pipeline(pipe):
    """
    Try to retrieve the fitted XGBClassifier from a Pipeline with a CalibratedClassifierCV.
    Works across sklearn versions (estimator/base_estimator).
    """
    clf = getattr(pipe, "named_steps", {}).get("clf", pipe)
    # CalibratedClassifierCV (fitted)
    if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
        cc = clf.calibrated_classifiers_[0]
        # sklearn >=1.4 uses .estimator, older uses .base_estimator
        return getattr(cc, "estimator", None) or getattr(cc, "base_estimator", None)
    # If not calibrated, maybe it's the XGB directly
    if hasattr(clf, "feature_importances_"):
        return clf
    # Older API
    return getattr(clf, "estimator", None) or getattr(clf, "base_estimator", None)

def explain_top_k(reasons: Dict[str, object], k: int = 6) -> List[Tuple[str, float]]:
    """
    Lightweight, dependency-free explanation:
      contribution_j ≈ feature_importance_j * scaled_value_j
    Ranked by |contribution|.
    """
    pipe = load_model()
    cols = load_schema()
    x = vectorize_from_reasons(reasons).reshape(1, -1)

    # get scaled inputs if scaler exists
    scaler = getattr(pipe, "named_steps", {}).get("scaler", None)
    x_scaled = scaler.transform(x) if scaler is not None else x

    xgb = _get_xgb_from_pipeline(pipe)
    importances = getattr(xgb, "feature_importances_", None)

    # Fallback: if importances missing or mismatched, rank by |x_scaled|
    if importances is None or len(importances) != x_scaled.shape[1]:
        contrib = np.abs(x_scaled[0])
        order = np.argsort(-contrib)
        return [(cols[i], float(x_scaled[0, i])) for i in order[:k]]

    contrib = importances * x_scaled[0]
    order = np.argsort(-np.abs(contrib))
    out = [(cols[i], float(contrib[i])) for i in order[:k]]
    # round for neat UI
    return [(name, round(val, 4)) for name, val in out]

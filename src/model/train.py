from __future__ import annotations
import argparse, json
from pathlib import Path
from typing import Optional, List
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.calibration import CalibratedClassifierCV
from xgboost import XGBClassifier
from joblib import dump

# ---------- helpers ----------

_POS_STR = {
    "phish","phishing","malicious","fraud","scam","bad","unsafe",
    "spam","attack","fake","danger","blacklist"
}
_NEG_STR = {
    "legit","legitimate","benign","good","safe","clean","normal",
    "whitelist","real","trustworthy"
}
_PREFERRED = ["class","is_phish","label","Label","target","Result","result","y","malicious","status","type"]

def _clean_df(df: pd.DataFrame) -> pd.DataFrame:
    drop_cols = [c for c in ["Index","index","Unnamed: 0"] if c in df.columns]
    return df.drop(columns=drop_cols) if drop_cols else df

def _try_map_label(series: pd.Series):
    s = series.dropna()
    if pd.api.types.is_numeric_dtype(s):
        vals = set(pd.Series(s).astype(int).unique().tolist())
        if vals == {0,1}:  return series.astype(int)
        if vals == {-1,1}: return series.astype(int).map({-1:0, 1:1})
        if vals == {1,2}:  return series.astype(int).map({1:0, 2:1})
        return None
    lower = s.astype(str).str.strip().str.lower()
    cats = set(lower.unique().tolist())
    if len(cats) == 2 and cats <= (_POS_STR | _NEG_STR):
        return lower.map({**{k:1 for k in _POS_STR}, **{k:0 for k in _NEG_STR}}).reindex(series.index).astype(int)
    return None

def _pick_label(df: pd.DataFrame, forced: Optional[str]):
    if forced:
        if forced not in df.columns:
            raise ValueError(f"--label '{forced}' not found. Columns: {list(df.columns)}")
        mapped = _try_map_label(df[forced])
        if mapped is None:
            raise ValueError(f"--label '{forced}' is not binary (use 0/1, -1/1, or phishing/legitimate strings).")
        return forced, mapped.astype(int)
    for name in _PREFERRED:
        if name in df.columns:
            mapped = _try_map_label(df[name])
            if mapped is not None:
                return name, mapped.astype(int)
    for c in df.columns:
        mapped = _try_map_label(df[c])
        if mapped is not None:
            return c, mapped.astype(int)
    raise ValueError("Could not auto-detect a binary label. Use --label <col>.")

def _write_schema(feature_names: List[str], model_out: str) -> Path:
    schema_path = Path(model_out).with_name("feature_names.json")
    schema_path.write_text(json.dumps(feature_names, indent=2), encoding="utf-8")
    return schema_path

def _make_calibrator(model, method="isotonic", cv=3):
    # Works for sklearn >=1.5 (estimator=) and older (<1.5, base_estimator=)
    try:
        return CalibratedClassifierCV(estimator=model, method=method, cv=cv)
    except TypeError:
        return CalibratedClassifierCV(base_estimator=model, method=method, cv=cv)

# ---------- train ----------

def train(
    csv_path: str = "data/phishing.csv",
    model_out: str = "models/xgboost.pkl",
    label_col: Optional[str] = None,
    test_size: float = 0.2,
    seed: int = 42,
):
    df = pd.read_csv(csv_path)
    df = _clean_df(df)

    used_label, y = _pick_label(df, label_col)
    X = df.drop(columns=[used_label]).apply(pd.to_numeric, errors="coerce").fillna(0.0)
    feature_names = list(X.columns)

    Path(model_out).parent.mkdir(parents=True, exist_ok=True)
    schema_path = _write_schema(feature_names, model_out)

    xgb = XGBClassifier(
        n_estimators=300, max_depth=5, learning_rate=0.08,
        subsample=0.9, colsample_bytree=0.9, n_jobs=-1,
        eval_metric="logloss", random_state=seed
    )
    pipe = Pipeline([
        ("scaler", StandardScaler(with_mean=True, with_std=True)),
        ("clf", _make_calibrator(xgb, method="isotonic", cv=3)),
    ])

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=test_size, stratify=y, random_state=seed)
    pipe.fit(Xtr, ytr)
    train_score = pipe.score(Xtr, ytr)
    test_score  = pipe.score(Xte, yte)
    dump(pipe, model_out)

    print("=== Training summary ===")
    print(f"CSV:           {csv_path}")
    print(f"Label column:  {used_label} (mapped to 0/1)")
    print(f"Class counts:  neg={(y==0).sum()}  pos={(y==1).sum()}")
    print(f"Features:      {len(feature_names)} → schema: {schema_path}")
    print(f"Model saved:   {model_out}")
    print(f"Train score:   {train_score:.4f}")
    print(f"Test  score:   {test_score:.4f}")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Train phishing detector and save schema.")
    ap.add_argument("--csv",   default="data/phishing.csv")
    ap.add_argument("--label", default=None, help="Label column (e.g., class). If omitted, auto-detect.")
    ap.add_argument("--model", default="models/xgboost.pkl")
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    train(csv_path=args.csv, model_out=args.model, label_col=args.label, test_size=args.test_size, seed=args.seed)

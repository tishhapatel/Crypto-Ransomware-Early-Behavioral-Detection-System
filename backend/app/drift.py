import os
import json
import numpy as np
from scipy.stats import ks_2samp
from typing import Dict, Tuple
from app.database import SessionLocal
from app.models import DriftStatus
from datetime import datetime

BASELINE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "baseline.json")

def save_baseline(distributions: Dict[str, list]):
    os.makedirs(os.path.dirname(BASELINE_PATH), exist_ok=True)
    with open(BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump(distributions, f)

def load_baseline() -> Dict[str, list] | None:
    if not os.path.exists(BASELINE_PATH):
        return None
    with open(BASELINE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def compute_feature_distributions(X: Dict[str, list]) -> Dict[str, list]:
    return {k: list(map(float, v)) for k, v in X.items()}

def ks_drift_test(current: Dict[str, list], alpha: float = 0.05) -> Dict[str, Dict]:
    baseline = load_baseline()
    results: Dict[str, Dict] = {}
    if baseline is None:
        save_baseline(current)
        return {k: {"p_value": 1.0, "drifted": False} for k in current.keys()}
    db = SessionLocal()
    try:
        for feat, cur_vals in current.items():
            base_vals = baseline.get(feat)
            if not base_vals:
                continue
            stat, p = ks_2samp(np.array(base_vals), np.array(cur_vals))
            drifted = p < alpha
            results[feat] = {"p_value": float(p), "drifted": drifted, "threshold": alpha}
            db.add(DriftStatus(feature=feat, p_value=float(p), drifted=bool(drifted), threshold=float(alpha), timestamp=datetime.utcnow()))
        db.commit()
    finally:
        db.close()
    return results


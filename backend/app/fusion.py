from typing import Tuple, Dict

DEFAULT_WEIGHTS = {"ensemble": 0.6, "static": 0.25, "anomaly": 0.15}

def fuse_scores(ensemble_prob: float, static_score: float, anomaly_score: float = 0.0, weights: Dict[str, float] | None = None) -> Tuple[float, str]:
    w = weights or DEFAULT_WEIGHTS
    e = float(ensemble_prob)
    s = float(static_score)
    a = float(anomaly_score)
    fused = (w.get("ensemble", 0.6) * e) + (w.get("static", 0.25) * s) + (w.get("anomaly", 0.15) * a)
    if fused < 0.5:
        severity = "benign"
    elif fused < 0.7:
        severity = "suspicious"
    else:
        severity = "ransomware"
    return float(fused), severity

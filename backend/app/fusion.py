from typing import Tuple, Dict, Any

DEFAULT_WEIGHTS = {"ensemble": 0.6, "static": 0.25, "anomaly": 0.15}

def fuse_scores(ensemble_prob: float, static_score: float, anomaly_score: float = 0.0, weights: Dict[str, float] | None = None) -> Tuple[float, str, dict]:
    """
    Enterprise SRE Hardening: AI Safety & Explainability
    Returns fused score, severity, and explainability/safety metadata.
    """
    w = weights or DEFAULT_WEIGHTS
    e = float(ensemble_prob)
    s = float(static_score)
    a = float(anomaly_score)
    fused = (w.get("ensemble", 0.6) * e) + (w.get("static", 0.25) * s) + (w.get("anomaly", 0.15) * a)
    
    # Calculate Confidence Score based on signal agreement
    variance = max(abs(e - s), abs(e - a), abs(s - a))
    confidence_score = 1.0 - (variance * 0.5) # Penalty for high variance between signals
    
    # Require Human In The Loop (HITL) if confidence is below 85%
    requires_hitl = confidence_score < 0.85
    
    if fused < 0.5:
        severity = "benign"
    elif fused < 0.7:
        severity = "suspicious"
    else:
        # Prevent automatic ransomware classification if confidence is too low
        if requires_hitl and fused < 0.85:
            severity = "suspicious_hitl_required"
        else:
            severity = "ransomware"
            
    safety_metadata = {
        "confidence_score": confidence_score,
        "requires_hitl": requires_hitl,
        "explainability": {
            "ml_signal": e,
            "static_signal": s,
            "anomaly_signal": a,
            "signal_variance": variance
        }
    }
    
    return float(fused), severity, safety_metadata

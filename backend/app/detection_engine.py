"""
5-Layer Detection Engine Orchestrator
======================================
Coordinates all detection layers and produces unified detection results.

Layer 1: Deterministic (YARA/IOC)     → yara_scanner.py
Layer 2: Behavioral Rules             → existing rule_based_detection()
Layer 3: Statistical / Anomaly        → statistical_detector.py
Layer 4: ML Ensemble                  → existing ML models (RF, XGBoost, LGBM)
Layer 5: Temporal Patterns            → temporal_detector.py

Each layer produces: {score, explanation, confidence, layer_name}
The orchestrator fuses these into a final risk assessment.
"""

import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

# ── Layer 2: Behavioral Rules (preserved from original) ──────────────

def behavioral_detection(features: Dict[str, Any]) -> Dict[str, Any]:
    """Layer 2: Rule-based behavioral detection (enhanced from original)."""
    score = 0.0
    mitre: List[str] = []
    matched: List[str] = []

    entropy = float(features.get("file_entropy", 0))
    mod_rate = float(features.get("file_mod_rate", 0))
    ext_changes = int(features.get("extension_changes", 0))
    shadow_del = int(features.get("shadow_copy_del", 0))
    crypto_usage = int(features.get("crypto_api_usage", 0))
    reg_persist = int(features.get("registry_persistence", 0))
    anomaly = float(features.get("anomaly_score", 0))

    # Rule 1: Rapid encryption (high mod rate + high entropy)
    if mod_rate > 50 and entropy > 7.0:
        score += 40
        mitre.append("T1486")
        matched.append("rapid_encryption: high file mod rate with high entropy")

    # Rule 2: Mass extension changes
    if ext_changes > 10:
        score += 30
        mitre.append("T1486")
        matched.append(f"mass_extension_changes: {ext_changes} extension changes")

    # Rule 3: Shadow copy deletion
    if shadow_del >= 1:
        score += 50
        mitre.append("T1490")
        matched.append("shadow_copy_deletion: recovery mechanism targeted")

    # Rule 4: Crypto API usage
    if crypto_usage > 10:
        score += 20
        mitre.append("T1059")
        matched.append(f"high_crypto_usage: {crypto_usage} API calls")

    # Rule 5: Registry persistence
    if reg_persist >= 1:
        score += 15
        mitre.append("T1547")
        matched.append("registry_persistence: autostart key modified")

    # Rule 6: High anomaly score
    if anomaly > 50:
        score += 15
        matched.append(f"high_anomaly: score={anomaly:.1f}")

    # Rule 7: Ransom note detection
    if features.get("ransom_note_pattern_flag"):
        score += 30
        mitre.append("T1486")
        matched.append("ransom_note_detected: ransom note filename pattern matched")

    # Rule 8: Rapid extension switching
    if features.get("rapid_extension_switch_flag"):
        score += 25
        mitre.append("T1486")
        matched.append("rapid_extension_switch: mass file rename with extension change")

    # Rule 9: High entropy write ratio
    ratio = float(features.get("high_entropy_write_ratio", 0))
    if ratio > 0.5:
        score += 20
        matched.append(f"high_entropy_writes: {ratio:.0%} of writes have high entropy")

    normalized_score = min(100.0, score)
    confidence = 0.85 if matched else 0.1

    return {
        "score": normalized_score,
        "explanation": "; ".join(matched) if matched else "No behavioral rules triggered",
        "confidence": confidence,
        "layer_name": "behavioral",
        "matched_rules": matched,
        "mitre": list(set(mitre)),
    }


# ── Orchestrator ──────────────────────────────────────────────────────

class LayeredDetectionEngine:
    """
    Orchestrates all 5 detection layers and produces a unified risk assessment.
    """

    # Layer weights for score fusion (tunable)
    DEFAULT_WEIGHTS = {
        "deterministic": 0.25,   # Layer 1: YARA/IOC
        "behavioral": 0.25,      # Layer 2: Rules
        "statistical": 0.15,     # Layer 3: Anomaly
        "ml_ensemble": 0.20,     # Layer 4: ML
        "temporal": 0.15,        # Layer 5: Temporal
    }

    def __init__(self, yara_scanner=None, statistical_detector=None,
                 temporal_detector=None, ml_predict_fn=None,
                 weights: Optional[Dict[str, float]] = None):
        self.yara_scanner = yara_scanner
        self.statistical_detector = statistical_detector
        self.temporal_detector = temporal_detector
        self.ml_predict_fn = ml_predict_fn
        self.weights = weights or self.DEFAULT_WEIGHTS
        self._stats = {"total_scans": 0, "detections": 0}

    def scan(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run all detection layers and produce a unified result.
        Returns: {
            final_score, severity, confidence, mitre_techniques,
            layer_results, explanation, is_ransomware
        }
        """
        self._stats["total_scans"] += 1
        layer_results: Dict[str, Dict[str, Any]] = {}
        all_mitre: List[str] = []

        # Layer 1: Deterministic (YARA/IOC)
        if self.yara_scanner:
            try:
                l1 = self.yara_scanner.scan(telemetry)
                layer_results["deterministic"] = l1
                all_mitre.extend(r.get("mitre", "") for r in l1.get("matched_rules", []))
            except Exception as e:
                logger.error(f"Layer 1 (deterministic) error: {e}")
                layer_results["deterministic"] = {"score": 0, "confidence": 0, "explanation": f"Error: {e}", "layer_name": "deterministic"}

        # Layer 2: Behavioral Rules
        try:
            l2 = behavioral_detection(telemetry)
            layer_results["behavioral"] = l2
            all_mitre.extend(l2.get("mitre", []))
        except Exception as e:
            logger.error(f"Layer 2 (behavioral) error: {e}")
            layer_results["behavioral"] = {"score": 0, "confidence": 0, "explanation": f"Error: {e}", "layer_name": "behavioral"}

        # Layer 3: Statistical Anomaly
        if self.statistical_detector:
            try:
                l3 = self.statistical_detector.scan(telemetry)
                layer_results["statistical"] = l3
            except Exception as e:
                logger.error(f"Layer 3 (statistical) error: {e}")
                layer_results["statistical"] = {"score": 0, "confidence": 0, "explanation": f"Error: {e}", "layer_name": "statistical"}

        # Layer 4: ML Ensemble
        if self.ml_predict_fn:
            try:
                ml_prob = self.ml_predict_fn(telemetry)
                layer_results["ml_ensemble"] = {
                    "score": float(ml_prob) * 100.0,
                    "explanation": f"ML ensemble probability: {ml_prob:.3f}",
                    "confidence": 0.75,
                    "layer_name": "ml_ensemble",
                }
            except Exception as e:
                logger.error(f"Layer 4 (ML) error: {e}")
                layer_results["ml_ensemble"] = {"score": 0, "confidence": 0, "explanation": f"Error: {e}", "layer_name": "ml_ensemble"}

        # Layer 5: Temporal Patterns
        if self.temporal_detector:
            try:
                l5 = self.temporal_detector.scan(telemetry)
                layer_results["temporal"] = l5
                for seq in l5.get("matched_sequences", []):
                    all_mitre.extend(
                        m for phase in l5.get("active_phases", [])
                        for m in phase.get("mitre", [])
                    )
            except Exception as e:
                logger.error(f"Layer 5 (temporal) error: {e}")
                layer_results["temporal"] = {"score": 0, "confidence": 0, "explanation": f"Error: {e}", "layer_name": "temporal"}

        # ── Fuse layer scores ─────────────────────────────────────────
        final_score, confidence = self._fuse_scores(layer_results)
        severity = self._score_to_severity(final_score)
        is_ransomware = final_score >= 65.0

        if is_ransomware:
            self._stats["detections"] += 1

        # Build unified explanation
        top_explanations = []
        for layer_name, result in sorted(layer_results.items(), key=lambda x: x[1].get("score", 0), reverse=True):
            if result.get("score", 0) > 0:
                top_explanations.append(f"[{layer_name}:{result['score']:.0f}] {result.get('explanation', '')[:120]}")

        unique_mitre = list(set(m for m in all_mitre if m))

        return {
            "final_score": round(final_score, 2),
            "severity": severity,
            "confidence": round(confidence, 2),
            "is_ransomware": is_ransomware,
            "mitre_techniques": unique_mitre,
            "layer_results": layer_results,
            "explanation": " | ".join(top_explanations[:5]) if top_explanations else "All layers clean",
        }

    def get_stats(self) -> Dict[str, Any]:
        return dict(self._stats)

    # ── Internal ──────────────────────────────────────────────────────

    def _fuse_scores(self, layer_results: Dict[str, Dict[str, Any]]) -> tuple:
        """
        Confidence-weighted score fusion across all layers.
        Higher-confidence layers have more influence on the final score.
        """
        weighted_sum = 0.0
        weight_total = 0.0
        max_confidence = 0.0

        for layer_name, weight in self.weights.items():
            result = layer_results.get(layer_name, {})
            score = float(result.get("score", 0))
            confidence = float(result.get("confidence", 0))

            # Confidence-adjusted weight
            effective_weight = weight * confidence
            weighted_sum += score * effective_weight
            weight_total += effective_weight
            max_confidence = max(max_confidence, confidence)

        if weight_total > 0:
            final_score = weighted_sum / weight_total
        else:
            final_score = 0.0

        # If ANY layer has very high score (>80) with high confidence (>0.8),
        # boost the final score to avoid under-scoring obvious threats
        for result in layer_results.values():
            if float(result.get("score", 0)) > 80 and float(result.get("confidence", 0)) > 0.8:
                final_score = max(final_score, float(result["score"]) * 0.85)

        return min(100.0, final_score), max_confidence

    @staticmethod
    def _score_to_severity(score: float) -> str:
        if score >= 80:
            return "Critical"
        elif score >= 60:
            return "High"
        elif score >= 40:
            return "Medium"
        else:
            return "Low"


# ── Preserved compatibility functions ─────────────────────────────────

def rule_based_detection(features):
    """Backward-compatible wrapper for the behavioral layer."""
    result = behavioral_detection(features)
    score = result["score"]
    mitre = result.get("mitre", [])
    return score, list(set(mitre))

def hybrid_detection(ml_probability, features):
    """Backward-compatible wrapper for legacy callers."""
    rule_score, mitre = rule_based_detection(features)
    ml_score = ml_probability * 100
    anomaly_score = float(features.get("anomaly_score", 0.0))
    final_score = (ml_score * 0.5) + (rule_score * 0.3) + (anomaly_score * 0.2)
    if final_score >= 80:
        severity = "Critical"
    elif final_score >= 60:
        severity = "High"
    elif final_score >= 40:
        severity = "Medium"
    else:
        severity = "Low"
    return final_score, severity, mitre

def escalation_policy(severity, previous_alerts_count):
    if severity == "Critical":
        return "IMMEDIATE RESPONSE REQUIRED"
    if severity == "High" and previous_alerts_count > 5:
        return "ESCALATE TO SOC LEAD"
    return "MONITOR"

def rules_confirm(features):
    high_mod = float(features.get("file_mod_rate", 0.0)) > 80
    entropy_spike = float(features.get("file_entropy", 0.0)) > 7.0 or float(features.get("average_entropy_delta", 0.0)) > 1.0
    rename_or_ext = bool(features.get("rapid_extension_switch_flag")) or float(features.get("rename_rate", 0.0)) > 5.0 or float(features.get("extension_diversity_score", 0.0)) > 0.5
    return high_mod and entropy_spike and rename_or_ext

def two_stage_decision(decision: str, fused_score: float, features) -> str:
    if decision == "ransomware":
        if not rules_confirm(features):
            return "suspicious"
    return decision

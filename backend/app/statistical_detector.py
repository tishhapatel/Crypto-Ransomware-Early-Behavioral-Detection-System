"""
Layer 3: Statistical / Anomaly Detection
=========================================
Per-host baseline profiling with rolling Z-score deviation detection.
Tracks behavioral metrics over time and flags deviations from learned
normal behavior. Uses adaptive thresholds that adjust to the host's
typical workload.

Each scan returns: {score, explanation, confidence, layer_name}
"""

import math
import time
import logging
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Features to track for baseline profiling
TRACKED_FEATURES = [
    "file_entropy",
    "file_mod_rate",
    "crypto_api_usage",
    "process_anomaly_score",
    "extension_changes",
    "shadow_copy_del",
    "registry_persistence",
]

# Z-score thresholds for different severity levels
Z_THRESHOLDS = {
    "critical": 3.5,   # >3.5 std devs = definitely anomalous
    "high": 2.5,       # >2.5 std devs = highly suspicious
    "medium": 1.8,     # >1.8 std devs = moderately suspicious
    "low": 1.2,        # >1.2 std devs = mildly unusual
}

# Minimum observations before baseline is considered valid
MIN_BASELINE_SIZE = 20


class HostBaseline:
    """Rolling baseline for a single host's behavioral metrics."""

    def __init__(self, window_size: int = 500):
        self.window_size = window_size
        self.feature_windows: Dict[str, deque] = defaultdict(lambda: deque(maxlen=window_size))
        self.created_at = time.time()
        self.observation_count = 0

    def add_observation(self, features: Dict[str, float]):
        """Add a new telemetry observation to the baseline."""
        self.observation_count += 1
        for feat_name in TRACKED_FEATURES:
            val = features.get(feat_name)
            if val is not None:
                self.feature_windows[feat_name].append(float(val))

    def get_stats(self, feature: str) -> Optional[Tuple[float, float]]:
        """Return (mean, stddev) for a feature, or None if insufficient data."""
        window = self.feature_windows.get(feature)
        if not window or len(window) < MIN_BASELINE_SIZE:
            return None
        values = list(window)
        n = len(values)
        mean = sum(values) / n
        variance = sum((x - mean) ** 2 for x in values) / n
        stddev = math.sqrt(variance) if variance > 0 else 0.001  # avoid div-by-zero
        return mean, stddev

    def compute_z_score(self, feature: str, value: float) -> Optional[float]:
        """Compute Z-score for a value against the baseline."""
        stats = self.get_stats(feature)
        if stats is None:
            return None
        mean, stddev = stats
        return (value - mean) / stddev

    @property
    def is_mature(self) -> bool:
        """Whether the baseline has enough observations to be reliable."""
        return self.observation_count >= MIN_BASELINE_SIZE


class StatisticalDetector:
    """Layer 3: Statistical anomaly detection with per-host baselines."""

    LAYER_NAME = "statistical"

    def __init__(self, baseline_window: int = 500):
        self.baselines: Dict[str, HostBaseline] = {}
        self.baseline_window = baseline_window
        self._stats = {"scans": 0, "anomalies_detected": 0}

    # ── Public API ────────────────────────────────────────────────────

    def scan(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate telemetry against the host's baseline.
        Returns: {score, explanation, confidence, layer_name, deviations}
        """
        self._stats["scans"] += 1
        hostname = telemetry.get("hostname", "default")
        baseline = self._get_or_create_baseline(hostname)

        # Extract feature values
        feature_values: Dict[str, float] = {}
        for feat in TRACKED_FEATURES:
            val = telemetry.get(feat)
            if val is not None:
                feature_values[feat] = float(val)

        # Compute deviations
        deviations: List[Dict[str, Any]] = []
        z_scores: List[float] = []

        for feat, value in feature_values.items():
            z = baseline.compute_z_score(feat, value)
            if z is not None:
                z_scores.append(abs(z))
                severity = self._z_to_severity(abs(z))
                if severity:
                    deviations.append({
                        "feature": feat,
                        "value": value,
                        "z_score": round(z, 2),
                        "severity": severity,
                        "stats": baseline.get_stats(feat),
                    })

        # Update baseline with current observation
        baseline.add_observation(feature_values)

        # Calculate aggregate score
        if not z_scores:
            score = 0.0
            confidence = 0.1 if not baseline.is_mature else 0.3
        else:
            # Use the max Z-score and average as combined signal
            max_z = max(z_scores)
            avg_z = sum(z_scores) / len(z_scores)
            # Weighted combination: max matters more than average
            combined_z = 0.7 * max_z + 0.3 * avg_z
            # Map Z-score to 0-100 scale (sigmoid-like)
            score = min(100.0, (combined_z / 4.0) * 100.0)
            # Confidence increases with baseline maturity
            maturity_factor = min(1.0, baseline.observation_count / 100.0)
            confidence = 0.5 + (0.4 * maturity_factor)

        if deviations:
            self._stats["anomalies_detected"] += 1

        # Build explanation
        explanations = []
        if not baseline.is_mature:
            explanations.append(f"Baseline learning ({baseline.observation_count}/{MIN_BASELINE_SIZE} observations)")
        for dev in sorted(deviations, key=lambda d: abs(d["z_score"]), reverse=True)[:3]:
            stats = dev["stats"]
            if stats:
                mean, std = stats
                explanations.append(
                    f"{dev['feature']}: value={dev['value']:.2f}, "
                    f"baseline={mean:.2f}±{std:.2f}, "
                    f"z={dev['z_score']:+.1f}σ [{dev['severity']}]"
                )

        return {
            "score": round(score, 2),
            "explanation": "; ".join(explanations) if explanations else "Within normal baseline",
            "confidence": round(confidence, 2),
            "layer_name": self.LAYER_NAME,
            "deviations": deviations,
            "baseline_mature": baseline.is_mature,
        }

    def get_baseline_info(self, hostname: str) -> Dict[str, Any]:
        """Return baseline statistics for a host."""
        baseline = self.baselines.get(hostname)
        if not baseline:
            return {"exists": False}
        info = {
            "exists": True,
            "observation_count": baseline.observation_count,
            "is_mature": baseline.is_mature,
            "created_at": baseline.created_at,
            "features": {},
        }
        for feat in TRACKED_FEATURES:
            stats = baseline.get_stats(feat)
            if stats:
                mean, std = stats
                info["features"][feat] = {"mean": round(mean, 3), "stddev": round(std, 3)}
        return info

    def reset_baseline(self, hostname: str):
        """Reset the baseline for a host (e.g., after confirmed false positive)."""
        if hostname in self.baselines:
            del self.baselines[hostname]
            logger.info(f"Baseline reset for host: {hostname}")

    def get_stats(self) -> Dict[str, int]:
        return {**self._stats, "tracked_hosts": len(self.baselines)}

    # ── Internal helpers ──────────────────────────────────────────────

    def _get_or_create_baseline(self, hostname: str) -> HostBaseline:
        if hostname not in self.baselines:
            self.baselines[hostname] = HostBaseline(self.baseline_window)
        return self.baselines[hostname]

    @staticmethod
    def _z_to_severity(abs_z: float) -> Optional[str]:
        """Map absolute Z-score to severity level."""
        if abs_z >= Z_THRESHOLDS["critical"]:
            return "critical"
        elif abs_z >= Z_THRESHOLDS["high"]:
            return "high"
        elif abs_z >= Z_THRESHOLDS["medium"]:
            return "medium"
        elif abs_z >= Z_THRESHOLDS["low"]:
            return "low"
        return None

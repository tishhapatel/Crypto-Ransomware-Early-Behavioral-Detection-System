"""
Layer 5: Temporal Pattern Detection
====================================
Models multi-step attack sequences using a sliding-window state machine.
Detects attack phase progression (recon → persistence → execution → impact)
and low-and-slow ransomware patterns that evade burst-based detectors.

Each scan returns: {score, explanation, confidence, layer_name}
"""

import time
import logging
from enum import Enum
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)


class AttackPhase(Enum):
    """Kill chain phases mapped to observable behaviors."""
    RECON = "reconnaissance"
    PERSISTENCE = "persistence"
    DEFENSE_EVASION = "defense_evasion"
    EXECUTION = "execution"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


# ── Phase detection rules ─────────────────────────────────────────────
# Each rule maps telemetry signals to attack phases
PHASE_INDICATORS = {
    AttackPhase.RECON: {
        "conditions": [
            {"field": "process_anomaly_score", "op": ">", "value": 5.0},
        ],
        "description": "Process scanning / system discovery",
        "mitre": ["T1083", "T1057", "T1082"],
    },
    AttackPhase.PERSISTENCE: {
        "conditions": [
            {"field": "registry_persistence", "op": ">=", "value": 1},
        ],
        "description": "Registry persistence established",
        "mitre": ["T1547", "T1053"],
    },
    AttackPhase.DEFENSE_EVASION: {
        "conditions": [
            {"field": "shadow_copy_del", "op": ">=", "value": 1},
        ],
        "description": "Recovery mechanisms disabled",
        "mitre": ["T1490", "T1562"],
    },
    AttackPhase.EXECUTION: {
        "conditions": [
            {"field": "crypto_api_usage", "op": ">", "value": 5},
        ],
        "description": "Cryptographic operations detected",
        "mitre": ["T1059", "T1204"],
    },
    AttackPhase.IMPACT: {
        "conditions": [
            {"field": "file_entropy", "op": ">", "value": 7.0},
            {"field": "file_mod_rate", "op": ">", "value": 50},
        ],
        "description": "Mass file encryption in progress",
        "mitre": ["T1486"],
    },
}

# Attack sequence patterns (ordered phases that indicate a coordinated attack)
ATTACK_SEQUENCES = [
    {
        "name": "ransomware_kill_chain",
        "description": "Full ransomware kill chain detected",
        "phases": [AttackPhase.RECON, AttackPhase.PERSISTENCE, AttackPhase.DEFENSE_EVASION, AttackPhase.IMPACT],
        "min_phases": 3,  # at least 3 of 4 phases must be observed
        "max_window_seconds": 3600,  # within 1 hour
        "score": 90,
    },
    {
        "name": "rapid_encryption",
        "description": "Rapid encryption attack (skip recon/persistence)",
        "phases": [AttackPhase.DEFENSE_EVASION, AttackPhase.EXECUTION, AttackPhase.IMPACT],
        "min_phases": 2,
        "max_window_seconds": 300,  # within 5 minutes
        "score": 85,
    },
    {
        "name": "low_and_slow",
        "description": "Low-and-slow ransomware (gradual file encryption)",
        "phases": [AttackPhase.PERSISTENCE, AttackPhase.IMPACT],
        "min_phases": 2,
        "max_window_seconds": 86400,  # within 24 hours
        "score": 70,
    },
    {
        "name": "fileless_attack",
        "description": "Fileless attack via script execution + persistence",
        "phases": [AttackPhase.EXECUTION, AttackPhase.PERSISTENCE],
        "min_phases": 2,
        "max_window_seconds": 600,
        "score": 65,
    },
]


class ProcessPhaseTracker:
    """Tracks observed attack phases for a single process/host."""

    def __init__(self, max_age_seconds: int = 86400):
        self.max_age = max_age_seconds
        self.phase_history: List[Dict[str, Any]] = []

    def add_phase(self, phase: AttackPhase, timestamp: float, details: str = ""):
        """Record an observed phase."""
        self.phase_history.append({
            "phase": phase,
            "timestamp": timestamp,
            "details": details,
        })
        self._prune_old()

    def get_phases_in_window(self, window_seconds: float) -> List[Dict[str, Any]]:
        """Return phases observed within the last N seconds."""
        cutoff = time.time() - window_seconds
        return [p for p in self.phase_history if p["timestamp"] >= cutoff]

    def has_phases(self, required: List[AttackPhase], min_count: int, window_seconds: float) -> bool:
        """Check if at least min_count of the required phases have been observed in the window."""
        recent = self.get_phases_in_window(window_seconds)
        observed = {p["phase"] for p in recent}
        match_count = sum(1 for phase in required if phase in observed)
        return match_count >= min_count

    def _prune_old(self):
        """Remove phases older than max_age."""
        cutoff = time.time() - self.max_age
        self.phase_history = [p for p in self.phase_history if p["timestamp"] >= cutoff]


class TemporalDetector:
    """Layer 5: Temporal attack sequence detection."""

    LAYER_NAME = "temporal"

    def __init__(self):
        self.trackers: Dict[str, ProcessPhaseTracker] = defaultdict(ProcessPhaseTracker)
        self._stats = {"scans": 0, "sequences_detected": 0, "phases_observed": 0}

    # ── Public API ────────────────────────────────────────────────────

    def scan(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate telemetry for temporal attack patterns.
        Returns: {score, explanation, confidence, layer_name, active_phases, matched_sequences}
        """
        self._stats["scans"] += 1
        now = time.time()
        hostname = telemetry.get("hostname", "default")
        tracker = self.trackers[hostname]

        # 1. Detect current phases from telemetry
        active_phases: List[Dict[str, Any]] = []
        for phase, config in PHASE_INDICATORS.items():
            if self._evaluate_conditions(telemetry, config["conditions"]):
                tracker.add_phase(phase, now, config["description"])
                active_phases.append({
                    "phase": phase.value,
                    "description": config["description"],
                    "mitre": config["mitre"],
                })
                self._stats["phases_observed"] += 1

        # 2. Check for multi-step attack sequences
        matched_sequences: List[Dict[str, Any]] = []
        max_score = 0.0

        for seq in ATTACK_SEQUENCES:
            if tracker.has_phases(seq["phases"], seq["min_phases"], seq["max_window_seconds"]):
                matched_sequences.append({
                    "name": seq["name"],
                    "description": seq["description"],
                    "score": seq["score"],
                    "phases_required": [p.value for p in seq["phases"]],
                    "window_seconds": seq["max_window_seconds"],
                })
                max_score = max(max_score, seq["score"])
                self._stats["sequences_detected"] += 1

        # 3. Low-and-slow detection: check for gradual file entropy increase
        slow_score = self._detect_low_and_slow(telemetry, tracker)
        max_score = max(max_score, slow_score)

        # 4. Phase-only scoring (even without full sequence match)
        if not matched_sequences and active_phases:
            phase_score = len(active_phases) * 15.0  # each phase adds 15 points
            max_score = max(max_score, min(50.0, phase_score))

        # Build explanation
        explanations = []
        for seq in matched_sequences:
            explanations.append(f"⚠ SEQUENCE: {seq['description']}")
        for phase in active_phases:
            explanations.append(f"Phase active: {phase['description']}")
        if slow_score > 0:
            explanations.append(f"Low-and-slow pattern detected (score: {slow_score:.0f})")

        confidence = 0.85 if matched_sequences else (0.5 if active_phases else 0.1)

        return {
            "score": round(min(100.0, max_score), 2),
            "explanation": "; ".join(explanations) if explanations else "No temporal patterns detected",
            "confidence": round(confidence, 2),
            "layer_name": self.LAYER_NAME,
            "active_phases": active_phases,
            "matched_sequences": matched_sequences,
        }

    def get_timeline(self, hostname: str) -> List[Dict[str, Any]]:
        """Return the phase timeline for a host."""
        tracker = self.trackers.get(hostname)
        if not tracker:
            return []
        return [
            {
                "phase": p["phase"].value,
                "timestamp": p["timestamp"],
                "details": p["details"],
            }
            for p in tracker.phase_history
        ]

    def get_stats(self) -> Dict[str, Any]:
        return {**self._stats, "tracked_hosts": len(self.trackers)}

    # ── Internal helpers ──────────────────────────────────────────────

    @staticmethod
    def _evaluate_conditions(telemetry: Dict[str, Any], conditions: List[Dict[str, Any]]) -> bool:
        """Check if ALL conditions in a phase indicator are met."""
        for cond in conditions:
            value = telemetry.get(cond["field"])
            if value is None:
                return False
            try:
                value = float(value)
            except (ValueError, TypeError):
                return False
            threshold = cond["value"]
            op = cond["op"]
            if op == ">" and not (value > threshold):
                return False
            elif op == ">=" and not (value >= threshold):
                return False
            elif op == "<" and not (value < threshold):
                return False
            elif op == "==" and not (value == threshold):
                return False
        return True

    def _detect_low_and_slow(self, telemetry: Dict[str, Any], tracker: ProcessPhaseTracker) -> float:
        """
        Detect low-and-slow ransomware: gradual file encryption over extended periods.
        Key indicator: repeated small entropy spikes that individually look normal.
        """
        # Check if we've seen impact phase multiple times over a long window
        impact_events = [
            p for p in tracker.get_phases_in_window(7200)  # 2 hour window
            if p["phase"] == AttackPhase.IMPACT
        ]
        if len(impact_events) >= 3:
            # Multiple impact events spread over time = low-and-slow pattern
            time_span = impact_events[-1]["timestamp"] - impact_events[0]["timestamp"]
            if time_span > 300:  # spread over at least 5 minutes
                return 60.0

        # Check for persistent low-level file modification
        entropy = float(telemetry.get("file_entropy", 0))
        mod_rate = float(telemetry.get("file_mod_rate", 0))
        if 5.0 < entropy < 7.0 and 10 < mod_rate < 50:
            # Moderate entropy + moderate file mods = potential slow encryption
            return 25.0

        return 0.0

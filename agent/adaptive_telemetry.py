import logging
import time
from typing import Dict, Any

logger = logging.getLogger(__name__)

class AdaptiveTelemetryController:
    """
    Tier-8 Micro-Optimization: Adaptive Telemetry Intelligence
    Dynamically modulates the detail of telemetry based on the real-time endpoint risk.
    - LOW Risk: Minimal telemetry (Heartbeats, critical process starts)
    - MEDIUM Risk: Partial telemetry (Adds network flows, routine registry mods)
    - HIGH Risk: Full telemetry (Raw ETW, memory mapping, deep packet inspection)
    """
    def __init__(self):
        self.endpoint_risk_mode = "LOW"
        self.last_risk_update = time.time()
        self.high_risk_cooldown = 3600 # 1 hour cooldown before dropping back to Medium/Low

    def update_risk_score(self, fused_anomaly_score: float):
        """Update the agent's localized risk state."""
        current_time = time.time()
        
        if fused_anomaly_score >= 65.0:
            self.endpoint_risk_mode = "HIGH"
            self.last_risk_update = current_time
        elif fused_anomaly_score >= 35.0 and self.endpoint_risk_mode != "HIGH":
            self.endpoint_risk_mode = "MEDIUM"
            self.last_risk_update = current_time
        elif current_time - self.last_risk_update > self.high_risk_cooldown:
            self.endpoint_risk_mode = "LOW"

    def filter_telemetry(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Strip low-value fields from the payload if the endpoint is not actively risky.
        Reduces bandwidth and backend Elasticsearch compute cost.
        """
        if self.endpoint_risk_mode == "HIGH":
            return event # Send full raw data for SOC investigation
            
        filtered = dict(event)
        
        if self.endpoint_risk_mode == "LOW":
            # Strip heavy arrays and memory dumps, keeping only key metadata
            filtered.pop("raw_etw_trace", None)
            filtered.pop("memory_dump_preview", None)
            filtered.pop("ja3_hash", None)
            filtered.pop("packet_entropy", None)
            
        if self.endpoint_risk_mode == "MEDIUM":
            # Keep network metadata but drop raw memory strings
            filtered.pop("memory_dump_preview", None)
            filtered.pop("raw_etw_trace", None)

        return filtered

adaptive_telemetry = AdaptiveTelemetryController()

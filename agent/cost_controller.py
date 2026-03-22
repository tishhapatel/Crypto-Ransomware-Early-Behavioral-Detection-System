import os
import time
import psutil
import logging
from collections import deque

logger = logging.getLogger(__name__)

# Enterprise Hardening: Telemetry Cost & Performance Config
MAX_CPU_PERCENT = float(os.getenv("MAX_AGENT_CPU", "5.0"))
MAX_MEMORY_MB = float(os.getenv("MAX_AGENT_MEM_MB", "150.0"))

class CostController:
    """
    Enterprise SRE Hardening:
    Manages agent performance overhead and telemetry transmission costs.
    Implements dynamic sampling and CPU throttling.
    """
    def __init__(self):
        self.process = psutil.Process(os.getpid())
        self.baseline_cpu = 0.0
        self.total_dropped = 0
        self.event_hashes = deque(maxlen=5000) # Deduplication cache
        self.last_check_time = time.time()
        self.current_risk_mode = "LOW" # Modes: LOW, MEDIUM, CRITICAL
        
    def enforce_cpu_limits(self):
        """
        Throttle the agent loop if it exceeds the maximum allowed CPU percentage.
        Target: < 5% CPU usage.
        """
        try:
            # Measure CPU usage over a short non-blocking interval
            cpu_usage = self.process.cpu_percent(interval=None) / psutil.cpu_count()
            if cpu_usage > MAX_CPU_PERCENT:
                throttle_time = (cpu_usage - MAX_CPU_PERCENT) * 0.1
                throttle_time = min(throttle_time, 2.0) # Cap throttle sleep
                logger.warning(f"Agent CPU threshold exceeded ({cpu_usage:.1f}% > {MAX_CPU_PERCENT}%). Throttling for {throttle_time:.2f}s")
                time.sleep(throttle_time)
                
            mem_info = self.process.memory_info()
            mem_mb = mem_info.rss / (1024 * 1024)
            if mem_mb > MAX_MEMORY_MB:
                logger.warning(f"Agent Memory threshold exceeded ({mem_mb:.1f}MB > {MAX_MEMORY_MB}MB). Triggering garbage collection.")
                import gc
                gc.collect()
        except Exception as e:
            logger.error(f"Error enforcing performance limits: {e}")

    def update_risk_mode(self, anomaly_score: float):
        """Dynamically adjust risk mode based on recent anomaly scores."""
        if anomaly_score >= 60.0:
            self.current_risk_mode = "CRITICAL"
        elif anomaly_score >= 30.0:
            self.current_risk_mode = "MEDIUM"
        else:
            self.current_risk_mode = "LOW"

    def should_sample_event(self, data: dict) -> bool:
        """
        Telemetry Cost Control:
        Determine if an event should be sent or dropped/sampled out.
        """
        # Always send critical/malicious events
        if data.get("process_anomaly_score", 0) > 40.0 or data.get("anomaly_score", 0) > 40.0:
            return True

        # Deduplication of identical benign events within the window
        # Create a deterministic hash of the event contents minus varying timestamps
        dedup_keys = [
            str(data.get("process_name")),
            str(data.get("file_mod_rate")),
            str(data.get("crypto_api_usage")),
            str(data.get("network_activity_score", 0))
        ]
        event_hash = hash("_".join(dedup_keys))
        
        if event_hash in self.event_hashes:
            # We already sent an identical payload recently. Drop it to save cost.
            # Unless we are in CRITICAL mode where we want full fidelity.
            if self.current_risk_mode != "CRITICAL":
                self.total_dropped += 1
                return False
        
        self.event_hashes.append(event_hash)

        # Dynamic sampling based on risk mode
        if self.current_risk_mode == "LOW":
            # 1 in 5 chance of sending benign heartbeat-like telemetry
            import random
            if random.random() > 0.2:
                self.total_dropped += 1
                return False
                
        return True

cost_controller = CostController()

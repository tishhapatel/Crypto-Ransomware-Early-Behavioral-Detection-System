import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)

class CostPerSignalEngine:
    """
    Tier-8 Micro-Optimization: Cost-Per-Signal Optimization
    Dynamically tracks the True Positive (TP) contribution of specific telemetry 
    signals versus their cloud compute/storage costs. Automatically requests 
    the agent to disable low-ROI signals.
    """
    def __init__(self):
        # ROI = (True Positives * Signal Weight) / Cost Per MB
        self.signal_stats = {
            "Registry_Mod": {"hits": 0, "tp_contribution": 0.0, "cost_mb": 0.5, "enabled": True},
            "File_Read_Bulk": {"hits": 0, "tp_contribution": 0.0, "cost_mb": 20.0, "enabled": True},
            "Process_Injection": {"hits": 0, "tp_contribution": 0.0, "cost_mb": 2.0, "enabled": True},
            "Encrypted_TLS_Entropy": {"hits": 0, "tp_contribution": 0.0, "cost_mb": 5.0, "enabled": True}
        }
        self.roi_threshold = 0.02 # Minimum ROI required to keep a signal active

    def record_signal_contribution(self, signal_name: str, is_true_positive: bool, weight: float = 1.0):
        """Update historical signal efficacy."""
        if signal_name in self.signal_stats:
            self.signal_stats[signal_name]["hits"] += 1
            if is_true_positive:
                self.signal_stats[signal_name]["tp_contribution"] += weight

    def evaluate_signal_roi(self) -> Dict[str, bool]:
        """
        Calculate cost-efficiency of signals. If a signal costs too much
        overhead but rarely contributes to a True Positive ML detection, disable it.
        """
        updates = {}
        for sig, stats in self.signal_stats.items():
            if stats["hits"] < 100:
                continue # Need more data
                
            # Compute Return on Investment (ROI)
            roi = (stats["tp_contribution"] / stats["hits"]) / stats["cost_mb"]
            
            if roi < self.roi_threshold and stats["enabled"]:
                logger.warning(f"COST OPTIMIZATION: Signal {sig} has poor ROI ({roi:.3f}). Instructing endpoints to disable collection.")
                self.signal_stats[sig]["enabled"] = False
                updates[sig] = False
                
            elif roi >= (self.roi_threshold * 1.5) and not stats["enabled"]:
                # Re-enable if the network context makes it valuable again
                logger.info(f"COST OPTIMIZATION: Re-enabling signal {sig}.")
                self.signal_stats[sig]["enabled"] = True
                updates[sig] = True
                
        return updates

cost_optimizer = CostPerSignalEngine()

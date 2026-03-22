import logging
import time
from typing import Tuple

logger = logging.getLogger(__name__)

class BlastRadiusController:
    """
    Tier-8 Micro-Optimization: Response Blast Radius Control
    Maintains a distributed circuit breaker on autonomous response actions (like host isolation)
    to prevent a compromised ML model or bad rule from causing a global denial-of-service.
    """
    def __init__(self):
        self.action_history = []
        # Max 5 isolations authorized per 5-minute rolling window by default
        self.max_actions_per_window = 5 
        self.window_seconds = 300

    def authorize_isolation(self, hostname: str, severity: str) -> Tuple[bool, str]:
        """
        Check if we are exceeding the global response rate-limit.
        """
        current_time = time.time()
        
        # Clean up history outside the rolling window
        self.action_history = [t for t in self.action_history if current_time - t < self.window_seconds]
        
        # Override for ultra-critical mega-outbreaks? Unsafe.
        # Strict circuit breaker ensures SOC must manually approve after N automated containment actions.
        if len(self.action_history) >= self.max_actions_per_window:
            logger.critical(f"BLAST RADIUS LIMIT EXCEEDED. Blocking automated isolation for {hostname}. SOC Manual Approval Required.")
            return False, "Rate limit exceeded (Cascading failure prevention circuit breaker tripped)"
            
        self.action_history.append(current_time)
        return True, "Authorized"

# Singleton controller
blast_radius = BlastRadiusController()

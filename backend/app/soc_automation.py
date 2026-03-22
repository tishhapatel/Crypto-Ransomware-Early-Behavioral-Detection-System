import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class SOCAutomationSystem:
    """
    Tier-8 Elite EDR: Full SOC Automation
    Automated incident triage, case prioritization, and AI-generated investigation 
    summaries to eliminate analyst alert fatigue.
    """
    def __init__(self):
        self.active_cases = {}
        # Tier-8 Micro-Optimization: SOC Load Management
        self.analyst_queues = {
            "tier_1": [],
            "tier_2": [],
            "tier_3_IR": []
        }
        self.soc_load_factor = 0.0 # Scales from 0.0 (idle) to 1.0 (overwhelmed)

    def update_soc_load(self, pending_tickets: int):
        """Dynamically adjust auto-dismissal thresholds based on SOC backlog."""
        self.soc_load_factor = min(1.0, pending_tickets / 1000.0)
        if self.soc_load_factor > 0.8:
            logger.warning("SOC is overwhelmed! Aggressively tuning auto-dismissal confidence thresholds.")

    def triage_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate an incoming alert and decide whether to group it into an 
        existing case, auto-resolve it as benign, or escalate it immediately.
        """
        severity = alert_data.get("severity", "low")
        confidence = alert_data.get("confidence", 0.0)
        host = alert_data.get("hostname", "unknown")
        
        triage_decision = {
            "case_id": None,
            "action": "queue",
            "priority": "low",
            "ai_summary": ""
        }
        
        # 1. Triage & Prioritization (With dynamic SOC Load Management)
        if severity == "ransomware" and confidence > 0.90:
            triage_decision["action"] = "escalate_immediately"
            triage_decision["priority"] = "critical"
            self.analyst_queues["tier_3_IR"].append(alert_data)
            
        elif confidence < (0.60 + (self.soc_load_factor * 0.20)) and severity != "ransomware":
            # Auto-dismiss noise. Threshold scales up with SOC load (max 0.80 dismiss limit)
            triage_decision["action"] = "auto_resolve_benign"
            triage_decision["priority"] = "none"
            logger.info("Alert auto-dismissed due to low confidence and high SOC load.")
            
        else:
            triage_decision["action"] = "queue_for_analyst"
            triage_decision["priority"] = "medium"
            if severity == "high" or confidence > 0.8:
                triage_decision["priority"] = "high"
                self.analyst_queues["tier_2"].append(alert_data)
            else:
                self.analyst_queues["tier_1"].append(alert_data)
                
        # 2. Case Grouping
        case_key = f"CASE-{host}-{severity}"
        if case_key not in self.active_cases:
            self.active_cases[case_key] = {"alerts": []}
            
        self.active_cases[case_key]["alerts"].append(alert_data)
        triage_decision["case_id"] = case_key
        
        # 3. AI-Generated Investigation Summary
        if triage_decision["action"] in ("escalate_immediately", "queue_for_analyst"):
            triage_decision["ai_summary"] = self._generate_ai_summary(alert_data, self.active_cases[case_key]["alerts"])
            
        return triage_decision

    def _generate_ai_summary(self, trigger_alert: Dict[str, Any], historical_alerts: List[Dict[str, Any]]) -> str:
        """
        Mock AI Summary generation using LLM models or rule templates.
        Condenses a massive alert stream into a single human-readable paragraph.
        """
        process = trigger_alert.get("process_name", "Unknown process")
        mitre = trigger_alert.get("mitre_techniques", [])
        mitre_str = ", ".join(mitre) if mitre else "no specific MITRE tactics"
        
        summary = (
            f"AI Triage Summary: {process} triggered a high-confidence alert associated with {mitre_str}. "
            f"This matches {len(historical_alerts)} prior anomalous historical behaviors on this endpoint. "
            f"Likely execution phase of kill-chain. Analyst review strongly recommended."
        )
        return summary

soc_automation = SOCAutomationSystem()

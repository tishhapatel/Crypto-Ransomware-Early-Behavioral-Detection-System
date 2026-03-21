import logging

logger = logging.getLogger(__name__)

class BehavioralRulesEngine:
    def __init__(self, entropy_threshold=7.5, file_mod_threshold=50):
        self.entropy_threshold = entropy_threshold
        self.file_mod_threshold = file_mod_threshold

    def evaluate(self, telemetry_data: dict) -> dict:
        """
        Evaluates incoming telemetry against behavioral rules.
        Returns a dictionary containing matched rules and a calculated risk score.
        """
        matched_rules = []
        risk_score = 0.0

        file_mod_rate = telemetry_data.get("file_mod_rate", 0)
        entropy = telemetry_data.get("file_entropy", 0.0)
        ext_changes = telemetry_data.get("extension_changes", 0)
        shadow_del = telemetry_data.get("shadow_copy_del", 0)
        crypto_usage = telemetry_data.get("crypto_api_usage", 0)

        # Rule 1: Rapid Encryption
        if file_mod_rate > self.file_mod_threshold and entropy > self.entropy_threshold:
            matched_rules.append("rapid_encryption_detected")
            risk_score += 40.0

        # Rule 2: File Extension Changes
        if ext_changes > 10:
            matched_rules.append("mass_extension_changes")
            risk_score += 30.0

        # Rule 3: Shadow Copy Deletion
        if shadow_del > 0:
            matched_rules.append("shadow_copy_deletion")
            risk_score += 50.0

        # Rule 4: High Crypto API Usage
        if crypto_usage > 10:
            matched_rules.append("high_crypto_usage")
            risk_score += 20.0

        is_ransomware = risk_score >= 60.0

        return {
            "is_ransomware": is_ransomware,
            "risk_score": min(risk_score, 100.0),
            "matched_rules": matched_rules
        }

def analyze_process_chain(process_tree: list) -> bool:
    """
    Analyzes process parent-child relationships for suspicious patterns.
    E.g., Word -> PowerShell -> vssadmin
    """
    suspicious_chains = [
        ["winword.exe", "powershell.exe", "vssadmin.exe"],
        ["excel.exe", "cmd.exe", "wmic.exe"]
    ]
    
    chain = [p.get("name", "").lower() for p in process_tree]
    for sus_chain in suspicious_chains:
        # Check if sus_chain is a subsequence of chain
        it = iter(chain)
        if all(any(c == item for c in it) for item in sus_chain):
            return True
            
    return False

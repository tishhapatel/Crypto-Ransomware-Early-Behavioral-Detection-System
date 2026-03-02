def rule_based_detection(features):
    score = 0
    mitre = []
    if features["file_entropy"] > 7.5:
        score += 30
        mitre.append("T1486")
    if features["file_mod_rate"] > 100:
        score += 25
        mitre.append("T1486")
    if features["shadow_copy_del"] == 1:
        score += 20
        mitre.append("T1490")
    if features["registry_persistence"] == 1:
        score += 15
        mitre.append("T1547")
    if features["crypto_api_usage"] > 20:
        score += 10
        mitre.append("T1059")
    return score, list(set(mitre))

def hybrid_detection(ml_probability, features):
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

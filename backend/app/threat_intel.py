import os
import json
import requests

VT_API_KEY = os.getenv("VT_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")

def _safe_get(url, headers=None, params=None, timeout=5):
    try:
        r = requests.get(url, headers=headers or {}, params=params or {}, timeout=timeout)
        if r.ok:
            return r.json()
    except Exception:
        pass
    return None

def enrich_hash(hash_value: str):
    result = {"reputation_score": None, "malware_family": None, "sources": {}}
    if not hash_value:
        return result
    # VirusTotal v3
    if VT_API_KEY:
        vt = _safe_get(
            f"https://www.virustotal.com/api/v3/files/{hash_value}",
            headers={"x-apikey": VT_API_KEY}
        )
        if vt and "data" in vt:
            attrs = vt["data"].get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)
            total = malicious + suspicious + harmless + sum(v for k, v in stats.items() if isinstance(v, int) and k not in ["malicious","suspicious","harmless"])
            score = (malicious * 2 + suspicious) / max(1, total)
            result["reputation_score"] = float(round(score, 3))
            result["malware_family"] = (attrs.get("meaningful_name") or attrs.get("popular_threat_classification", {}).get("suggested_threat_label"))
            result["sources"]["virustotal"] = {"stats": stats}
    return result

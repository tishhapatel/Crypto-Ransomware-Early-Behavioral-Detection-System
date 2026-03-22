"""
Layer 1: Deterministic Detection — YARA Rules + IOC Matching
============================================================
Provides signature-based detection for known ransomware families,
IOC hash matching against a local threat database, and file header
analysis for packed/obfuscated binaries.

Each scan returns: {score, explanation, confidence, layer_name}
"""

import hashlib
import os
import re
import struct
import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

# ── Known ransomware IOC hashes (SHA-256 stubs of real families) ─────
# In production, this would be loaded from a regularly updated threat feed
KNOWN_IOC_HASHES = {
    # WannaCry samples
    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa": {"family": "WannaCry", "severity": 100},
    "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c": {"family": "WannaCry", "severity": 100},
    # LockBit indicators
    "a]3c09]fake_lockbit_hash_for_pattern_matching_demo_only_not_real": {"family": "LockBit", "severity": 100},
    # Conti
    "b]fake_conti_hash_for_pattern_matching_demo_only_not_real_sample": {"family": "Conti", "severity": 95},
}

# ── YARA-like signature patterns (compiled regex for performance) ─────
# These simulate YARA rules without requiring the yara-python C dependency
SIGNATURE_RULES = [
    {
        "name": "ransomware_note_pattern",
        "description": "Detects common ransomware note filenames",
        "pattern": re.compile(
            r"(readme|decrypt|how_to|recover|restore|ransom|pay|unlock|warning)"
            r".*\.(txt|html|hta|bmp|png|wallpaper)",
            re.IGNORECASE,
        ),
        "target": "filename",
        "score": 30,
        "mitre": "T1486",
        "confidence": 0.85,
    },
    {
        "name": "suspicious_extension_mass_rename",
        "description": "Detects mass file extension changes to known ransomware extensions",
        "pattern": re.compile(
            r"\.(locky|encrypted|wnry|krab|cry|paycrypt|cerber|thor|zepto|crypt|"
            r"lockbit|conti|ryuk|maze|revil|darkside|blackcat|hive|phobos|dharma|"
            r"sodinokibi|gandcrab|satan|globe|crysis|shade)$",
            re.IGNORECASE,
        ),
        "target": "extension",
        "score": 40,
        "mitre": "T1486",
        "confidence": 0.90,
    },
    {
        "name": "vssadmin_shadow_delete",
        "description": "Detects shadow copy deletion commands",
        "pattern": re.compile(
            r"(vssadmin\s+(delete|resize)\s+shadows|"
            r"wmic\s+shadowcopy\s+delete|"
            r"bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no|"
            r"wbadmin\s+delete\s+catalog)",
            re.IGNORECASE,
        ),
        "target": "cmdline",
        "score": 50,
        "mitre": "T1490",
        "confidence": 0.95,
    },
    {
        "name": "powershell_encoded_command",
        "description": "Detects encoded PowerShell execution commonly used in fileless attacks",
        "pattern": re.compile(
            r"powershell.*(-e(nc(odedcommand)?)?)\s+[A-Za-z0-9+/=]{20,}",
            re.IGNORECASE,
        ),
        "target": "cmdline",
        "score": 35,
        "mitre": "T1059",
        "confidence": 0.80,
    },
    {
        "name": "persistence_registry_run",
        "description": "Detects registry persistence via Run keys",
        "pattern": re.compile(
            r"(HKLM|HKCU)\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\(Run|RunOnce)",
            re.IGNORECASE,
        ),
        "target": "registry_path",
        "score": 25,
        "mitre": "T1547",
        "confidence": 0.75,
    },
    {
        "name": "process_injection_indicators",
        "description": "Detects API calls commonly used for process injection",
        "pattern": re.compile(
            r"(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|"
            r"NtMapViewOfSection|QueueUserAPC|SetWindowsHookEx)",
            re.IGNORECASE,
        ),
        "target": "api_calls",
        "score": 40,
        "mitre": "T1055",
        "confidence": 0.85,
    },
]

# ── Packed/obfuscated binary detection ────────────────────────────────
PE_MAGIC = b"MZ"
KNOWN_PACKER_SECTIONS = {
    b"UPX0", b"UPX1", b"UPX2",    # UPX
    b".aspack", b".adata",          # ASPack
    b".nsp0", b".nsp1",             # NsPack
    b"MPRESS1", b"MPRESS2",         # MPRESS
    b".themida",                     # Themida
    b".vmp0", b".vmp1",             # VMProtect
}


class YaraIOCScanner:
    """Layer 1: Deterministic signature-based detection."""

    LAYER_NAME = "deterministic"

    def __init__(self, custom_iocs: Optional[Dict[str, Any]] = None):
        self.ioc_db = {**KNOWN_IOC_HASHES}
        if custom_iocs:
            self.ioc_db.update(custom_iocs)
        self._stats = {"scans": 0, "ioc_hits": 0, "rule_hits": 0}

    # ── Public API ────────────────────────────────────────────────────

    def scan(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run all deterministic checks against incoming telemetry.
        Returns: {score, explanation, confidence, layer_name, matched_rules, ioc_matches}
        """
        self._stats["scans"] += 1
        matched_rules: List[Dict[str, Any]] = []
        ioc_matches: List[Dict[str, Any]] = []
        total_score = 0.0
        max_confidence = 0.0

        # 1. IOC hash matching
        file_hash = telemetry.get("file_hash")
        if file_hash and file_hash in self.ioc_db:
            ioc = self.ioc_db[file_hash]
            ioc_matches.append({"hash": file_hash, **ioc})
            total_score += ioc.get("severity", 100)
            max_confidence = 1.0  # hash match is definitive
            self._stats["ioc_hits"] += 1

        # 2. Signature rule matching
        for rule in SIGNATURE_RULES:
            target_value = self._extract_target(telemetry, rule["target"])
            if target_value and rule["pattern"].search(target_value):
                matched_rules.append({
                    "rule_name": rule["name"],
                    "description": rule["description"],
                    "mitre": rule["mitre"],
                    "score": rule["score"],
                    "confidence": rule["confidence"],
                })
                total_score += rule["score"]
                max_confidence = max(max_confidence, rule["confidence"])
                self._stats["rule_hits"] += 1

        # 3. Packed binary detection
        file_path = telemetry.get("file_path")
        if file_path:
            packer_result = self._check_packed_binary(file_path)
            if packer_result:
                matched_rules.append(packer_result)
                total_score += packer_result["score"]
                max_confidence = max(max_confidence, packer_result["confidence"])

        # Normalize score to 0-100
        normalized_score = min(100.0, total_score)

        # Build explanation
        explanations = []
        if ioc_matches:
            families = [m["family"] for m in ioc_matches]
            explanations.append(f"Known malware hash match: {', '.join(families)}")
        for rule in matched_rules:
            explanations.append(f"{rule['description']} [{rule.get('mitre', '')}]")

        return {
            "score": normalized_score,
            "explanation": "; ".join(explanations) if explanations else "No deterministic matches",
            "confidence": max_confidence,
            "layer_name": self.LAYER_NAME,
            "matched_rules": matched_rules,
            "ioc_matches": ioc_matches,
        }

    def scan_hash(self, sha256_hash: str) -> Optional[Dict[str, Any]]:
        """Check a single hash against the IOC database."""
        return self.ioc_db.get(sha256_hash)

    def add_ioc(self, sha256_hash: str, family: str, severity: int = 100):
        """Add a new IOC hash to the database."""
        self.ioc_db[sha256_hash] = {"family": family, "severity": severity}

    def get_stats(self) -> Dict[str, int]:
        return dict(self._stats)

    # ── Internal helpers ──────────────────────────────────────────────

    def _extract_target(self, telemetry: Dict[str, Any], target_type: str) -> Optional[str]:
        """Extract the appropriate field from telemetry based on rule target type."""
        if target_type == "filename":
            return telemetry.get("process_name", "") or telemetry.get("file_path", "")
        elif target_type == "extension":
            path = telemetry.get("file_path", "")
            return os.path.splitext(path)[1] if path else ""
        elif target_type == "cmdline":
            return telemetry.get("cmdline", "") or telemetry.get("process_name", "")
        elif target_type == "registry_path":
            return telemetry.get("registry_path", "")
        elif target_type == "api_calls":
            return telemetry.get("api_calls", "")
        return None

    def _check_packed_binary(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Check if a PE file has packer section names."""
        try:
            if not os.path.isfile(file_path):
                return None
            with open(file_path, "rb") as f:
                header = f.read(2)
                if header != PE_MAGIC:
                    return None
                # Read PE header offset
                f.seek(0x3C)
                pe_offset_bytes = f.read(4)
                if len(pe_offset_bytes) < 4:
                    return None
                pe_offset = struct.unpack("<I", pe_offset_bytes)[0]
                f.seek(pe_offset)
                pe_sig = f.read(4)
                if pe_sig != b"PE\x00\x00":
                    return None
                # Read number of sections
                f.seek(pe_offset + 6)
                num_sections = struct.unpack("<H", f.read(2))[0]
                # Read section names
                optional_header_size = struct.unpack("<H", f.read(2 + 12 + 2)[-2:])[0]  # simplified
                f.seek(pe_offset + 24 + 240)  # approximate section table start
                for _ in range(min(num_sections, 20)):
                    section_name = f.read(8).rstrip(b"\x00")
                    f.read(32)  # skip rest of section header
                    if section_name in KNOWN_PACKER_SECTIONS:
                        return {
                            "rule_name": "packed_binary_detected",
                            "description": f"Packed/obfuscated binary detected (packer: {section_name.decode('ascii', errors='replace')})",
                            "mitre": "T1027",
                            "score": 20,
                            "confidence": 0.70,
                        }
        except Exception:
            pass
        return None

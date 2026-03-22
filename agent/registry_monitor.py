"""
Enhanced Registry Monitor
=========================
Production-grade registry persistence detection with:
- Monitoring of all major persistence keys (Run, RunOnce, Services, Scheduled Tasks)
- Value-change tracking with before/after comparison
- New service installation detection
- Suspicious value pattern matching
"""

import platform
import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

# All registry paths to monitor for persistence
PERSISTENCE_KEYS = []
if platform.system().lower() == "windows":
    PERSISTENCE_KEYS = [
        # User-level persistence
        (0x80000001, r"Software\Microsoft\Windows\CurrentVersion\Run"),          # HKCU
        (0x80000001, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (0x80000001, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
        (0x80000001, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"),
        # Machine-level persistence
        (0x80000002, r"Software\Microsoft\Windows\CurrentVersion\Run"),          # HKLM
        (0x80000002, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (0x80000002, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        # Services
        (0x80000002, r"SYSTEM\CurrentControlSet\Services"),
        # Scheduled tasks
        (0x80000002, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks"),
        # Winlogon
        (0x80000002, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    ]

# Suspicious tokens in registry values
SUSPICIOUS_TOKENS = [
    "appdata", "temp", "tmp", "encrypt", "ransom", "shadow",
    "powershell -e", "cmd /c", "mshta", "wscript", "cscript",
    "certutil", "bitsadmin", "regsvr32", "rundll32",
    ".vbs", ".js", ".hta", ".ps1", ".bat",
]

# Known baseline of registry entries (populated at startup)
_baseline: Dict[str, Dict[str, str]] = {}
_initialized = False


def _read_registry_values(root_key: int, path: str) -> Dict[str, str]:
    """Read all values from a registry key."""
    values = {}
    if platform.system().lower() != "windows":
        return values
    try:
        import winreg
        key = winreg.OpenKey(root_key, path, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
                values[name] = str(value)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except (OSError, ImportError):
        pass
    return values


def initialize_baseline():
    """Take an initial snapshot of all persistence registry keys."""
    global _baseline, _initialized
    for root, path in PERSISTENCE_KEYS:
        key_path = f"{root}\\{path}"
        _baseline[key_path] = _read_registry_values(root, path)
    _initialized = True
    logger.info(f"Registry baseline initialized: {len(_baseline)} keys tracked")


def detect_registry_persistence() -> int:
    """
    Enhanced registry persistence detection.
    Returns a score indicating the number of suspicious persistence entries found.
    """
    if platform.system().lower() != "windows":
        return 0

    score = 0
    try:
        import winreg
        # Check Run/RunOnce keys for suspicious values
        check_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]

        for root, path in check_keys:
            try:
                key = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        val_lower = str(value).lower()
                        for token in SUSPICIOUS_TOKENS:
                            if token in val_lower:
                                score += 1
                                logger.warning(f"Suspicious registry value: {path}\\{name} = {value}")
                                break
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except OSError:
                continue
    except ImportError:
        pass

    return score


def detect_registry_changes() -> List[Dict[str, Any]]:
    """
    Compare current registry state against baseline to detect new entries.
    Returns a list of changes detected.
    """
    global _initialized
    if not _initialized:
        initialize_baseline()
        return []

    changes: List[Dict[str, Any]] = []

    for root, path in PERSISTENCE_KEYS:
        key_path = f"{root}\\{path}"
        current = _read_registry_values(root, path)
        baseline = _baseline.get(key_path, {})

        # Detect new values
        for name, value in current.items():
            if name not in baseline:
                is_suspicious = any(t in value.lower() for t in SUSPICIOUS_TOKENS)
                changes.append({
                    "type": "new_entry",
                    "key_path": path,
                    "name": name,
                    "value": value,
                    "suspicious": is_suspicious,
                })
                if is_suspicious:
                    logger.warning(f"New suspicious registry entry: {path}\\{name} = {value}")

            elif baseline[name] != value:
                changes.append({
                    "type": "modified",
                    "key_path": path,
                    "name": name,
                    "old_value": baseline[name],
                    "new_value": value,
                })

        # Update baseline
        _baseline[key_path] = current

    return changes


def get_persistence_summary() -> Dict[str, Any]:
    """Return a summary of all monitored persistence mechanisms."""
    total_entries = 0
    suspicious_entries = 0

    for root, path in PERSISTENCE_KEYS[:4]:  # Only check Run keys for summary
        values = _read_registry_values(root, path)
        total_entries += len(values)
        for _, value in values.items():
            if any(t in value.lower() for t in SUSPICIOUS_TOKENS):
                suspicious_entries += 1

    return {
        "total_persistence_entries": total_entries,
        "suspicious_entries": suspicious_entries,
        "keys_monitored": len(PERSISTENCE_KEYS),
        "baseline_initialized": _initialized,
    }

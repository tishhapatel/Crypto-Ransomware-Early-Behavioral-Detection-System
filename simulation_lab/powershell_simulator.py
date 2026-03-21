"""
PowerShell Attack Simulator
Generates telemetry mimicking suspicious PowerShell / command-line execution
patterns. Does NOT execute any real commands.
"""

import time
import random
import hashlib
import threading
from typing import Callable, Optional

INTENSITY = {
    "low":    {"events": 6,  "delay": 2.5},
    "medium": {"events": 15, "delay": 1.2},
    "high":   {"events": 30, "delay": 0.6},
}

# Simulated suspicious process names
PROC_NAMES = [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "mshta.exe",
]


def run(
    on_telemetry: Callable[[dict], None],
    intensity: str = "medium",
    stop_event=None,
):
    cfg = INTENSITY.get(intensity, INTENSITY["medium"])
    pid = random.randint(2000, 8000)

    for step in range(int(cfg["events"])):
        if stop_event and stop_event.is_set():
            break

        phase = step / int(cfg["events"])
        proc = random.choice(PROC_NAMES) if phase > 0.3 else "explorer.exe"

        # PowerShell attacks: moderate entropy, registry persistence, low file mods
        entropy = 4.0 + phase * 3.0 + random.uniform(-0.3, 0.3)
        entropy = max(3.0, min(7.8, entropy))

        mod_rate = 5 + phase * 40 + random.uniform(-3, 3)
        crypto = int(phase * random.randint(0, 20))
        shadow = 0
        reg = 2 if phase > 0.5 else (1 if phase > 0.2 else 0)
        anomaly = min(1.0, 0.05 + phase * 0.7 + random.uniform(-0.05, 0.05))

        payload = {
            "timestamp": time.strftime("%H:%M:%S"),
            "process_id": pid + step,
            "process_name": proc,
            "file_entropy": float(f"{entropy:.4f}"),
            "file_mod_rate": float(f"{mod_rate:.2f}"),
            "crypto_api_usage": crypto,
            "shadow_copy_del": shadow,
            "registry_persistence": reg,
            "process_anomaly_score": float(f"{anomaly:.4f}"),
            "anomaly_score": float(f"{anomaly * 80:.2f}"),
            "hostname": "sim-workstation",
            "ip_address": "192.168.1.100",
            "os_type": "Windows",
            "file_hash": hashlib.sha256(
                f"ps_{step}_{time.time()}".encode()
            ).hexdigest(),
        }

        on_telemetry(payload)
        time.sleep(cfg["delay"])

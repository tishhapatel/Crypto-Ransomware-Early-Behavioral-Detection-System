"""
Privilege Escalation Simulator
Generates telemetry mimicking privilege escalation behaviour:
registry modifications, process spawning chains, elevated anomaly scores.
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

PROC_CHAIN = [
    "svchost.exe",
    "lsass.exe",
    "cmd.exe",
    "net.exe",
    "mimikatz.exe",
    "procdump.exe",
]


def run(
    on_telemetry: Callable[[dict], None],
    intensity: str = "medium",
    stop_event=None,
):
    cfg = INTENSITY.get(intensity, INTENSITY["medium"])
    base_pid = random.randint(1000, 5000)

    for step in range(int(cfg["events"])):
        if stop_event and stop_event.is_set():
            break

        phase = step / int(cfg["events"])
        # Walk through the process chain
        idx = min(int(phase * len(PROC_CHAIN)), len(PROC_CHAIN) - 1)
        proc = PROC_CHAIN[idx]

        entropy = 3.5 + phase * 2.5 + random.uniform(-0.2, 0.2)
        entropy = max(3.0, min(7.0, entropy))

        mod_rate = 2 + phase * 25 + random.uniform(-2, 2)
        crypto = int(phase * random.randint(0, 15))
        shadow = 1 if phase > 0.7 else 0
        reg = 3 if phase > 0.6 else (2 if phase > 0.3 else 1)
        anomaly = min(1.0, 0.15 + phase * 0.75 + random.uniform(-0.05, 0.05))

        payload = {
            "timestamp": time.strftime("%H:%M:%S"),
            "process_id": base_pid + step,
            "process_name": proc,
            "file_entropy": float(f"{entropy:.4f}"),
            "file_mod_rate": float(f"{mod_rate:.2f}"),
            "crypto_api_usage": crypto,
            "shadow_copy_del": shadow,
            "registry_persistence": reg,
            "process_anomaly_score": float(f"{anomaly:.4f}"),
            "anomaly_score": float(f"{anomaly * 70:.2f}"),
            "hostname": "sim-workstation",
            "ip_address": "192.168.1.100",
            "os_type": "Windows",
            "file_hash": hashlib.sha256(
                f"pe_{step}_{time.time()}".encode()
            ).hexdigest(),
        }

        on_telemetry(payload)
        time.sleep(cfg["delay"])

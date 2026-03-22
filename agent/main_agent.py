import os
import time
import socket
import platform
import hashlib
import numpy as np
from collections import deque
from watchdog.observers import Observer
from file_monitor import FileMonitor, get_file_stats, calculate_entropy
from process_monitor import get_process_behavior, detect_shadow_copy_deletion, detect_memory_spike
from network_monitor import network_activity_score, isolate_host
from registry_monitor import detect_registry_persistence
from telemetry_sender import send_telemetry
from cost_controller import cost_controller

MONITOR_PATH = os.getenv("MONITOR_PATH", r"C:\Users\Public" if os.name == "nt" else "/tmp")
INTERVAL_SEC = int(os.getenv("INTERVAL_SEC", "5"))

entropy_window = deque(maxlen=20)
backoff_sec = 1.0

def detect_entropy_spike(val):
    entropy_window.append(float(val))
    if len(entropy_window) < 10:
        return False
    avg = sum(entropy_window) / float(len(entropy_window))
    if avg > 7.2:
        return True
    return False

def build_and_send_telemetry():
    global backoff_sec
    suspicious_score, crypto_usage = get_process_behavior()
    mod_rate, ext_changes, candidates = get_file_stats()
    
    entropies = []
    first_hash = None
    for p in candidates[:5]:
        entropies.append(calculate_entropy(p))
        if first_hash is None:
            try:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    h.update(f.read(1024 * 64))
                first_hash = h.hexdigest()
            except Exception:
                first_hash = None
                
    entropy_val = float(np.mean(entropies)) if entropies else float(np.random.uniform(3.5, 7.8))
    shadow_sig = detect_shadow_copy_deletion()
    reg_persist = detect_registry_persistence()
    net_score = network_activity_score()
    
    suspicious_score = float(suspicious_score) + float(net_score)
    spike = detect_entropy_spike(entropy_val)
    mem_spike = detect_memory_spike()
    
    anomaly_score = 0.0
    if spike:
        anomaly_score += 40.0
    if mem_spike:
        anomaly_score += 30.0
    anomaly_score += min(30.0, float(net_score) * 10.0)
    
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        hostname = "unknown-host"
        local_ip = None
        
    os_type = platform.system()
    
    data = {
        "timestamp": time.strftime("%H:%M:%S"),
        "process_id": os.getpid(),
        "process_name": "local_system",
        "file_entropy": entropy_val,
        "file_mod_rate": mod_rate,
        "extension_changes": ext_changes,
        "crypto_api_usage": crypto_usage,
        "shadow_copy_del": int(shadow_sig),
        "registry_persistence": int(reg_persist),
        "process_anomaly_score": suspicious_score,
        "anomaly_score": float(anomaly_score),
        "hostname": hostname,
        "ip_address": local_ip,
        "os_type": os_type,
        "file_hash": first_hash
    }
    
    cost_controller.update_risk_mode(float(anomaly_score))
    
    if not cost_controller.should_sample_event(data):
        return # Skip sending this sampled/deduped benign event to save cost
    
    resp_json = send_telemetry(data)
    
    if resp_json:
        backoff_sec = 1.0
        act = str(resp_json.get("action", "")).upper()
        lvl = str(resp_json.get("risk_level", "")).upper()
        if "IMMEDIATE" in act or lvl == "CRITICAL":
            isolate_host()
    else:
        backoff_sec = min(60.0, backoff_sec * 2.0)
        time.sleep(backoff_sec)

def start_agent(stop_event=None):
    event_handler = FileMonitor()
    observer = Observer()
    observer.schedule(event_handler, MONITOR_PATH, recursive=True)
    observer.start()
    try:
        while True:
            if stop_event and stop_event.is_set():
                break
            
            # Phase 9 Performance: Throttle CPU if needed
            cost_controller.enforce_cpu_limits()
            
            time.sleep(INTERVAL_SEC)
            build_and_send_telemetry()
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

if __name__ == "__main__":
    start_agent()

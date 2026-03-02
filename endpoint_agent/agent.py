import os
import time
import threading
import psutil
import requests
import numpy as np
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import platform
import socket
import subprocess
from collections import deque
import hashlib

API_BASE = os.getenv("API_BASE", "http://localhost:8000")
AUTH_URL = os.getenv("AUTH_URL", f"{API_BASE}/auth/login")
PREDICT_URL = os.getenv("API_URL", f"{API_BASE}/predict")
USERNAME = os.getenv("AGENT_USERNAME", "admin")
PASSWORD = os.getenv("AGENT_PASSWORD", "admin123")
MONITOR_PATH = os.getenv("MONITOR_PATH", r"C:\Users\Public" if os.name == "nt" else "/tmp")
INTERVAL_SEC = int(os.getenv("INTERVAL_SEC", "5"))

file_modifications = 0
files_lock = threading.Lock()
recent_files = []
token = None
entropy_window = deque(maxlen=20)
backoff_sec = 1.0

class FileMonitor(FileSystemEventHandler):
    def on_modified(self, event):
        global file_modifications, recent_files
        if event.is_directory:
            return
        with files_lock:
            file_modifications += 1
            recent_files.append(event.src_path)
            if len(recent_files) > 10:
                recent_files = recent_files[-10:]

def calculate_entropy(file_path):
    try:
        with open(file_path, "rb") as f:
            data = f.read(1024 * 64)
            if not data:
                return 0.0
            counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
            probs = counts[counts > 0] / float(len(data))
            return float(-np.sum(probs * np.log2(probs)))
    except Exception:
        return 0.0

def get_process_behavior():
    suspicious_score = 0.0
    crypto_usage = 0
    for proc in psutil.process_iter(["name", "cpu_percent"]):
        try:
            name = proc.info.get("name") or ""
            cpu = float(proc.info.get("cpu_percent") or 0.0)
            if cpu > 70.0:
                suspicious_score += 1.0
            lname = name.lower()
            if "encrypt" in lname or "crypt" in lname:
                crypto_usage += 5
        except Exception:
            continue
    return suspicious_score, crypto_usage

def detect_shadow_copy_deletion():
    hit = 0
    try:
        for p in psutil.process_iter(["name", "cmdline"]):
            try:
                name = (p.info.get("name") or "").lower()
                cmd = " ".join(p.info.get("cmdline") or []).lower()
                if "vssadmin" in name and "delete" in cmd and "shadow" in cmd:
                    hit = 1
                    break
                if "wmic" in name and "shadowcopy" in cmd and "delete" in cmd:
                    hit = 1
                    break
                if "powershell" in name and "shadowcopy" in cmd and ("delete" in cmd or "remove" in cmd):
                    hit = 1
                    break
            except Exception:
                continue
    except Exception:
        hit = 0
    return hit

def detect_registry_persistence():
    if platform.system().lower() != "windows":
        return 0
    score = 0
    try:
        import winreg
        roots = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ]
        suspicious_tokens = ["appdata", "temp", "encrypt", "ransom", "shadow"]
        for root, path in roots:
            try:
                key = winreg.OpenKey(root, path)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        val = str(value).lower()
                        if any(t in val for t in suspicious_tokens):
                            score += 1
                        i += 1
                    except OSError:
                        break
            except OSError:
                continue
    except Exception:
        pass
    return score

def network_activity_score():
    s = 0.0
    try:
        conns = psutil.net_connections(kind="tcp")
        ext = 0
        for c in conns:
            try:
                if c.raddr and c.status == psutil.CONN_ESTABLISHED:
                    rip = c.raddr.ip if hasattr(c.raddr, "ip") else c.raddr[0]
                    if rip and not rip.startswith(("127.", "10.", "172.16.", "172.17.", "192.168.")):
                        ext += 1
            except Exception:
                continue
        s = min(3.0, ext / 20.0)
    except Exception:
        s = 0.0
    return s

def get_token():
    global token
    try:
        r = requests.post(AUTH_URL, json={"username": USERNAME, "password": PASSWORD}, timeout=5)
        if r.ok:
            token = r.json().get("access_token")
    except Exception:
        token = None
    return token

def detect_entropy_spike(val):
    entropy_window.append(float(val))
    if len(entropy_window) < 10:
        return False
    avg = sum(entropy_window) / float(len(entropy_window))
    if avg > 7.2:
        return True
    return False

def detect_memory_spike():
    try:
        for p in psutil.process_iter(["memory_info"]):
            mi = p.info.get("memory_info")
            if mi and getattr(mi, "rss", 0) > 500 * 1024 * 1024:
                return True
    except Exception:
        return False
    return False

def isolate_host():
    try:
        if platform.system().lower() == "windows":
            try:
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Wi-Fi"', 'admin=disabled'])
            except Exception:
                pass
            try:
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Ethernet"', 'admin=disabled'])
            except Exception:
                pass
        else:
            try:
                subprocess.call(['ip', 'link', 'set', 'down', 'dev', 'eth0'])
            except Exception:
                pass
    except Exception:
        pass

def send_behavior():
    global file_modifications, recent_files, token, backoff_sec
    suspicious_score, crypto_usage = get_process_behavior()
    with files_lock:
        mod_rate = file_modifications
        candidates = list(recent_files)
        file_modifications = 0
        recent_files = []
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
    headers = {"Content-Type": "application/json"}
    if not token:
        get_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        # Register device heartbeat
        try:
            reg_headers = headers.copy()
            reg_payload = {"hostname": hostname, "ip_address": local_ip, "os_type": os_type}
            requests.post(f"{API_BASE}/device/register", json=reg_payload, headers=reg_headers, timeout=5)
        except Exception:
            pass
        r = requests.post(PREDICT_URL, json=data, headers=headers, timeout=10)
        backoff_sec = 1.0
        resp_json = None
        try:
            resp_json = r.json()
            print("Sent:", r.status_code, resp_json)
        except Exception:
            print("Sent:", r.status_code, r.text)
        if r.status_code == 401:
            token = None
        if resp_json:
            act = str(resp_json.get("action", "")).upper()
            lvl = str(resp_json.get("risk_level", "")).upper()
            if "IMMEDIATE" in act or lvl == "CRITICAL" or lvl == "Critical".upper():
                isolate_host()
    except Exception as e:
        print("Error:", e)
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
            time.sleep(INTERVAL_SEC)
            send_behavior()
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

if __name__ == "__main__":
    start_agent()

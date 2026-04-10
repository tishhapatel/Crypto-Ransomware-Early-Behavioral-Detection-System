import psutil
import time
import requests
import socket
import os
import platform

API_BASE = "http://localhost:8000"
IGNORED_PROCESSES = {
    "System Idle Process", "System", "svchost.exe", "explorer.exe",
    "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "smss.exe", "taskmgr.exe", "Registry", "Memory Compression", "Idle",
    "searchindexer.exe"
}

# Keep state of IO counters to calculate rate
process_state = {}

def get_auth_token():
    try:
        r = requests.post(f"{API_BASE}/auth/login", json={"username": "admin", "password": "admin123"})
        if r.status_code == 200:
            return r.json().get("access_token")
    except Exception as e:
        print(f"Backend not reachable: {e}")
    return None

def scan_processes(token):
    hostname = socket.gethostname()
    ip_address = socket.gethostbyname(hostname)
    os_type = platform.system()
    
    current_time = time.time()
    
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'io_counters', 'cpu_percent']):
        try:
            name = proc.info.get('name')
            if not name or name in IGNORED_PROCESSES:
                continue
                
            pid = proc.info.get('pid')
            exe = proc.info.get('exe') or ""
            io = proc.info.get('io_counters')
            
            # Dynamic Heuristics Baseline
            file_mod_rate = 0.0
            crypto_usage = 0
            file_entropy = 4.5  
            process_anomaly_score = 0.0
            
            # Suspicious Paths
            if exe and any(x in exe.lower() for x in ["\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\"]):
                process_anomaly_score += 30.0
            
            # VSSAdmin Checks
            if "vssadmin" in name.lower() or "wbadmin" in name.lower() or "bcdedit" in name.lower():
                process_anomaly_score += 80.0
            
            if io:
                write_bytes = io.write_bytes
                if pid in process_state:
                    prev_time, prev_writes = process_state[pid]
                    dt = current_time - prev_time
                    if dt > 0:
                        write_rate = (write_bytes - prev_writes) / dt
                        
                        # If writing more than 1MB/sec
                        if write_rate > 1_000_000:
                            file_mod_rate = min((write_rate / 1_000_000) * 10, 100) 
                            crypto_usage = 50 + int((write_rate / 1_000_000) * 5)
                            file_entropy = 7.5  
                            process_anomaly_score += 40.0
                            
                        # Keep alive heartbeat payload even if moderate activity
                        elif write_rate > 100_000:
                            file_mod_rate = min((write_rate / 100_000), 5)
                
                process_state[pid] = (current_time, write_bytes)
            
            # Only send telemetry if there is suspicious activity
            if file_mod_rate > 0 or process_anomaly_score > 20:
                payload = {
                    "timestamp": time.strftime("%H:%M:%S"),
                    "process_id": pid,
                    "process_name": name,
                    "file_entropy": min(file_entropy, 8.0),
                    "file_mod_rate": int(file_mod_rate),
                    "crypto_api_usage": crypto_usage,
                    "shadow_copy_del": 1 if "vssadmin" in name.lower() else 0, 
                    "registry_persistence": 0,
                    "process_anomaly_score": process_anomaly_score,
                    "anomaly_score": process_anomaly_score + file_mod_rate,
                    "hostname": hostname,
                    "ip_address": ip_address,
                    "os_type": os_type
                }
                
                headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
                r = requests.post(f"{API_BASE}/predict", json=payload, headers=headers)
                print(f"[{time.strftime('%H:%M:%S')}] Active Scan: Analyzed '{name}' (PID: {pid}) - Score: {process_anomaly_score + file_mod_rate:.1f}")
                
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

def main():
    print("="*50)
    print(" RansomwareGuard Active Live Monitor")
    print("="*50)
    token = get_auth_token()
    if not token:
        print("Failed to authenticate to backend. Is uvicorn running?")
        return
        
    print("Live Monitor active. Scanning processes every 3 seconds...")
    try:
        while True:
            scan_processes(token)
            time.sleep(3)
            
            # Clean up old state memory leaking
            try:
                current = [p.info['pid'] for p in psutil.process_iter(['pid'])]
                keys = list(process_state.keys())
                for k in keys:
                    if k not in current:
                        del process_state[k]
            except:
                pass
                    
    except KeyboardInterrupt:
        print("\nMonitor stopped safely.")

if __name__ == "__main__":
    main()

import requests
import time
import random

API_BASE = "http://localhost:8000"

def login():
    try:
        r = requests.post(f"{API_BASE}/auth/login", json={"username": "admin", "password": "admin123"})
        if r.status_code != 200:
            print(f"Login failed: HTTP {r.status_code} - {r.text}")
            return None
        return r.json().get("access_token")
    except Exception as e:
        print(f"Login error: {e}")
        return None

def send_payload(token, payload):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        r = requests.post(f"{API_BASE}/predict", json=payload, headers=headers)
        if r.status_code != 200:
            print(f"Error {r.status_code}: {r.text}")
        else:
            print(f"Sent payload: {payload['process_name']} -> {r.status_code}")
    except Exception as e:
        print(f"Error: {e}")

def simulate():
    token = login()
    if not token:
        return

    # Simulate normal background noise
    print("Simulating normal activity...")
    for _ in range(3):
        send_payload(token, {
            "timestamp": time.strftime("%H:%M:%S"),
            "process_id": random.randint(1000, 5000),
            "process_name": "svchost.exe",
            "file_entropy": random.uniform(3.0, 5.0),
            "file_mod_rate": random.randint(0, 2),
            "crypto_api_usage": 0,
            "shadow_copy_del": 0,
            "registry_persistence": 0,
            "process_anomaly_score": 0.0,
            "anomaly_score": 0.0,
            "hostname": "test-machine",
            "ip_address": "192.168.1.50",
            "os_type": "Windows"
        })
        time.sleep(1)

    # Escalate to suspicious 
    print("Simulating suspicious activity...")
    for _ in range(3):
        send_payload(token, {
            "timestamp": time.strftime("%H:%M:%S"),
            "process_id": 6789,
            "process_name": "unknown_dropper.exe",
            "file_entropy": random.uniform(5.5, 6.8),
            "file_mod_rate": random.randint(10, 30),
            "crypto_api_usage": 0,
            "shadow_copy_del": 0,
            "registry_persistence": 1,
            "process_anomaly_score": 25.0,
            "anomaly_score": 35.0,
            "hostname": "test-machine",
            "ip_address": "192.168.1.50",
            "os_type": "Windows"
        })
        time.sleep(1)

    # Full ransomware behavior
    print("Simulating ransomware attack...")
    for _ in range(10):
        send_payload(token, {
            "timestamp": time.strftime("%H:%M:%S"),
            "process_id": 6789,
            "process_name": "wannacry_encryptor.exe",
            "file_entropy": random.uniform(7.5, 7.99),
            "file_mod_rate": random.randint(80, 250),
            "crypto_api_usage": random.randint(100, 500),
            "shadow_copy_del": 1,
            "registry_persistence": 2,
            "process_anomaly_score": 85.0,
            "anomaly_score": 95.0,
            "hostname": "test-machine",
            "ip_address": "192.168.1.50",
            "os_type": "Windows",
            "file_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        })
        time.sleep(1)

if __name__ == "__main__":
    simulate()

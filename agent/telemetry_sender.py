import os
import requests

API_BASE = os.getenv("API_BASE", "http://localhost:8000")
AUTH_URL = os.getenv("AUTH_URL", f"{API_BASE}/auth/login")
PREDICT_URL = os.getenv("API_URL", f"{API_BASE}/predict")
USERNAME = os.getenv("AGENT_USERNAME", "admin")
PASSWORD = os.getenv("AGENT_PASSWORD", "admin123")

token = None

def get_token():
    global token
    try:
        r = requests.post(AUTH_URL, json={"username": USERNAME, "password": PASSWORD}, timeout=5)
        if r.ok:
            token = r.json().get("access_token")
    except Exception:
        token = None
    return token

def send_telemetry(data):
    global token
    headers = {"Content-Type": "application/json"}
    if not token:
        get_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
        
    try:
        # Register device heartbeat
        try:
            reg_headers = headers.copy()
            reg_payload = {"hostname": data.get("hostname"), "ip_address": data.get("ip_address"), "os_type": data.get("os_type")}
            requests.post(f"{API_BASE}/device/register", json=reg_payload, headers=reg_headers, timeout=5)
        except Exception:
            pass

        r = requests.post(PREDICT_URL, json=data, headers=headers, timeout=10)
        resp_json = None
        try:
            resp_json = r.json()
            print("Sent:", r.status_code, resp_json)
        except Exception:
            print("Sent:", r.status_code, r.text)
            
        if r.status_code == 401:
            token = None
            
        return resp_json
    except Exception as e:
        print("Error sending telemetry:", e)
        return None

import os
import time
import json
import requests

BASE = os.getenv("SMOKE_BASE_URL", "http://127.0.0.1:8888")
USER = os.getenv("ADMIN_USERNAME", "admin")
PASS = os.getenv("ADMIN_PASSWORD", "admin123")
TEST_BIN = os.getenv("SMOKE_TEST_BIN", r"C:\Windows\System32\notepad.exe")
MON_PATH = os.getenv("SMOKE_MON_PATH", r"C:\Users\SAHIL\Downloads")

def req(method, path, **kw):
    url = path if path.startswith("http") else f"{BASE}{path if path.startswith('/') else '/'+path}"
    return requests.request(method, url, timeout=20, **kw)

def main():
    print("[1] /health")
    r = req("GET", "/health")
    print(r.status_code, r.text)
    assert r.ok and "healthy" in r.text

    print("[2] /auth/login")
    r = req("POST", "/auth/login", json={"username": USER, "password": PASS})
    print(r.status_code, r.text)
    assert r.ok, "login failed"
    tok = r.json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    print("[3] /ember/info")
    r = req("GET", "/ember/info", headers=h)
    print(r.status_code, r.text)
    assert r.ok and r.json().get("available") is True

    print("[4] /infer with static binary")
    payload = {
        "features": {
            "file_entropy": 4.2,
            "file_mod_rate": 1.0,
            "crypto_api_usage": 0,
            "shadow_copy_del": 0,
            "registry_persistence": 0,
            "process_anomaly_score": 0.05,
        },
        "binary_path": TEST_BIN,
    }
    r = req("POST", "/infer", json=payload, headers=h)
    print(r.status_code, r.text)
    assert r.ok and "decision" in r.text

    print("[5] /monitor/start")
    r = req("POST", "/monitor/start", params={"path": MON_PATH}, headers=h)
    print(r.status_code, r.text)
    assert r.ok
    time.sleep(3)

    print("[6] /alerts/summary")
    r = req("GET", "/alerts/summary", headers=h)
    print(r.status_code, r.text)
    assert r.ok

    print("[7] /monitor/stop")
    r = req("POST", "/monitor/stop", params={"path": MON_PATH}, headers=h)
    print(r.status_code, r.text)
    assert r.ok

    print("SMOKE TEST: PASS")

if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print("SMOKE TEST: FAIL", str(e))
        raise
    except Exception as e:
        print("SMOKE TEST: ERROR", str(e))
        raise

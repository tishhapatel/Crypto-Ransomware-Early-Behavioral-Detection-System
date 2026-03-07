import requests
import json
import os

def test_load_dataset():
    url = "http://127.0.0.1:8888"
    auth_url = f"{url}/auth/login"
    load_url = f"{url}/load_local_dataset"
    
    credentials = {"username": "admin", "password": "admin123"}
    path = r"C:\Users\SAHIL\Downloads\ransomwaredataset2016-main (1)\ransomwaredataset2016-main\RansomwareData\RansomwareData.csv"
    
    print(f"--- Attempting to load: {path} ---")
    
    try:
        # 1. Login
        login_res = requests.post(auth_url, json=credentials)
        if login_res.status_code != 200:
            print(f"Login Failed: {login_res.text}")
            return
            
        token = login_res.json().get("access_token")
        headers = {"Authorization": f"Bearer {token}"}
        
        # 2. Load dataset
        load_res = requests.post(load_url, json={"path": path}, headers=headers)
        print(f"Status: {load_res.status_code}")
        print(f"Response: {json.dumps(load_res.json(), indent=2)}")
        
        if load_res.status_code == 200:
            print("\nSUCCESS: The backend successfully registered the local dataset!")
        else:
            print("\nFAILED: Backend returned an error.")
            
    except Exception as e:
        print(f"Error: {str(e)}")

if __name__ == "__main__":
    test_load_dataset()

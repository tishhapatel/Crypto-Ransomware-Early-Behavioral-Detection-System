import os
import time
import subprocess
import socket

def simulate_data_exfiltration(target_ip="8.8.8.8", target_port=53):
    print("[*] Starting Data Exfiltration Simulation...")
    
    # Create a dummy large file
    test_dir = "simulation_test_folder"
    if not os.path.exists(test_dir):
        os.makedirs(test_dir, exist_ok=True)
        
    dummy_file = os.path.join(test_dir, "sensitive_data.zip")
    print("[+] Creating dummy sensitive data file (10MB)...")
    with open(dummy_file, "wb") as f:
        f.write(os.urandom(10 * 1024 * 1024))
        
    print(f"[+] Simulating data exfiltration to {target_ip}:{target_port}...")
    
    # We won't actually send 10MB of random data to Google DNS, 
    # but we will open a socket and send a few packets to trigger network telemetry
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # UDP
        for i in range(50):
            # Send 1KB chunks
            s.sendto(os.urandom(1024), (target_ip, target_port))
            time.sleep(0.01)
        s.close()
        print("[+] Data exfiltration simulation completed.")
    except Exception as e:
        print(f"[!] Failed to simulate exfiltration: {e}")

if __name__ == "__main__":
    simulate_data_exfiltration()

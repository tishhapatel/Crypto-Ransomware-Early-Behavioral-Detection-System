import os
import time
import random
import string

def generate_random_content(size):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=size)).encode()

def simulate_ransomware(test_dir="simulation_test_folder", num_files=20):
    if not os.path.exists(test_dir):
        os.makedirs(test_dir, exist_ok=True)

    print(f"[*] Starting Ransomware Simulation in {test_dir}...")
    
    # 1. Create dummy files
    files_created = []
    for i in range(num_files):
        file_path = os.path.join(test_dir, f"document_{i}.txt")
        with open(file_path, "w") as f:
            f.write("This is a critical business document. Please do not delete.")
        files_created.append(file_path)
    
    print(f"[+] Created {num_files} dummy files.")
    time.sleep(1) # simulate reading

    # 2. Encrypt files and change extensions
    print("[*] Beginning encryption phase...")
    for file_path in files_created:
        try:
            # Simulate high entropy by writing random bytes
            encrypted_content = generate_random_content(1024 * 5) # 5KB random data
            with open(file_path, "wb") as f:
                f.write(encrypted_content)
            
            # Change extension
            new_path = file_path + ".locked"
            os.rename(file_path, new_path)
            print(f"  [->] Encrypted: {new_path}")
            
            # Simulate rapid encryption
            time.sleep(0.05)
        except Exception as e:
            print(f"  [!] Failed to encrypt {file_path}: {e}")

    print("[+] Ransomware simulation completed.")

if __name__ == "__main__":
    simulate_ransomware()

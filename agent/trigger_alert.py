import os
import time
import tempfile
import threading

def mass_encrypt_dummy():
    print("WARNING: Simulating HIGH I/O ransomware-like behavior in Temp directory...")
    temp_dir = tempfile.gettempdir()
    
    # Create several dummy files and rapidly pseudo-encrypt them (high writes)
    dummy_files = []
    for i in range(100):
        path = os.path.join(temp_dir, f"dummy_target_{i}.txt")
        with open(path, "w") as f:
            f.write("A" * 1024 * 1024) # 1MB dummy data
        dummy_files.append(path)
        
    print(f"Created {len(dummy_files)} dummy files. Now 'encrypting' them rapidly...")
    
    start = time.time()
    for path in dummy_files:
        try:
            with open(path, "wb") as f:
                # Write highly entropic random bytes rapidly
                f.write(os.urandom(1024 * 1024))
        except:
            pass
            
    print(f"I/O Spike Complete in {time.time() - start:.2f} seconds.")
    
    print("Holding process open for 5 seconds to ensure agent picks it up...")
    time.sleep(5)
    
    print("Cleaning up...")
    for path in dummy_files:
        try:
            os.remove(path)
        except:
            pass
    print("Done! Check your RansomwareGuard Dashboard to see if the Python process was flagged.")

if __name__ == "__main__":
    mass_encrypt_dummy()

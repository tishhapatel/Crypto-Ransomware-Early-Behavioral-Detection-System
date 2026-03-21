import psutil

def get_process_behavior():
    suspicious_score = 0.0
    crypto_usage = 0
    # Track process start, parent-child, command line arguments
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "ppid", "cmdline"]):
        try:
            name = proc.info.get("name") or ""
            cpu = float(proc.info.get("cpu_percent") or 0.0)
            cmdline = proc.info.get("cmdline") or []
            
            if cpu > 70.0:
                suspicious_score += 1.0
                
            lname = name.lower()
            if "encrypt" in lname or "crypt" in lname:
                crypto_usage += 5
                
            cmd_str = " ".join(cmdline).lower()
            if "vssadmin" in cmd_str or "shadowcopy" in cmd_str:
                suspicious_score += 2.0
                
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

def detect_memory_spike():
    try:
        for p in psutil.process_iter(["memory_info"]):
            mi = p.info.get("memory_info")
            if mi and getattr(mi, "rss", 0) > 500 * 1024 * 1024:
                return True
    except Exception:
        return False
    return False

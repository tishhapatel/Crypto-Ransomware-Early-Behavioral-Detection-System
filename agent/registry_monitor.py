import platform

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

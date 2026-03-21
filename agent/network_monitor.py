import psutil
import platform
import subprocess

def network_activity_score():
    s = 0.0
    try:
        conns = psutil.net_connections(kind="tcp")
        ext = 0
        for c in conns:
            try:
                if c.raddr and c.status == psutil.CONN_ESTABLISHED:
                    rip = c.raddr.ip if hasattr(c.raddr, "ip") else c.raddr[0]
                    if rip and not rip.startswith(("127.", "10.", "172.16.", "172.17.", "192.168.")):
                        ext += 1
            except Exception:
                continue
        s = min(3.0, ext / 20.0)
    except Exception:
        s = 0.0
    return s

def isolate_host():
    try:
        if platform.system().lower() == "windows":
            try:
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Wi-Fi"', 'admin=disabled'])
            except Exception:
                pass
            try:
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Ethernet"', 'admin=disabled'])
            except Exception:
                pass
        else:
            try:
                subprocess.call(['ip', 'link', 'set', 'down', 'dev', 'eth0'])
            except Exception:
                pass
    except Exception:
        pass

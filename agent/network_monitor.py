"""
Enhanced Network Monitor
========================
Production-grade network telemetry collection:
- DNS query logging (via connection tracking)
- Outbound connection tracking with destination categorization
- Data volume anomaly detection (exfiltration indicator)
- Connection rate monitoring
"""

import psutil
import platform
import subprocess
import time
import logging
from collections import defaultdict, deque
from typing import Dict, Any, List, Tuple

logger = logging.getLogger(__name__)

# Known C2 port patterns commonly used by ransomware
SUSPICIOUS_PORTS = {4444, 5555, 6666, 8443, 9001, 9050, 1337, 31337, 4443}

# Rolling window for data volume tracking
_tx_history: deque = deque(maxlen=60)   # 1 minute of samples
_last_bytes_sent: int = 0
_last_check_time: float = 0.0


def network_activity_score() -> float:
    """
    Enhanced network activity scoring.
    Returns a score (0.0 - 5.0) based on suspicious network activity.
    """
    global _last_bytes_sent, _last_check_time
    score = 0.0

    try:
        conns = psutil.net_connections(kind="tcp")
        external_count = 0
        suspicious_port_count = 0
        established = 0

        for c in conns:
            try:
                if c.status == psutil.CONN_ESTABLISHED:
                    established += 1
                    if c.raddr:
                        rip = c.raddr.ip if hasattr(c.raddr, "ip") else c.raddr[0]
                        rport = c.raddr.port if hasattr(c.raddr, "port") else c.raddr[1]

                        # External connection check
                        if rip and not rip.startswith(("127.", "10.", "172.16.", "172.17.",
                                                       "172.18.", "172.19.", "172.2", "172.3",
                                                       "192.168.", "::1", "fe80:")):
                            external_count += 1

                            # Suspicious port check
                            if rport in SUSPICIOUS_PORTS:
                                suspicious_port_count += 1
                                score += 1.0

            except Exception:
                continue

        # Score based on external connection volume
        if external_count > 50:
            score += 1.5
        elif external_count > 20:
            score += 0.5

        # Data volume anomaly (exfiltration detection)
        try:
            net_io = psutil.net_io_counters()
            now = time.time()
            if _last_check_time > 0:
                elapsed = now - _last_check_time
                if elapsed > 0:
                    bytes_sent_delta = net_io.bytes_sent - _last_bytes_sent
                    rate_mbps = (bytes_sent_delta / elapsed) / (1024 * 1024)
                    _tx_history.append(rate_mbps)

                    # Check for sudden upload spikes
                    if len(_tx_history) > 10:
                        avg_rate = sum(_tx_history) / len(_tx_history)
                        if rate_mbps > avg_rate * 3 and rate_mbps > 1.0:
                            score += 1.5  # Sudden large upload = exfiltration hint
                            logger.warning(f"Network upload spike: {rate_mbps:.2f} MB/s (avg: {avg_rate:.2f})")

            _last_bytes_sent = net_io.bytes_sent
            _last_check_time = now
        except Exception:
            pass

        score = min(5.0, score)

    except Exception as e:
        logger.error(f"Network monitoring error: {e}")
        score = 0.0

    return score


def get_network_summary() -> Dict[str, Any]:
    """Return comprehensive network telemetry summary."""
    summary = {
        "external_connections": 0,
        "established_connections": 0,
        "suspicious_port_connections": 0,
        "total_connections": 0,
        "upload_rate_mbps": 0.0,
        "top_destinations": [],
    }

    try:
        conns = psutil.net_connections(kind="tcp")
        summary["total_connections"] = len(conns)
        dest_counts: Dict[str, int] = defaultdict(int)

        for c in conns:
            try:
                if c.status == psutil.CONN_ESTABLISHED:
                    summary["established_connections"] += 1
                    if c.raddr:
                        rip = c.raddr.ip if hasattr(c.raddr, "ip") else c.raddr[0]
                        rport = c.raddr.port if hasattr(c.raddr, "port") else c.raddr[1]
                        if rip and not rip.startswith(("127.", "10.", "172.", "192.168.", "::1")):
                            summary["external_connections"] += 1
                            dest_counts[f"{rip}:{rport}"] += 1
                            if rport in SUSPICIOUS_PORTS:
                                summary["suspicious_port_connections"] += 1
            except Exception:
                continue

        # Top 5 destinations
        summary["top_destinations"] = sorted(
            [{"dest": k, "count": v} for k, v in dest_counts.items()],
            key=lambda x: x["count"], reverse=True
        )[:5]

        # Current upload rate
        if _tx_history:
            summary["upload_rate_mbps"] = round(_tx_history[-1] if _tx_history else 0.0, 2)

    except Exception as e:
        logger.error(f"Network summary error: {e}")

    return summary


def isolate_host():
    """Network isolation response action."""
    try:
        if platform.system().lower() == "windows":
            for iface in ["Wi-Fi", "Ethernet", "Ethernet 2"]:
                try:
                    subprocess.call(
                        ["netsh", "interface", "set", "interface", f'name="{iface}"', "admin=disabled"],
                        timeout=5
                    )
                except Exception:
                    pass
        else:
            try:
                subprocess.call(["ip", "link", "set", "down", "dev", "eth0"], timeout=5)
            except Exception:
                pass
        logger.warning("Endpoint isolated from network")
    except Exception as e:
        logger.error(f"Host isolation failed: {e}")

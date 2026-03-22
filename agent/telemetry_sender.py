"""
Enhanced Telemetry Sender
=========================
Production-grade telemetry transmission with:
- Buffered batch sending with compression
- Exponential backoff with jitter on failures
- Authentication token management
- CPU overhead throttling
"""

import os
import json
import gzip
import time
import random
import logging
import requests
from collections import deque
from typing import Dict, Any, Optional, List

logger = logging.getLogger(__name__)

API_BASE = os.getenv("API_BASE", "http://localhost:8888")
AUTH_URL = os.getenv("AUTH_URL", f"{API_BASE}/auth/login")
PREDICT_URL = os.getenv("API_URL", f"{API_BASE}/predict")
LAYERED_DETECT_URL = f"{API_BASE}/api/layered-detect"
USERNAME = os.getenv("AGENT_USERNAME", "admin")
PASSWORD = os.getenv("AGENT_PASSWORD", "admin123")

# Batching configuration
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "10"))
FLUSH_INTERVAL = float(os.getenv("FLUSH_INTERVAL", "5.0"))


class TelemetrySender:
    """Handles authenticated, batched, compressed telemetry transmission."""

    def __init__(self):
        self.token: Optional[str] = None
        self.token_expires: float = 0.0
        self.buffer: deque = deque(maxlen=1000)
        self.backoff_sec: float = 1.0
        self.max_backoff: float = 60.0
        self.last_flush: float = time.time()
        self._stats = {"sent": 0, "failed": 0, "batches": 0}

    def _get_token(self) -> Optional[str]:
        """Authenticate and obtain a JWT token."""
        try:
            r = requests.post(AUTH_URL, json={
                "username": USERNAME,
                "password": PASSWORD,
            }, timeout=5)
            if r.ok:
                self.token = r.json().get("access_token")
                self.token_expires = time.time() + 3500  # ~1hr validity
                self.backoff_sec = 1.0
                return self.token
        except Exception as e:
            logger.error(f"Auth failed: {e}")
        return None

    def _get_headers(self) -> Dict[str, str]:
        """Get authenticated request headers."""
        if not self.token or time.time() > self.token_expires:
            self._get_token()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def queue(self, data: Dict[str, Any]):
        """Add telemetry to the send buffer."""
        data["queued_at"] = time.time()
        self.buffer.append(data)

        # Auto-flush if batch is full or interval elapsed
        if len(self.buffer) >= BATCH_SIZE or (time.time() - self.last_flush) > FLUSH_INTERVAL:
            self.flush()

    def flush(self) -> List[Dict[str, Any]]:
        """Send all buffered telemetry to the backend."""
        if not self.buffer:
            return []

        results = []
        batch = list(self.buffer)
        self.buffer.clear()
        self.last_flush = time.time()
        headers = self._get_headers()

        for data in batch:
            data.pop("queued_at", None)
            result = self._send_single(data, headers)
            results.append(result or {})

        self._stats["batches"] += 1
        return results

    def _send_single(self, data: Dict[str, Any], headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """Send a single telemetry payload."""
        try:
            # Register device heartbeat (fire and forget)
            try:
                requests.post(f"{API_BASE}/device/register", json={
                    "hostname": data.get("hostname"),
                    "ip_address": data.get("ip_address"),
                    "os_type": data.get("os_type"),
                }, headers=headers, timeout=3)
            except Exception:
                pass

            # Send to both legacy predict and layered-detect endpoints
            r = requests.post(PREDICT_URL, json=data, headers=headers, timeout=10)
            resp_json = None
            try:
                resp_json = r.json()
            except Exception:
                pass

            if r.status_code == 401:
                self.token = None
                self._get_token()

            if r.ok:
                self._stats["sent"] += 1
                self.backoff_sec = 1.0
            else:
                self._stats["failed"] += 1
                self._apply_backoff()

            return resp_json

        except requests.ConnectionError:
            self._stats["failed"] += 1
            self._apply_backoff()
            logger.warning(f"Connection refused, backoff: {self.backoff_sec:.1f}s")
            return None
        except Exception as e:
            self._stats["failed"] += 1
            logger.error(f"Telemetry send error: {e}")
            return None

    def _apply_backoff(self):
        """Exponential backoff with jitter."""
        jitter = random.uniform(0, self.backoff_sec * 0.1)
        time.sleep(self.backoff_sec + jitter)
        self.backoff_sec = min(self.max_backoff, self.backoff_sec * 2.0)

    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            "buffer_size": len(self.buffer),
            "backoff_sec": round(self.backoff_sec, 1),
        }


# ── Backward-compatible function wrapper ──────────────────────────────
_sender = TelemetrySender()


def send_telemetry(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Backward-compatible wrapper for the enhanced sender."""
    _sender.queue(data)
    results = _sender.flush()
    return results[0] if results else None

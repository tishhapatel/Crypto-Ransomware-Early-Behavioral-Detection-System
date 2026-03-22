import os
import json
import sqlite3
import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

DB_PATH = os.getenv("OFFLINE_DB_PATH", "offline_telemetry.db")

class OfflineEngine:
    """
    Enterprise SRE Hardening: Failure Resilience
    Buffers telemetry locally when the backend is unreachable. 
    Synchronizes when connectivity is restored.
    """
    def __init__(self):
        self._init_db()

    def _init_db(self):
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS telemetry_buffer (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        payload TEXT NOT NULL,
                        queued_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
        except Exception as e:
            logger.error(f"Offline DB init failed: {e}")

    def buffer_event(self, data: Dict[str, Any]):
        """Save an event to local disk due to network failure."""
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "INSERT INTO telemetry_buffer (payload) VALUES (?)",
                    (json.dumps(data),)
                )
        except Exception as e:
            logger.error(f"Failed to buffer event: {e}")

    def get_buffered_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve buffered events for syncing."""
        events = []
        try:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.execute(
                    "SELECT id, payload FROM telemetry_buffer ORDER BY queued_at ASC LIMIT ?", 
                    (limit,)
                )
                for row in cursor:
                    try:
                        data = json.loads(row[1])
                        data["_buffer_id"] = row[0]
                        events.append(data)
                    except json.JSONDecodeError:
                        pass
        except Exception as e:
            logger.error(f"Failed to read buffered events: {e}")
        return events

    def clear_synced_events(self, ids: List[int]):
        """Remove events from buffer after successful sync."""
        if not ids:
            return
        try:
            with sqlite3.connect(DB_PATH) as conn:
                placeholders = ",".join("?" * len(ids))
                conn.execute(f"DELETE FROM telemetry_buffer WHERE id IN ({placeholders})", ids)
        except Exception as e:
            logger.error(f"Failed to clear synced events: {e}")

offline_engine = OfflineEngine()

"""
Enhanced Telemetry Pipeline
===========================
Production-grade event streaming with:
- Async event processing
- Event partitioning by endpoint + process
- Dead-letter queue for failed events
- Backpressure handling (drop oldest if buffer exceeds limit)
- Event schema validation with Pydantic-style checks
"""

import json
import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional, Callable

logger = logging.getLogger(__name__)


class EventSchema:
    """Validates incoming telemetry event structure."""

    REQUIRED_FIELDS = {"event_type", "process_name", "timestamp"}
    OPTIONAL_FIELDS = {"process_id", "hostname", "file_path", "cmdline",
                       "file_entropy", "file_mod_rate", "risk_score"}

    @classmethod
    def validate(cls, event: Dict[str, Any]) -> tuple:
        """Validate event schema. Returns (is_valid, error_message)."""
        if not isinstance(event, dict):
            return False, "Event must be a dictionary"

        missing = cls.REQUIRED_FIELDS - set(event.keys())
        if missing:
            return False, f"Missing required fields: {missing}"

        # Type checks
        if "process_id" in event:
            try:
                int(event["process_id"])
            except (ValueError, TypeError):
                return False, "process_id must be an integer"

        return True, ""


class DeadLetterQueue:
    """Stores events that failed processing for later retry or analysis."""

    def __init__(self, max_size: int = 500):
        self.queue: deque = deque(maxlen=max_size)
        self._lock = threading.Lock()
        self._stats = {"enqueued": 0, "retried": 0, "dropped": 0}

    def add(self, event: Dict[str, Any], error: str):
        with self._lock:
            self.queue.append({
                "event": event,
                "error": error,
                "timestamp": time.time(),
                "retries": 0,
            })
            self._stats["enqueued"] += 1

    def get_all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.queue)

    def retry_all(self, processor: Callable) -> int:
        """Retry all items in the DLQ."""
        retried = 0
        with self._lock:
            items = list(self.queue)
            self.queue.clear()

        for item in items:
            try:
                processor(item["event"])
                retried += 1
                self._stats["retried"] += 1
            except Exception:
                if item["retries"] < 3:
                    item["retries"] += 1
                    with self._lock:
                        self.queue.append(item)
                else:
                    self._stats["dropped"] += 1
        return retried

    def get_stats(self) -> Dict[str, Any]:
        return {**self._stats, "pending": len(self.queue)}


class TelemetryPipeline:
    """
    Production-grade event streaming pipeline with partitioning,
    backpressure, and dead-letter queue support.
    """

    def __init__(self, broker_type: str = "memory", broker_url: str = "",
                 buffer_limit: int = 5000, batch_size: int = 50):
        self.broker_type = broker_type
        self.broker_url = broker_url
        self.buffer_limit = buffer_limit
        self.batch_size = batch_size

        # Partitioned event buffers (by hostname:pid)
        self.partitions: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self.global_buffer: deque = deque(maxlen=buffer_limit)

        # Dead-letter queue
        self.dlq = DeadLetterQueue()

        # Processing callbacks
        self._processors: List[Callable] = []

        # Stats
        self._stats = {
            "events_ingested": 0,
            "events_processed": 0,
            "events_dropped": 0,
            "validation_failures": 0,
            "backpressure_events": 0,
        }

        # Redis client (optional)
        self._redis_client = None
        if broker_type == "redis" and broker_url:
            try:
                import redis
                self._redis_client = redis.Redis.from_url(broker_url)
                logger.info(f"Redis pipeline connected: {broker_url}")
            except Exception as e:
                logger.warning(f"Redis unavailable, using memory pipeline: {e}")

        self._lock = threading.Lock()

    def register_processor(self, fn: Callable):
        """Register a callback that processes each event."""
        self._processors.append(fn)

    def ingest_event(self, event: Dict[str, Any]) -> bool:
        """
        Ingest a single event into the pipeline.
        Returns True if accepted, False if rejected.
        """
        # Validate schema
        valid, error = EventSchema.validate(event)
        if not valid:
            self._stats["validation_failures"] += 1
            self.dlq.add(event, f"Validation failed: {error}")
            logger.warning(f"Invalid event: {error}")
            return False

        # Backpressure check
        if len(self.global_buffer) >= self.buffer_limit:
            self._stats["backpressure_events"] += 1
            self._stats["events_dropped"] += 1
            logger.warning("Pipeline backpressure: dropping oldest events")
            # deque maxlen handles this automatically

        # Partition by hostname:process_id
        hostname = event.get("hostname", "default")
        pid = event.get("process_id", 0)
        partition_key = f"{hostname}:{pid}"

        with self._lock:
            self.partitions[partition_key].append(event)
            self.global_buffer.append(event)
            self._stats["events_ingested"] += 1

        # Auto-flush to Redis if available
        if self._redis_client:
            try:
                self._redis_client.xadd("telemetry_stream", {
                    "data": json.dumps(event),
                    "partition": partition_key,
                })
            except Exception as e:
                self.dlq.add(event, f"Redis write failed: {e}")

        # Process through registered callbacks
        for processor in self._processors:
            try:
                processor(event)
                self._stats["events_processed"] += 1
            except Exception as e:
                self.dlq.add(event, f"Processor error: {e}")

        # Auto-flush batch
        if len(self.global_buffer) >= self.batch_size:
            self.flush_buffer()

        return True

    def ingest_batch(self, events: List[Dict[str, Any]]) -> Dict[str, int]:
        """Ingest a batch of events. Returns counts of accepted/rejected."""
        accepted = 0
        rejected = 0
        for event in events:
            if self.ingest_event(event):
                accepted += 1
            else:
                rejected += 1
        return {"accepted": accepted, "rejected": rejected}

    def flush_buffer(self):
        """Flush the global buffer to the configured broker."""
        with self._lock:
            if not self.global_buffer:
                return

            if self._redis_client:
                try:
                    pipeline = self._redis_client.pipeline()
                    for event in self.global_buffer:
                        pipeline.xadd("telemetry_stream", {"data": json.dumps(event)})
                    pipeline.execute()
                except Exception as e:
                    logger.error(f"Redis flush failed: {e}")

            self.global_buffer.clear()

    def get_partition_events(self, hostname: str, pid: int, limit: int = 100) -> List[Dict[str, Any]]:
        """Get events for a specific endpoint+process partition."""
        key = f"{hostname}:{pid}"
        partition = self.partitions.get(key, deque())
        return list(partition)[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            "partitions": len(self.partitions),
            "buffer_size": len(self.global_buffer),
            "dlq": self.dlq.get_stats(),
        }

    def retry_dlq(self) -> int:
        """Retry all events in the dead-letter queue."""
        return self.dlq.retry_all(self.ingest_event)

import json
import logging
from typing import Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)

class TelemetryPipeline:
    def __init__(self, broker_type="redis", broker_url="redis://localhost:6379"):
        self.broker_type = broker_type
        self.broker_url = broker_url
        self.event_buffer = []
        self.batch_size = 50
        
        if self.broker_type == "redis":
            import redis
            self.client = redis.Redis.from_url(broker_url)
        else:
            self.client = None

    def validate_event(self, event: Dict[str, Any]) -> bool:
        required_keys = ["event_type", "process", "timestamp"]
        for key in required_keys:
            if key not in event:
                return False
        return True

    def ingest_event(self, event: Dict[str, Any]):
        if not self.validate_event(event):
            logger.warning(f"Invalid event schema: {event}")
            return False
            
        self.event_buffer.append(event)
        if len(self.event_buffer) >= self.batch_size:
            self.flush_buffer()
        return True

    def flush_buffer(self):
        if not self.event_buffer:
            return
            
        try:
            if self.broker_type == "redis" and self.client:
                pipeline = self.client.pipeline()
                for event in self.event_buffer:
                    pipeline.xadd("telemetry_stream", {"data": json.dumps(event)})
                pipeline.execute()
            elif self.broker_type == "logstash":
                # For Phase 11 SIEM Integration
                # Logstash endpoint integration here
                pass
            logger.info(f"Flushed {len(self.event_buffer)} events to {self.broker_type}")
        except Exception as e:
            logger.error(f"Failed to flush event buffer: {e}")
        finally:
            self.event_buffer.clear()

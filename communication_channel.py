"""
Communication Channel for IDS Components
Implements IPC using shared JSON log files
"""

import json
import os
import threading
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path


class CommunicationChannel:
    """
    Manages inter-process communication via shared JSON log files
    All components write events to a central log file
    """

    def __init__(self, log_directory: str = "shared_logs"):
        """
        Initialize the communication channel

        Args:
            log_directory: Directory to store shared log files
        """
        self.log_directory = Path(log_directory)
        self.log_directory.mkdir(exist_ok=True)

        self.events_log = self.log_directory / "events.jsonl"
        self.alerts_log = self.log_directory / "alerts.jsonl"

        self.lock = threading.Lock()

    def write_event(self, event: Dict[str, Any]) -> bool:
        """
        Write an event to the shared events log
        Uses JSONL format (one JSON object per line)

        Args:
            event: Event dictionary conforming to EventSchema

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.lock:
                with open(self.events_log, "a") as f:
                    json.dump(event, f)
                    f.write("\n")
            return True
        except Exception as e:
            print(f"Error writing event: {e}")
            return False

    def write_alert(self, alert: Dict[str, Any]) -> bool:
        """
        Write an alert to the shared alerts log

        Args:
            alert: Alert dictionary

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.lock:
                with open(self.alerts_log, "a") as f:
                    json.dump(alert, f)
                    f.write("\n")
            return True
        except Exception as e:
            print(f"Error writing alert: {e}")
            return False

    def read_events(
        self,
        since_timestamp: Optional[str] = None,
        source_type: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        Read events from the shared log

        Args:
            since_timestamp: Only return events after this timestamp (ISO format)
            source_type: Filter by source type (Network or Host)
            limit: Maximum number of events to return

        Returns:
            List of event dictionaries
        """
        events = []

        if not self.events_log.exists():
            return events

        try:
            with self.lock:
                with open(self.events_log, "r") as f:
                    for line in f:
                        if line.strip():
                            event = json.loads(line)

                            # Apply filters
                            if (
                                since_timestamp
                                and event.get("timestamp", "") < since_timestamp
                            ):
                                continue

                            if source_type and event.get("source_type") != source_type:
                                continue

                            events.append(event)

                            if limit and len(events) >= limit:
                                break
        except Exception as e:
            print(f"Error reading events: {e}")

        return events

    def read_recent_events(self, seconds: int = 60) -> List[Dict[str, Any]]:
        """
        Read events from the last N seconds

        Args:
            seconds: Number of seconds to look back

        Returns:
            List of recent event dictionaries
        """
        from datetime import datetime, timedelta

        cutoff_time = datetime.utcnow() - timedelta(seconds=seconds)
        cutoff_timestamp = cutoff_time.isoformat() + "Z"

        return self.read_events(since_timestamp=cutoff_timestamp)

    def read_alerts(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Read alerts from the shared log

        Args:
            limit: Maximum number of alerts to return

        Returns:
            List of alert dictionaries
        """
        alerts = []

        if not self.alerts_log.exists():
            return alerts

        try:
            with self.lock:
                with open(self.alerts_log, "r") as f:
                    for line in f:
                        if line.strip():
                            alert = json.loads(line)
                            alerts.append(alert)

                            if limit and len(alerts) >= limit:
                                break
        except Exception as e:
            print(f"Error reading alerts: {e}")

        return alerts

    def clear_logs(self):
        """Clear all log files (useful for testing)"""
        try:
            if self.events_log.exists():
                self.events_log.unlink()
            if self.alerts_log.exists():
                self.alerts_log.unlink()
            print("Logs cleared successfully")
        except Exception as e:
            print(f"Error clearing logs: {e}")

    def get_event_count(self) -> int:
        """Get total number of events in the log"""
        if not self.events_log.exists():
            return 0

        count = 0
        try:
            with open(self.events_log, "r") as f:
                for line in f:
                    if line.strip():
                        count += 1
        except Exception as e:
            print(f"Error counting events: {e}")

        return count

    def get_alert_count(self) -> int:
        """Get total number of alerts in the log"""
        if not self.alerts_log.exists():
            return 0

        count = 0
        try:
            with open(self.alerts_log, "r") as f:
                for line in f:
                    if line.strip():
                        count += 1
        except Exception as e:
            print(f"Error counting alerts: {e}")

        return count


if __name__ == "__main__":
    # Test the communication channel
    from event_schema import EventSchema, NetworkEventMetadata

    channel = CommunicationChannel()

    # Clear previous logs
    channel.clear_logs()

    # Write some test events
    print("Writing test events...")

    for i in range(5):
        metadata = NetworkEventMetadata.create(
            src_ip=f"192.168.1.{100+i}",
            dst_ip="192.168.1.1",
            src_port=50000 + i,
            dst_port=22,
            protocol="TCP",
            packet_count=10 + i,
        )

        event = EventSchema.create_event(
            source_type="Network",
            event_id=f"TEST_EVENT_{i}",
            severity_score=50 + i * 10,
            metadata=metadata,
            description=f"Test event {i}",
        )

        channel.write_event(event)

    print(f"Total events written: {channel.get_event_count()}")

    # Read events back
    print("\nReading all events:")
    events = channel.read_events()
    for event in events:
        print(f"  - {event['event_id']}: {event['severity_score']}")

    # Read recent events
    print("\nReading recent events (last 60 seconds):")
    recent = channel.read_recent_events(seconds=60)
    print(f"Found {len(recent)} recent events")

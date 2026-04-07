"""
Host Sensor Module
Generates synthetic host events and detects anomalies using statistical analysis
"""

import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time
import random
from datetime import datetime, timedelta
from collections import defaultdict, deque
from typing import Dict, List, Optional
import threading
import math

from event_schema import EventSchema, HostEventMetadata
from communication_channel import CommunicationChannel


class StatisticalAnomalyDetector:
    """
    Implements z-score based anomaly detection
    Formula: z_f = (f_t - mu_f) / (sigma_f + epsilon)
    """

    def __init__(self, window_size: int = 100, epsilon: float = 0.001):
        """
        Initialize anomaly detector

        Args:
            window_size: Number of samples to maintain for statistics
            epsilon: Small constant to prevent division by zero
        """
        self.window_size = window_size
        self.epsilon = epsilon
        self.samples = defaultdict(lambda: deque(maxlen=window_size))
        self.lock = threading.Lock()

    def add_sample(self, metric_name: str, value: float):
        """Add a new sample for a metric"""
        with self.lock:
            self.samples[metric_name].append(value)

    def calculate_zscore(self, metric_name: str, current_value: float) -> float:
        """
        Calculate z-score for a given value

        Args:
            metric_name: Name of the metric
            current_value: Current value to evaluate

        Returns:
            Z-score value
        """
        with self.lock:
            samples = list(self.samples[metric_name])

        if len(samples) < 2:
            return 0.0

        mean = sum(samples) / len(samples)
        variance = sum((x - mean) ** 2 for x in samples) / len(samples)
        std_dev = math.sqrt(variance)

        z_score = (current_value - mean) / (std_dev + self.epsilon)

        return z_score

    def is_anomaly(
        self, metric_name: str, current_value: float, threshold: float = 3.0
    ) -> bool:
        """
        Determine if a value is anomalous

        Args:
            metric_name: Name of the metric
            current_value: Current value to evaluate
            threshold: Z-score threshold for anomaly (default 3.0)

        Returns:
            True if anomalous, False otherwise
        """
        z_score = self.calculate_zscore(metric_name, current_value)
        return abs(z_score) > threshold


class HostEventGenerator:
    """Generates synthetic host events for testing"""

    EVENT_TYPES = [
        "FAILED_LOGIN",
        "SUCCESSFUL_LOGIN",
        "SUDO_EXECUTION",
        "FILE_ACCESS",
        "PROCESS_START",
        "NETWORK_CONNECTION",
    ]

    USERNAMES = ["admin", "root", "user1", "user2", "service_account"]
    SOURCE_IPS = ["192.168.1.100", "192.168.1.101", "192.168.1.102", "10.0.0.50"]

    @staticmethod
    def generate_event(event_type: str = None, username: str = None) -> Dict:
        """Generate a synthetic host event"""
        if event_type is None:
            event_type = random.choice(HostEventGenerator.EVENT_TYPES)

        if username is None:
            username = random.choice(HostEventGenerator.USERNAMES)

        metadata = HostEventMetadata.create(
            username=username,
            event_type=event_type,
            source_ip=random.choice(HostEventGenerator.SOURCE_IPS),
            process_name=f"process_{random.randint(1000, 9999)}",
        )

        severity_map = {
            "FAILED_LOGIN": 60,
            "SUCCESSFUL_LOGIN": 30,
            "SUDO_EXECUTION": 50,
            "FILE_ACCESS": 40,
            "PROCESS_START": 35,
            "NETWORK_CONNECTION": 45,
        }

        event = EventSchema.create_event(
            source_type="Host",
            event_id=event_type,
            severity_score=severity_map.get(event_type, 50),
            metadata=metadata,
            description=f"{event_type} event for user {username}",
        )

        return event


class HostSensor:
    """
    Host-based intrusion detection sensor
    Monitors host events and detects anomalies
    """

    FAILED_LOGIN_THRESHOLD = 5  # Failed logins in window
    SUDO_ABUSE_THRESHOLD = 10  # Sudo commands in window
    ANOMALY_ZSCORE_THRESHOLD = 3.0

    def __init__(self, channel: CommunicationChannel = None):
        """
        Initialize host sensor

        Args:
            channel: Communication channel for event logging
        """
        self.channel = channel or CommunicationChannel()
        self.anomaly_detector = StatisticalAnomalyDetector(window_size=100)
        self.running = False

        # Track events per user
        self.user_events = defaultdict(
            lambda: {
                "failed_logins": deque(maxlen=50),
                "sudo_commands": deque(maxlen=50),
                "total_events": 0,
            }
        )

        self.lock = threading.Lock()

    def _track_user_event(self, username: str, event_type: str):
        """Track events per user for pattern detection"""
        with self.lock:
            user_data = self.user_events[username]
            user_data["total_events"] += 1

            now = datetime.utcnow()

            if event_type == "FAILED_LOGIN":
                user_data["failed_logins"].append(now)
            elif event_type == "SUDO_EXECUTION":
                user_data["sudo_commands"].append(now)

    def _count_recent_events(self, event_list: deque, seconds: int = 60) -> int:
        """Count events in the last N seconds"""
        cutoff = datetime.utcnow() - timedelta(seconds=seconds)
        return sum(1 for ts in event_list if ts > cutoff)

    def _detect_brute_force(self, username: str) -> bool:
        """
        Rule 1: Detect brute force login attempts
        Triggers on multiple failed logins in a short time
        """
        with self.lock:
            user_data = self.user_events[username]
            recent_failures = self._count_recent_events(user_data["failed_logins"], 60)
            return recent_failures >= self.FAILED_LOGIN_THRESHOLD

    def _detect_sudo_abuse(self, username: str) -> bool:
        """
        Rule 2: Detect excessive sudo command usage
        Triggers on high frequency of sudo commands
        """
        with self.lock:
            user_data = self.user_events[username]
            recent_sudo = self._count_recent_events(user_data["sudo_commands"], 60)
            return recent_sudo >= self.SUDO_ABUSE_THRESHOLD

    def _detect_statistical_anomaly(self, metric_name: str, value: float) -> bool:
        """
        Rule 3: Detect statistical anomalies using z-score
        """
        self.anomaly_detector.add_sample(metric_name, value)
        return self.anomaly_detector.is_anomaly(
            metric_name, value, self.ANOMALY_ZSCORE_THRESHOLD
        )

    def _detect_privileged_user_activity(self, username: str) -> bool:
        """
        Rule 4: Detect suspicious activity from privileged users
        """
        return username in ["root", "admin"]

    def _detect_off_hours_activity(self) -> bool:
        """
        Rule 5: Detect activity during off-hours
        Triggers for activity between 10 PM and 6 AM
        """
        current_hour = datetime.now().hour
        return current_hour >= 22 or current_hour < 6

    def _detect_rapid_event_rate(self, username: str) -> bool:
        """
        Rule 6: Detect abnormally rapid event generation
        """
        with self.lock:
            user_data = self.user_events[username]
            event_rate = user_data["total_events"]

        return self._detect_statistical_anomaly(f"event_rate_{username}", event_rate)

    def process_event(self, event: Dict):
        """Process a host event and apply detection rules"""
        metadata = event.get("metadata", {})
        username = metadata.get("username", "unknown")
        event_type = metadata.get("event_type", "unknown")

        # Track the event
        self._track_user_event(username, event_type)

        # Apply detection rules
        alerts = []

        # Rule 1: Brute Force Detection
        if event_type == "FAILED_LOGIN" and self._detect_brute_force(username):
            alert_metadata = HostEventMetadata.create(
                username=username,
                event_type="BRUTE_FORCE_DETECTED",
                source_ip=metadata.get("source_ip"),
                additional_info={
                    "failed_login_count": self._count_recent_events(
                        self.user_events[username]["failed_logins"], 60
                    )
                },
            )
            alert = EventSchema.create_event(
                source_type="Host",
                event_id="BRUTE_FORCE_ATTACK",
                severity_score=85,
                metadata=alert_metadata,
                description=f"Brute force attack detected for user {username}",
            )
            alerts.append(alert)

        # Rule 2: Sudo Abuse Detection
        if event_type == "SUDO_EXECUTION" and self._detect_sudo_abuse(username):
            alert_metadata = HostEventMetadata.create(
                username=username,
                event_type="SUDO_ABUSE_DETECTED",
                additional_info={
                    "sudo_count": self._count_recent_events(
                        self.user_events[username]["sudo_commands"], 60
                    )
                },
            )
            alert = EventSchema.create_event(
                source_type="Host",
                event_id="SUDO_ABUSE",
                severity_score=75,
                metadata=alert_metadata,
                description=f"Excessive sudo usage detected for user {username}",
            )
            alerts.append(alert)

        # Rule 4: Privileged User Activity
        if self._detect_privileged_user_activity(username):
            alert_metadata = HostEventMetadata.create(
                username=username,
                event_type="PRIVILEGED_USER_ACTIVITY",
                source_ip=metadata.get("source_ip"),
            )
            alert = EventSchema.create_event(
                source_type="Host",
                event_id="PRIVILEGED_USER_ACTIVITY",
                severity_score=60,
                metadata=alert_metadata,
                description=f"Activity from privileged user {username}",
            )
            alerts.append(alert)

        # Rule 5: Off-Hours Activity
        if self._detect_off_hours_activity():
            alert_metadata = HostEventMetadata.create(
                username=username,
                event_type="OFF_HOURS_ACTIVITY",
                source_ip=metadata.get("source_ip"),
            )
            alert = EventSchema.create_event(
                source_type="Host",
                event_id="OFF_HOURS_ACTIVITY",
                severity_score=55,
                metadata=alert_metadata,
                description=f"Off-hours activity detected for user {username}",
            )
            alerts.append(alert)

        # Write alerts to communication channel
        for alert in alerts:
            self.channel.write_event(alert)

    def generate_synthetic_events(self, count: int = 10, delay: float = 1.0):
        """
        Generate synthetic host events for testing

        Args:
            count: Number of events to generate
            delay: Delay between events in seconds
        """
        print(f"Generating {count} synthetic host events...")

        for i in range(count):
            event = HostEventGenerator.generate_event()
            self.channel.write_event(event)
            self.process_event(event)

            if (i + 1) % 10 == 0:
                print(f"Generated {i + 1} events...")

            time.sleep(delay)

        print(f"Completed generating {count} events")

    def start_monitoring(self, duration: int = 60):
        """
        Start monitoring host events

        Args:
            duration: Duration to monitor in seconds
        """
        self.running = True
        print(f"Host Sensor started, monitoring for {duration} seconds...")

        start_time = time.time()

        while self.running and (time.time() - start_time) < duration:
            # Read recent events from the channel
            recent_events = self.channel.read_recent_events(seconds=10)

            for event in recent_events:
                if event.get("source_type") == "Host":
                    self.process_event(event)

            time.sleep(5)

        self.running = False
        print("Host Sensor stopped")

    def stop(self):
        """Stop the sensor"""
        self.running = False


if __name__ == "__main__":
    # Phase 2 Test: Generate synthetic events and demonstrate detection
    sensor = HostSensor()

    print("Host Sensor - Phase 2 Test")
    print("=" * 50)

    # Generate normal baseline events
    print("\n1. Generating baseline events...")
    sensor.generate_synthetic_events(count=30, delay=0.1)

    print("\n2. Checking for detected anomalies...")
    from communication_channel import CommunicationChannel

    channel = CommunicationChannel()

    # Read all host events
    events = channel.read_events(source_type="Host")

    # Count different event types
    event_types = {}
    for event in events:
        event_id = event.get("event_id", "unknown")
        event_types[event_id] = event_types.get(event_id, 0) + 1

    print(f"\nTotal events generated: {len(events)}")
    print("\nEvent breakdown:")
    for event_type, count in sorted(event_types.items()):
        print(f"  - {event_type}: {count}")

    print("\nPhase 2 test complete!")
    print("\nHost sensor successfully:")
    print("  - Generated synthetic events")
    print("  - Applied detection rules")
    print("  - Logged events for correlation")

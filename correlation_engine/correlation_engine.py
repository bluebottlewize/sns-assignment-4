import time
import threading
from typing import Dict, Any, List
from datetime import datetime, timedelta

from event_schema import EventSchema

class CorrelationEngine(threading.Thread):
    """
    Correlation Engine that evaluates events across different sensors within a 
    sliding time window to detect multi-step attacks and escalate severity.
    """
    def __init__(self, channel, alert_manager, window_seconds: int = 60, poll_interval: float = 1.0):
        super().__init__()
        self.channel = channel
        self.alert_manager = alert_manager
        self.window_seconds = window_seconds
        self.poll_interval = poll_interval
        
        self.running = False
        self.event_buffer: List[Dict[str, Any]] = []
        self.processed_count = 0
        self.daemon = True

    def start_engine(self):
        self.running = True
        self.start()

    def stop_engine(self):
        self.running = False
        self.join()

    def run(self):
        """Continuously polls for new events and correlates them."""
        while self.running:
            self.process_events()
            time.sleep(self.poll_interval)

    def process_events(self):
        """Read new events from channel, update the time window buffer, and run correlation."""
        all_events = self.channel.read_events()
        if len(all_events) <= self.processed_count:
            return # No new events
            
        new_events = all_events[self.processed_count:]
        self.processed_count = len(all_events)
        
        # Add new events to sliding time window buffer
        self.event_buffer.extend(new_events)
        
        # Evaluate each new event against the buffer window
        for event in new_events:
            self.correlate_event(event)

        # Cleanup old events from buffer (Sliding Time Window State Management)
        now = datetime.utcnow()
        cutoff_time = now - timedelta(seconds=self.window_seconds)
        cutoff_str = cutoff_time.isoformat() + "Z"
        
        self.event_buffer = [e for e in self.event_buffer if e.get("timestamp", "") >= cutoff_str]

    def correlate_event(self, main_event: Dict[str, Any]):
        """
        Evaluate an event.
        Rule A: If only one sensor detected the attack, cap severity at High (79).
        Rule B: Upgrade to Critical if evidence from two independent sources agrees within time window.
        """
        metadata = main_event.get("metadata", {})
        src_ip = metadata.get("src_ip") or metadata.get("source_ip")
        
        if not src_ip:
            self._dispatch_standalone(main_event)
            return
            
        # Look for related events in the time window buffer from the OTHER sensor
        other_sensor = "Host" if main_event["source_type"] == "Network" else "Network"
        
        related_events = []
        for b_event in self.event_buffer:
            if b_event["source_type"] == other_sensor:
                b_metadata = b_event.get("metadata", {})
                b_src_ip = b_metadata.get("src_ip") or b_metadata.get("source_ip")
                
                # Match IP address across sensors
                if b_src_ip == src_ip and b_event is not main_event:
                    related_events.append(b_event)
                    
        if related_events:
            self._dispatch_correlated(main_event, related_events)
        else:
            self._dispatch_standalone(main_event)

    def _score_to_level(self, score: int) -> str:
        # Match with EventSchema mapping
        if score >= 80: return "Critical"
        if score >= 60: return "High"
        if score >= 40: return "Medium"
        return "Low"

    def _dispatch_standalone(self, event: Dict[str, Any]):
        # "If only one sensor generates evidence, the alert severity must not exceed High"
        # High level is maxed at severity 79. Critical starts at 80.
        severity = event.get("severity_score", 0)
        
        if severity >= 80:
            severity = 79 # Rule A strict capping
            
        alert = event.copy()
        alert["severity_score"] = severity
        alert["severity_level"] = self._score_to_level(severity)
        alert["correlation"] = "Standalone"
        
        self.alert_manager.process_alert(alert)

    def _dispatch_correlated(self, main_event: Dict[str, Any], related_events: List[Dict[str, Any]]):
        # We have cross-sensor correlation within the time window!
        base_score = main_event.get("severity_score", 0)
        
        # Combine evidence using a scoring aggregation: score(u, t) = sum(w(e))
        # We take base score and add 50% of the scores of related events (maxed at 30 per related event to not over-inflate).
        bonus = sum([min(e.get("severity_score", 0) * 0.5, 30) for e in related_events])
        combined_score = min(100, int(base_score + bonus))
        
        # Automatically bump to critical threshold if it's highly suspicious
        if base_score >= 60 and combined_score < 80:
            combined_score = 85 # Force Critical if there's solid correlation for High severity event
            
        alert = main_event.copy()
        alert["severity_score"] = combined_score
        alert["severity_level"] = self._score_to_level(combined_score)
        alert["correlation"] = "Multi-Sensor"
        alert["correlated_with"] = [e.get("event_id") for e in related_events]
        
        self.alert_manager.process_alert(alert)

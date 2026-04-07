import time
import threading
from datetime import datetime
from typing import Dict, Any, Optional

class AlertManager:
    """
    Manages generation of alerts and enforces deduplication / cooldown logic
    """

    def __init__(self, channel, cooldown_seconds: int = 30):
        """
        Initialize Alert Manager.
        
        Args:
            channel: CommunicationChannel instance
            cooldown_seconds: Minimum seconds between identical alerts
        """
        self.channel = channel
        self.cooldown_seconds = cooldown_seconds
        self.recent_alerts: Dict[str, float] = {}
        self.lock = threading.Lock()

    def generate_signature(self, alert: Dict[str, Any]) -> str:
        """
        Generate a unique signature for deduplication.
        Combines event_id and source identity (like IP or user).
        """
        metadata = alert.get("metadata", {})
        src_ip = metadata.get("src_ip") or metadata.get("source_ip") or "unknown_ip"
        event_id = alert.get("event_id", "unknown_event")
        correlation = alert.get("correlation", "Standalone")
        
        # E.g., PORT_SCAN_DETECTED:192.168.1.100:Standalone
        return f"{event_id}:{src_ip}:{correlation}"

    def process_alert(self, alert_event: Dict[str, Any]) -> bool:
        """
        Process an incoming alert event and apply deduplication.
        
        Returns True if the alert was fired, False if it was filtered by cooldown.
        """
        signature = self.generate_signature(alert_event)
        current_time = time.time()
        
        with self.lock:
            if signature in self.recent_alerts:
                last_time = self.recent_alerts[signature]
                if current_time - last_time < self.cooldown_seconds:
                    # Deduplicated (filtered out)
                    return False
            
            # Allow alert to fire
            self.recent_alerts[signature] = current_time
        
        # Enhance alert with alert_generation_time
        final_alert = alert_event.copy()
        final_alert["alert_generation_time"] = datetime.utcnow().isoformat() + "Z"
        
        self.channel.write_alert(final_alert)
        return True

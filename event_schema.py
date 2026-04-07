"""
Event Schema Definition for IDS System
Defines the unified JSON format for all events across sensors
"""

from datetime import datetime
from typing import Dict, Any, Optional
import json


class EventSchema:
    """
    Unified event schema for Network and Host sensors
    """

    VALID_SOURCE_TYPES = ["Network", "Host"]
    VALID_SEVERITIES = ["Low", "Medium", "High", "Critical"]

    @staticmethod
    def create_event(
        source_type: str,
        event_id: str,
        severity_score: int,
        metadata: Dict[str, Any],
        description: str = "",
    ) -> Dict[str, Any]:
        """
        Create a standardized event dictionary

        Args:
            source_type: Either 'Network' or 'Host'
            event_id: Unique identifier for the event type
            severity_score: Numeric score 0-100
            metadata: Dictionary containing event-specific data
            description: Human-readable description

        Returns:
            Dictionary conforming to the event schema
        """
        if source_type not in EventSchema.VALID_SOURCE_TYPES:
            raise ValueError(
                f"Invalid source_type. Must be one of {EventSchema.VALID_SOURCE_TYPES}"
            )

        if not 0 <= severity_score <= 100:
            raise ValueError("severity_score must be between 0 and 100")

        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "source_type": source_type,
            "event_id": event_id,
            "severity_score": severity_score,
            "severity_level": EventSchema._score_to_level(severity_score),
            "metadata": metadata,
            "description": description,
        }

        return event

    @staticmethod
    def _score_to_level(score: int) -> str:
        """Convert numeric severity score to level"""
        if score >= 80:
            return "Critical"
        elif score >= 60:
            return "High"
        elif score >= 40:
            return "Medium"
        else:
            return "Low"

    @staticmethod
    def validate_event(event: Dict[str, Any]) -> bool:
        """
        Validate that an event conforms to the schema

        Args:
            event: Event dictionary to validate

        Returns:
            True if valid, False otherwise
        """
        required_fields = [
            "timestamp",
            "source_type",
            "event_id",
            "severity_score",
            "metadata",
        ]

        for field in required_fields:
            if field not in event:
                return False

        if event["source_type"] not in EventSchema.VALID_SOURCE_TYPES:
            return False

        if not isinstance(event["severity_score"], int):
            return False

        if not 0 <= event["severity_score"] <= 100:
            return False

        if not isinstance(event["metadata"], dict):
            return False

        return True


class NetworkEventMetadata:
    """Helper class for Network sensor metadata"""

    @staticmethod
    def create(
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        packet_count: int = 1,
        additional_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create metadata for network events"""
        metadata = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_count": packet_count,
        }

        if additional_info:
            metadata.update(additional_info)

        return metadata


class HostEventMetadata:
    """Helper class for Host sensor metadata"""

    @staticmethod
    def create(
        username: str,
        event_type: str,
        source_ip: Optional[str] = None,
        process_name: Optional[str] = None,
        additional_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create metadata for host events"""
        metadata = {"username": username, "event_type": event_type}

        if source_ip:
            metadata["source_ip"] = source_ip

        if process_name:
            metadata["process_name"] = process_name

        if additional_info:
            metadata.update(additional_info)

        return metadata


if __name__ == "__main__":
    # Example usage

    # Network event example
    net_metadata = NetworkEventMetadata.create(
        src_ip="192.168.1.100",
        dst_ip="192.168.1.1",
        src_port=54321,
        dst_port=22,
        protocol="TCP",
        packet_count=50,
    )

    network_event = EventSchema.create_event(
        source_type="Network",
        event_id="PORT_SCAN_DETECTED",
        severity_score=75,
        metadata=net_metadata,
        description="High frequency port scan detected",
    )

    print("Network Event Example:")
    print(json.dumps(network_event, indent=2))
    print()

    # Host event example
    host_metadata = HostEventMetadata.create(
        username="admin", event_type="FAILED_LOGIN", source_ip="192.168.1.100"
    )

    host_event = EventSchema.create_event(
        source_type="Host",
        event_id="FAILED_LOGIN_ATTEMPT",
        severity_score=65,
        metadata=host_metadata,
        description="Failed login attempt detected",
    )

    print("Host Event Example:")
    print(json.dumps(host_event, indent=2))
    print()

    # Validate events
    print(f"Network event valid: {EventSchema.validate_event(network_event)}")
    print(f"Host event valid: {EventSchema.validate_event(host_event)}")

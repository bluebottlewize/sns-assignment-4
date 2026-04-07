"""
Network Sensor Module
Uses Scapy to capture packets and detect network-based threats
"""

import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
import threading
import time

from event_schema import EventSchema, NetworkEventMetadata
from communication_channel import CommunicationChannel


class FlowTracker:
    """Track network flows for pattern detection"""

    def __init__(self, window_seconds: int = 10):
        """
        Initialize flow tracker

        Args:
            window_seconds: Time window for flow aggregation
        """
        self.window_seconds = window_seconds
        self.flows = defaultdict(
            lambda: {
                "packet_count": 0,
                "syn_count": 0,
                "first_seen": None,
                "last_seen": None,
                "ports": set(),
            }
        )
        self.lock = threading.Lock()

    def add_packet(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        flags: str = "",
    ):
        """Add a packet to flow tracking"""
        flow_key = (src_ip, dst_ip, protocol)

        with self.lock:
            flow = self.flows[flow_key]
            now = datetime.utcnow()

            if flow["first_seen"] is None:
                flow["first_seen"] = now

            flow["last_seen"] = now
            flow["packet_count"] += 1
            flow["ports"].add(dst_port)

            if "S" in flags and "A" not in flags:
                flow["syn_count"] += 1

    def get_flow_stats(self, src_ip: str, dst_ip: str, protocol: str) -> Dict:
        """Get statistics for a specific flow"""
        flow_key = (src_ip, dst_ip, protocol)
        with self.lock:
            return dict(self.flows.get(flow_key, {}))

    def cleanup_old_flows(self):
        """Remove flows older than the time window"""
        cutoff = datetime.utcnow() - timedelta(seconds=self.window_seconds)

        with self.lock:
            keys_to_remove = []
            for key, flow in self.flows.items():
                if flow["last_seen"] and flow["last_seen"] < cutoff:
                    keys_to_remove.append(key)

            for key in keys_to_remove:
                del self.flows[key]


class NetworkSensor:
    """
    Network-based intrusion detection sensor
    Implements rule-based detection for network threats
    """

    # Detection thresholds
    PORT_SCAN_THRESHOLD = 10  # Number of unique ports
    SYN_FLOOD_THRESHOLD = 50  # SYN packets in window
    HIGH_PACKET_RATE = 100  # Packets per flow in window

    # Restricted ports (common services)
    RESTRICTED_PORTS = {22, 23, 3389, 445, 139, 135, 1433, 3306}

    def __init__(self, interface: str = None, channel: CommunicationChannel = None):
        """
        Initialize network sensor

        Args:
            interface: Network interface to monitor (None for all)
            channel: Communication channel for event logging
        """
        self.interface = interface
        self.channel = channel or CommunicationChannel()
        self.flow_tracker = FlowTracker(window_seconds=10)
        self.running = False
        self.packet_count = 0

        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()

    def _cleanup_loop(self):
        """Periodically cleanup old flows"""
        while True:
            time.sleep(5)
            self.flow_tracker.cleanup_old_flows()

    def _get_tcp_flags(self, packet) -> str:
        """Extract TCP flags from packet"""
        if TCP in packet:
            flags = packet[TCP].flags
            flag_str = ""
            if flags & 0x02:  # SYN
                flag_str += "S"
            if flags & 0x10:  # ACK
                flag_str += "A"
            if flags & 0x01:  # FIN
                flag_str += "F"
            if flags & 0x04:  # RST
                flag_str += "R"
            if flags & 0x08:  # PSH
                flag_str += "P"
            return flag_str
        return ""

    def _detect_port_scan(self, src_ip: str, dst_ip: str, protocol: str) -> bool:
        """
        Rule 1: Detect port scanning activity
        Triggers when a source accesses many unique ports on a destination
        """
        flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)

        if (
            flow_stats
            and len(flow_stats.get("ports", set())) >= self.PORT_SCAN_THRESHOLD
        ):
            return True
        return False

    def _detect_syn_flood(self, src_ip: str, dst_ip: str, protocol: str) -> bool:
        """
        Rule 2: Detect SYN flood attacks
        Triggers on high frequency of SYN packets without ACK
        """
        flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)

        if flow_stats and flow_stats.get("syn_count", 0) >= self.SYN_FLOOD_THRESHOLD:
            return True
        return False

    def _detect_restricted_port_access(self, dst_port: int) -> bool:
        """
        Rule 3: Detect access to restricted ports
        Triggers when sensitive ports are accessed
        """
        return dst_port in self.RESTRICTED_PORTS

    def _detect_high_packet_rate(self, src_ip: str, dst_ip: str, protocol: str) -> bool:
        """
        Rule 4: Detect abnormally high packet rates
        Triggers on excessive packets in a flow
        """
        flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)

        if flow_stats and flow_stats.get("packet_count", 0) >= self.HIGH_PACKET_RATE:
            return True
        return False

    def _detect_icmp_flood(self, src_ip: str, dst_ip: str) -> bool:
        """
        Rule 5: Detect ICMP flood attacks
        Triggers on high ICMP packet rates
        """
        flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, "ICMP")

        if flow_stats and flow_stats.get("packet_count", 0) >= 50:
            return True
        return False

    def _detect_fragmented_packets(self, packet) -> bool:
        """
        Rule 6: Detect suspicious fragmented packets
        Fragmentation can be used to evade detection
        """
        if IP in packet:
            if packet[IP].flags == 1 or packet[IP].frag > 0:
                return True
        return False

    def _process_packet(self, packet):
        """Process a captured packet and apply detection rules"""
        self.packet_count += 1

        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "Unknown"
        src_port = 0
        dst_port = 0
        flags = ""

        # Extract protocol-specific information
        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = self._get_tcp_flags(packet)
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"

        # Update flow tracker
        self.flow_tracker.add_packet(
            src_ip, dst_ip, src_port, dst_port, protocol, flags
        )

        # Apply detection rules
        events = []

        # Rule 1: Port Scan Detection
        if self._detect_port_scan(src_ip, dst_ip, protocol):
            flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_count=flow_stats.get("packet_count", 0),
                additional_info={"unique_ports": len(flow_stats.get("ports", set()))},
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="PORT_SCAN_DETECTED",
                severity_score=75,
                metadata=metadata,
                description=f"Port scan detected from {src_ip} to {dst_ip}",
            )
            events.append(event)

        # Rule 2: SYN Flood Detection
        if self._detect_syn_flood(src_ip, dst_ip, protocol):
            flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_count=flow_stats.get("packet_count", 0),
                additional_info={"syn_count": flow_stats.get("syn_count", 0)},
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="SYN_FLOOD_DETECTED",
                severity_score=80,
                metadata=metadata,
                description=f"SYN flood detected from {src_ip}",
            )
            events.append(event)

        # Rule 3: Restricted Port Access
        if dst_port and self._detect_restricted_port_access(dst_port):
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_count=1,
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="RESTRICTED_PORT_ACCESS",
                severity_score=70,
                metadata=metadata,
                description=f"Access to restricted port {dst_port} from {src_ip}",
            )
            events.append(event)

        # Rule 4: High Packet Rate
        if self._detect_high_packet_rate(src_ip, dst_ip, protocol):
            flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, protocol)
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_count=flow_stats.get("packet_count", 0),
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="HIGH_PACKET_RATE",
                severity_score=65,
                metadata=metadata,
                description=f"High packet rate detected from {src_ip} to {dst_ip}",
            )
            events.append(event)

        # Rule 5: ICMP Flood
        if protocol == "ICMP" and self._detect_icmp_flood(src_ip, dst_ip):
            flow_stats = self.flow_tracker.get_flow_stats(src_ip, dst_ip, "ICMP")
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=0,
                dst_port=0,
                protocol="ICMP",
                packet_count=flow_stats.get("packet_count", 0),
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="ICMP_FLOOD_DETECTED",
                severity_score=70,
                metadata=metadata,
                description=f"ICMP flood detected from {src_ip}",
            )
            events.append(event)

        # Rule 6: Fragmented Packets
        if self._detect_fragmented_packets(packet):
            metadata = NetworkEventMetadata.create(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_count=1,
                additional_info={"fragmented": True},
            )
            event = EventSchema.create_event(
                source_type="Network",
                event_id="FRAGMENTED_PACKET",
                severity_score=55,
                metadata=metadata,
                description=f"Fragmented packet detected from {src_ip}",
            )
            events.append(event)

        # Write events to communication channel
        for event in events:
            self.channel.write_event(event)

    def start(self, packet_count: int = 0):
        """
        Start capturing and analyzing packets

        Args:
            packet_count: Number of packets to capture (0 for infinite)
        """
        self.running = True
        print(f"Network Sensor started on interface: {self.interface or 'all'}")
        print("Monitoring for network threats...")

        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                count=packet_count,
            )
        except KeyboardInterrupt:
            print("\nNetwork Sensor stopped by user")
        except Exception as e:
            print(f"Error in packet capture: {e}")
        finally:
            self.running = False

    def stop(self):
        """Stop the sensor"""
        self.running = False
        print("Network Sensor stopped")


if __name__ == "__main__":
    # Example usage
    sensor = NetworkSensor()

    print("Starting Network Sensor...")
    print("Press Ctrl+C to stop")

    try:
        sensor.start()
    except KeyboardInterrupt:
        sensor.stop()

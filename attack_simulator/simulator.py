import time
import socket
import threading
import sys
import os

# Ensure the project root is in python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from event_schema import EventSchema, HostEventMetadata
from communication_channel import CommunicationChannel
from host_sensor.host_sensor import HostEventGenerator


class AttackSimulator:
    """
    Simulates various attack scenarios and edge cases to test the IDS modules.
    """
    def __init__(self, channel: CommunicationChannel):
        self.channel = channel
        self.target_ip = "127.0.0.1"

    def inject_noise(self, count: int = 10):
        print("\n--- [SIMULATION] Injecting Noise (Benign Traffic) ---")
        for _ in range(count):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.05)
                s.connect_ex((self.target_ip, 80))
                s.close()
            except Exception:
                pass
            
            event = HostEventGenerator.generate_event("SUCCESSFUL_LOGIN")
            event["severity_score"] = 10
            self.channel.write_event(event)
            time.sleep(0.1)
        print("--- Noise Injection Complete ---")

    def simulate_port_scan(self, start_port: int = 1000, end_port: int = 1015):
        print(f"\n--- [SIMULATION] Port Scanning {self.target_ip}:{start_port}-{end_port} ---")
        for port in range(start_port, end_port + 1):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.01)
                s.connect_ex((self.target_ip, port))
                s.close()
            except Exception:
                pass
            time.sleep(0.01)
        print("--- Port Scanning Complete ---")

    def simulate_brute_force(self, username: str = "admin", src_ip: str = "192.168.1.50", count: int = 8):
        print(f"\n--- [SIMULATION] Brute Force on user '{username}' from {src_ip} ---")
        for _ in range(count):
            metadata = HostEventMetadata.create(
                username=username,
                event_type="FAILED_LOGIN",
                source_ip=src_ip,
                process_name="sshd"
            )
            event = EventSchema.create_event(
                source_type="Host",
                event_id="FAILED_LOGIN",
                severity_score=60,
                metadata=metadata,
                description=f"Failed login for {username}"
            )
            self.channel.write_event(event)
            time.sleep(0.1)
        print("--- Brute Force Complete ---")

    def simulate_replay_attack(self):
        print("\n--- [SIMULATION] Replay Attack (Duplicate Events & Deduplication Test) ---")
        metadata = HostEventMetadata.create(
            username="root",
            event_type="SUDO_EXECUTION",
            source_ip="10.0.0.99"
        )
        event = EventSchema.create_event(
            source_type="Host",
            event_id="SUDO_EXECUTION",
            severity_score=75,
            metadata=metadata,
            description="Replayed sudo execution from Host"
        )
        
        # Spamming the exact same event
        for _ in range(100):
            self.channel.write_event(event)
            
        print("--- Replay Attack Complete (Sent 100 identical events instantly) ---")

    def simulate_sensor_failure(self):
        print("\n--- [SIMULATION] Sensor Failure (Ensures strict capping under Rule A) ---")
        print("Simulating high severity brute force but Network sensor is 'blind' / disabled here.")
        self.simulate_brute_force(username="victim", src_ip="10.0.0.88", count=10)
        print("--- Sensor Failure Complete ---")


def run_full_simulation():
    from network_sensor.network_sensor import NetworkSensor
    from host_sensor.host_sensor import HostSensor
    from correlation_engine.correlation_engine import CorrelationEngine
    from alert_manager.alert_manager import AlertManager

    channel = CommunicationChannel()
    channel.clear_logs()

    print("Initializing Core Components...")

    net_sensor = NetworkSensor(interface="lo", channel=channel)
    net_thread = threading.Thread(target=net_sensor.start, kwargs={"packet_count": 0}, daemon=True)
    net_thread.start()

    host_sensor = HostSensor(channel=channel)
    host_thread = threading.Thread(target=host_sensor.start_monitoring, kwargs={"duration": 60}, daemon=True)
    host_thread.start()

    manager = AlertManager(channel, cooldown_seconds=15)
    engine = CorrelationEngine(channel, manager, window_seconds=20, poll_interval=1.0)
    engine.start_engine()

    simulator = AttackSimulator(channel)
    time.sleep(3) # Let everything initialize

    try:
        # Scenario 1
        simulator.inject_noise(count=10)
        time.sleep(2)

        # Scenario 2
        simulator.simulate_sensor_failure()
        time.sleep(3)

        # Scenario 3
        print("\n--- [SIMULATION] Full Multistep Attack (Network + Host) ---")
        # Network: Port Scan from 127.0.0.1
        simulator.simulate_port_scan(start_port=2000, end_port=2020)
        # Host: Fast brute force from 127.0.0.1
        simulator.simulate_brute_force(username="root", src_ip="127.0.0.1", count=8)
        time.sleep(3)

        # Scenario 4
        simulator.simulate_replay_attack()
        time.sleep(4)

        print("\nSimulation complete. Waiting for Correlation Engine to process buffers...")
        time.sleep(2)

    except KeyboardInterrupt:
        pass
    finally:
        net_sensor.stop()
        host_sensor.stop()
        engine.stop_engine()

        print("\n================== GENERATED ALERTS ==================")
        alerts = channel.read_alerts()
        for a in alerts:
            print(f"[{a['alert_generation_time']}] {a['severity_level']:<8} ({a['severity_score']}) | {a['event_id']:<20} | {a.get('correlation', 'N/A')}")
        print("======================================================")


if __name__ == "__main__":
    run_full_simulation()

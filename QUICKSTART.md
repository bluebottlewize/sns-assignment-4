# Quick Start Guide - IDS System Phase 1 and 2

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Verify installation:
```bash
python -c "import scapy; print('Scapy installed successfully')"
```

## Testing Individual Components

### 1. Test Event Schema
```bash
python event_schema.py
```
This will create and validate sample network and host events.

### 2. Test Communication Channel
```bash
python communication_channel.py
```
This will:
- Create test events
- Write them to shared logs
- Read them back
- Display event counts

### 3. Test Host Sensor
```bash
python host_sensor/host_sensor.py
```
This will:
- Generate 20 normal synthetic events
- Simulate a brute force attack with 10 failed logins
- Demonstrate anomaly detection

### 4. Test Network Sensor
Note: Requires root/administrator privileges for packet capture

```bash
sudo python network_sensor/network_sensor.py
```

Or on Windows (run as Administrator):
```bash
python network_sensor/network_sensor.py
```

Press Ctrl+C to stop the sensor.

## Running Sensors Together

### Terminal 1 - Host Sensor
```bash
python -c "
from host_sensor import HostSensor
import time

sensor = HostSensor()
print('Starting Host Sensor...')

# Generate baseline traffic
sensor.generate_synthetic_events(count=50, delay=0.2)

# Simulate attack
print('Simulating brute force attack...')
sensor.simulate_brute_force(username='admin', count=15)

print('Host sensor test complete')
"
```

### Terminal 2 - Network Sensor
```bash
sudo python -c "
from network_sensor import NetworkSensor

sensor = NetworkSensor()
print('Starting Network Sensor...')
print('Monitoring network traffic for 60 seconds...')
print('Generate some traffic to test detection')

try:
    sensor.start(packet_count=100)
except KeyboardInterrupt:
    sensor.stop()
"
```

### View Generated Events
```bash
python -c "
from communication_channel import CommunicationChannel

channel = CommunicationChannel()

print('Total events:', channel.get_event_count())
print('\nRecent events (last 60 seconds):')

events = channel.read_recent_events(seconds=60)
for event in events[-10:]:  # Show last 10
    print(f'  {event[\"timestamp\"]}: {event[\"event_id\"]} (Severity: {event[\"severity_score\"]})')
"
```

## Generating Test Traffic

### For Network Sensor Testing

1. Port scan simulation:
```bash
# In another terminal
for port in {20..30}; do nc -zv 127.0.0.1 $port 2>&1; done
```

2. Generate ICMP traffic:
```bash
ping -c 50 127.0.0.1
```

3. Access restricted ports:
```bash
nc -zv 127.0.0.1 22
nc -zv 127.0.0.1 3389
```

### For Host Sensor Testing

The host sensor includes built-in test methods:

```python
from host_sensor import HostSensor

sensor = HostSensor()

# Normal activity
sensor.generate_synthetic_events(count=30, delay=0.1)

# Brute force attack
sensor.simulate_brute_force(username="admin", count=10)

# Check for alerts
from communication_channel import CommunicationChannel
channel = CommunicationChannel()
events = channel.read_events(source_type="Host")
print(f"Generated {len(events)} host events")
```

## Viewing Logs

### View all events:
```bash
cat shared_logs/events.jsonl | python -m json.tool
```

### Count events by type:
```bash
grep -o '"event_id":"[^"]*"' shared_logs/events.jsonl | sort | uniq -c
```

### View events from last minute:
```bash
python -c "
from communication_channel import CommunicationChannel
import json

channel = CommunicationChannel()
events = channel.read_recent_events(seconds=60)

print(f'Events in last 60 seconds: {len(events)}')
for event in events:
    print(json.dumps(event, indent=2))
"
```

## Clearing Logs

To start fresh:
```bash
python -c "
from communication_channel import CommunicationChannel
channel = CommunicationChannel()
channel.clear_logs()
print('Logs cleared')
"
```

Or manually:
```bash
rm -f shared_logs/*.jsonl
```

## Troubleshooting

### Scapy Permission Issues
If you get permission errors with the network sensor:
- Linux/Mac: Run with `sudo`
- Windows: Run terminal as Administrator

### No Packets Captured
- Check if you specified the correct network interface
- Try without specifying interface (captures on all)
- Verify network traffic is actually flowing

### Import Errors
Make sure you are running from the project root directory:
```bash
cd /path/to/assignment4
python host_sensor/host_sensor.py
```

## Next Steps

After testing Phase 1 and 2:
1. Implement Correlation Engine (Phase 3)
2. Implement Alert Manager (Phase 3)
3. Create Attack Simulator (Phase 4)
4. Run comprehensive tests and collect metrics

## File Structure

```
assignment4/
├── event_schema.py              # Event schema definition
├── communication_channel.py     # IPC mechanism
├── requirements.txt             # Dependencies
├── IMPLEMENTATION.md            # Detailed documentation
├── QUICKSTART.md               # This file
├── network_sensor/
│   ├── __init__.py
│   └── network_sensor.py       # Network monitoring
├── host_sensor/
│   ├── __init__.py
│   └── host_sensor.py          # Host monitoring
├── correlation_engine/         # Phase 3
├── alert_manager/              # Phase 3
├── attack_simulator/           # Phase 4
└── shared_logs/                # IPC logs
    ├── events.jsonl            # All events
    └── alerts.jsonl            # Correlated alerts
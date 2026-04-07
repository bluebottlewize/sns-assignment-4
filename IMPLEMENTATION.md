# IDS System Implementation - Phase 1 and 2

## Overview
This document describes the implementation of Phase 1 and Phase 2 of the Intrusion Detection System as specified in Lab 4.

## Phase 1: Architecture and Event Schema

### 1. JSON Event Schema
**File:** `event_schema.py`

Implemented a unified event format with the following structure:
```json
{
  "timestamp": "ISO 8601 UTC timestamp",
  "source_type": "Network or Host",
  "event_id": "Unique event identifier",
  "severity_score": "0-100 numeric score",
  "severity_level": "Low, Medium, High, or Critical",
  "metadata": {
    "source-specific fields"
  },
  "description": "Human-readable description"
}
```

**Key Features:**
- `EventSchema` class for creating and validating events
- `NetworkEventMetadata` helper for network events (IPs, ports, protocol)
- `HostEventMetadata` helper for host events (username, event type, process)
- Automatic severity level mapping from numeric scores
- Validation to ensure schema compliance

### 2. Modular Directory Structure
Created five core modules:
```
assignment4/
├── network_sensor/          # Network traffic monitoring
│   ├── __init__.py
│   └── network_sensor.py
├── host_sensor/             # Host event monitoring
│   ├── __init__.py
│   └── host_sensor.py
├── correlation_engine/      # Event correlation (Phase 3)
├── alert_manager/           # Alert generation (Phase 3)
├── attack_simulator/        # Attack simulation (Phase 4)
└── shared_logs/            # IPC communication directory
```

### 3. Communication Channel
**File:** `communication_channel.py`

Implemented IPC using shared JSON log files:
- **Events Log:** `shared_logs/events.jsonl` - All sensor events
- **Alerts Log:** `shared_logs/alerts.jsonl` - Correlated alerts
- **Format:** JSONL (one JSON object per line)
- **Thread-safe:** Uses locks for concurrent access
- **Features:**
  - Write events and alerts
  - Read events with filters (timestamp, source type, limit)
  - Read recent events within time window
  - Event and alert counting

## Phase 2: Sensor Implementation

### 1. Network Sensor
**File:** `network_sensor/network_sensor.py`

**Flow Extraction:**
- Uses Scapy to capture packets
- Groups packets into flows by (Src IP, Dst IP, Protocol)
- Tracks packet counts, SYN counts, and unique ports per flow
- 10-second sliding window for flow aggregation

**Rule-Based Detection (6 Rules):**

1. **Port Scan Detection** (Severity: 75)
   - Triggers when source accesses 10+ unique ports on destination
   - Event ID: `PORT_SCAN_DETECTED`

2. **SYN Flood Detection** (Severity: 80)
   - Triggers on 50+ SYN packets without ACK in window
   - Event ID: `SYN_FLOOD_DETECTED`

3. **Restricted Port Access** (Severity: 70)
   - Detects access to sensitive ports (22, 23, 3389, 445, etc.)
   - Event ID: `RESTRICTED_PORT_ACCESS`

4. **High Packet Rate** (Severity: 65)
   - Triggers on 100+ packets per flow in window
   - Event ID: `HIGH_PACKET_RATE`

5. **ICMP Flood Detection** (Severity: 70)
   - Detects 50+ ICMP packets in window
   - Event ID: `ICMP_FLOOD_DETECTED`

6. **Fragmented Packet Detection** (Severity: 55)
   - Detects suspicious IP fragmentation
   - Event ID: `FRAGMENTED_PACKET`

**Key Classes:**
- `FlowTracker`: Manages network flow state
- `NetworkSensor`: Main sensor with packet processing and detection

### 2. Host Sensor
**File:** `host_sensor/host_sensor.py`

**Synthetic Log Generation:**
- `HostEventGenerator` class creates realistic host events
- Event types: FAILED_LOGIN, SUCCESSFUL_LOGIN, SUDO_EXECUTION, FILE_ACCESS, PROCESS_START, NETWORK_CONNECTION
- Randomized usernames and source IPs for variety

**Statistical Anomaly Detection:**
Implemented z-score formula as specified:
```
z_f = (f_t - mu_f) / (sigma_f + epsilon)
```

Where:
- `f_t` = current frequency/value
- `mu_f` = mean of historical samples
- `sigma_f` = standard deviation
- `epsilon` = 0.001 (prevents division by zero)

**Key Classes:**
- `StatisticalAnomalyDetector`: Implements z-score calculation
  - Maintains sliding window of 100 samples per metric
  - Threshold: z-score > 3.0 indicates anomaly
  - Thread-safe sample tracking

- `HostEventGenerator`: Creates synthetic events
  - 6 event types with realistic metadata
  - Configurable usernames and source IPs

- `HostSensor`: Main sensor with detection rules

**Rule-Based Detection (6 Rules):**

1. **Brute Force Detection** (Severity: 85)
   - Triggers on 5+ failed logins in 60 seconds
   - Event ID: `BRUTE_FORCE_ATTACK`

2. **Sudo Abuse Detection** (Severity: 75)
   - Triggers on 10+ sudo commands in 60 seconds
   - Event ID: `SUDO_ABUSE`

3. **Statistical Anomaly** (Severity: varies)
   - Uses z-score to detect deviations in event rates
   - Threshold: |z-score| > 3.0

4. **Privileged User Activity** (Severity: 60)
   - Monitors root and admin user actions
   - Event ID: `PRIVILEGED_USER_ACTIVITY`

5. **Off-Hours Activity** (Severity: 55)
   - Detects activity between 10 PM and 6 AM
   - Event ID: `OFF_HOURS_ACTIVITY`

6. **Rapid Event Rate** (Severity: varies)
   - Uses z-score on per-user event rates
   - Detects abnormal activity bursts

## Technical Implementation Details

### Thread Safety
- All shared data structures use threading locks
- Communication channel uses file locks for concurrent access
- Flow tracker and user event tracking are thread-safe

### Time Windows
- Network flows: 10-second window
- Host events: 60-second window for pattern detection
- Statistical anomaly: 100-sample sliding window

### Event Flow
1. Sensors detect events using rule-based logic
2. Events are written to `shared_logs/events.jsonl`
3. Each event includes timestamp, source, severity, and metadata
4. Events are available for correlation engine (Phase 3)

## Usage Examples

### Network Sensor
```python
from network_sensor import NetworkSensor

sensor = NetworkSensor()
sensor.start()  # Starts packet capture
```

### Host Sensor
```python
from host_sensor import HostSensor

sensor = HostSensor()

# Generate synthetic events
sensor.generate_synthetic_events(count=20, delay=0.1)

# Simulate brute force attack
sensor.simulate_brute_force(username="admin", count=10)
```

### Communication Channel
```python
from communication_channel import CommunicationChannel

channel = CommunicationChannel()

# Read recent events
recent = channel.read_recent_events(seconds=60)

# Read events by source
network_events = channel.read_events(source_type="Network")
```

## Dependencies
- Python 3.7+
- Scapy 2.5.0+ (for network packet capture)

Install with:
```bash
pip install -r requirements.txt
```

## Testing
Each module includes a main block for standalone testing:
```bash
# Test event schema
python event_schema.py

# Test communication channel
python communication_channel.py

# Test network sensor (requires root/admin)
sudo python network_sensor/network_sensor.py

# Test host sensor
python host_sensor/host_sensor.py
```

## Next Steps (Phase 3)
- Implement Correlation Engine with sliding time window
- Implement severity escalation rules (High to Critical)
- Add deduplication with cooldown timers
- Implement Alert Manager

## Compliance Checklist
- [x] No Snort/Suricata used
- [x] At least 6 rule-based detectors per sensor (12 total)
- [x] JSON schema is consistent across all events
- [x] Modular architecture with clear separation
- [x] IPC mechanism implemented (shared JSON logs)
- [x] Statistical anomaly detection with z-score formula
- [x] Synthetic event generation for testing
# CYBERSPEC WATCHDOG

**macOS Personal EDR-Style Defensive Agent**

A production-grade endpoint detection and response system written in modern C++20, designed for macOS. WATCHDOG performs continuous behavioral monitoring with a strict **DETECT → CORRELATE → SCORE → NOTIFY** philosophy — no auto-killing, no blocking, pure visibility.

```
╔═══════════════════════════════════════════════════════════╗
║     CYBERSPEC WATCHDOG - Defender Mode                    ║
║                                                           ║
║     ┌──────────┐  ┌───────────┐  ┌──────────┐             ║
║     │  DETECT  │→ │ CORRELATE │→ │  SCORE   │→ NOTIFY     ║
║     └──────────┘  └───────────┘  └──────────┘             ║
╚═══════════════════════════════════════════════════════════╝
```

## Features

### 7 Detection Modules

| Module | Description |
|--------|-------------|
| **Process Watcher** | Tracks all process executions, first-seen times, parent chains, write-chmod-exec patterns |
| **Filesystem Watcher** | FSEvents-based monitoring for sensitive paths, detects binary replacement |
| **Persistence Watcher** | Monitors LaunchAgents/LaunchDaemons, detects new/modified/removed persistence |
| **Network Watcher** | Connection monitoring, beacon pattern detection, process network profiling |
| **Privilege Watcher** | Sudo/su monitoring, privilege escalation detection, SUID binary tracking |
| **Baseline Watcher** | Merkle-tree based system baseline, drift detection |
| **Anti-Tamper Watcher** | Self-protection, binary integrity verification, library injection detection |

### Signal-Based Architecture

All modules emit **Signals** — typed events that flow through:
1. **SignalBus** — Pub/sub distribution
2. **Timeline** — SQLite persistence with first-seen tracking
3. **Risk Engine** — Correlation rules produce risk scores
4. **Notification** — macOS notifications for high-severity events

### Correlation Rules

Built-in attack pattern detection:
- `write_chmod_exec` — Classic dropper behavior
- `exec_then_persist` — Execution followed by persistence installation
- `full_attack_chain` — Multi-stage attack correlation
- `rapid_process_spawn` — Fork bomb / process flood detection
- `beacon_behavior` — C2 callback patterns
- `privilege_after_exec` — Post-exploitation privilege escalation
- And more...

## Requirements

- macOS 12.0 (Monterey) or later
- CMake 3.20+
- Clang with C++20 support
- SQLite3 (included with macOS)
- Root privileges for full functionality

## Building

```bash
# Clone or download the project
cd watchdog

# Create build directory
mkdir build && cd build

# Configure
cmake .. -DCMAKE_BUILD_TYPE=Release

# Build
make -j$(sysctl -n hw.ncpu)
```

## Installation

```bash
# Run the install script (as root)
sudo ./install.sh
```

This will:
- Install `watchdogd` (daemon) and `watchdog` (CLI) to `/usr/local/bin`
- Create configuration at `/Library/Application Support/Watchdog/`
- Set up launchd service for automatic startup
- Start the watchdog daemon

## Usage

### CLI Commands

```bash
# Check daemon status
watchdog status

# View recent alerts
watchdog alerts
watchdog alerts 50    # Last 50 alerts

# View event timeline
watchdog timeline
watchdog timeline 100  # Last 100 events

# Stop the daemon
sudo watchdog stop

# Show help
watchdog help
```

### Running in Foreground (Debug)

```bash
# Run daemon in foreground with output
sudo watchdogd -f
```

### Configuration

Edit `/Library/Application Support/Watchdog/watchdog.conf`:

```ini
# Module enable/disable
proc.enabled = true
fs.enabled = true
persist.enabled = true
net.enabled = true
priv.enabled = true
baseline.enabled = true
antitamper.enabled = true

# Process Watcher
proc.poll_interval_ms = 1000
proc.track_first_seen = true
proc.detect_write_chmod_exec = true

# Network Watcher
net.beacon_detection_enabled = true
net.beacon_min_intervals = 5

# Risk Engine thresholds
risk.medium_threshold = 30
risk.high_threshold = 50
risk.critical_threshold = 80

# Notifications
notify.enabled = true
notify.min_severity = 2  # 0=info, 1=low, 2=medium, 3=high, 4=critical
```

Reload configuration:
```bash
sudo kill -HUP $(cat /var/lib/watchdog/watchdogd.pid)
```

## Architecture

### Directory Structure

```
watchdog/
├── include/watchdog/
│   ├── types.hpp          # Core type definitions
│   ├── signal.hpp         # Signal framework
│   ├── timeline.hpp       # SQLite timeline storage
│   ├── risk_engine.hpp    # Correlation engine
│   ├── config.hpp         # Configuration management
│   ├── ipc.hpp            # Daemon-CLI IPC
│   ├── module_base.hpp    # Module base class
│   ├── notification.hpp   # macOS notifications
│   ├── utils.hpp          # Utility functions
│   └── modules/           # Module headers
├── src/
│   ├── core/              # Core implementations
│   ├── modules/           # Module implementations
│   ├── daemon/            # Daemon entry point
│   └── cli/               # CLI frontend
├── CMakeLists.txt
├── install.sh
├── uninstall.sh
└── com.cyberspec.watchdog.plist
```

### Data Flow

```
┌─────────────────────────────────────────────────────────────┐
│                         MODULES                              │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐       │
│  │ Process  │ │Filesystem│ │Persistence│ │ Network  │ ...   │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘       │
│       │            │            │            │              │
│       └────────────┴─────┬──────┴────────────┘              │
│                          ▼                                   │
│                    ┌───────────┐                            │
│                    │ SignalBus │ (pub/sub)                  │
│                    └─────┬─────┘                            │
│           ┌──────────────┼──────────────┐                   │
│           ▼              ▼              ▼                   │
│     ┌──────────┐  ┌───────────┐  ┌──────────────┐          │
│     │ Timeline │  │Risk Engine│  │ Notification │          │
│     │ (SQLite) │  │(Correlate)│  │   (macOS)    │          │
│     └──────────┘  └─────┬─────┘  └──────────────┘          │
│                         ▼                                   │
│                    ┌─────────┐                              │
│                    │ Alerts  │                              │
│                    └─────────┘                              │
└─────────────────────────────────────────────────────────────┘
```

### Signal Types

```cpp
enum class SignalType : uint32_t {
    // Process signals (100-199)
    ProcessExec = 100,
    ProcessFirstSeen,
    ProcessSuspicious,
    WriteChmodExec,
    ExecFromWritableLocation,
    
    // Filesystem signals (200-299)
    FileCreated = 200,
    FileModified,
    BinaryReplacement,
    
    // Persistence signals (300-399)
    PersistenceAdded = 300,
    PersistenceModified,
    PersistenceRemoved,
    PersistenceReappeared,
    
    // Network signals (400-499)
    ConnectionEstablished = 400,
    ConnectionToNewIP,
    BeaconLikeBehavior,
    
    // ... and more
};
```

## Uninstallation

```bash
sudo ./uninstall.sh
```

This will:
- Stop and remove the launchd service
- Remove binaries from `/usr/local/bin`
- Optionally remove configuration, state data, and logs

## Permissions

For full functionality, the daemon needs:

1. **Full Disk Access** — For filesystem monitoring of protected locations
2. **Root privileges** — For process enumeration and network monitoring

To grant Full Disk Access:
1. Open System Preferences → Security & Privacy → Privacy
2. Select "Full Disk Access" in the sidebar
3. Add `/usr/local/bin/watchdogd`

## License

MIT License - See LICENSE file for details.

## Acknowledgments

- Built with macOS frameworks: Security, CoreFoundation, CoreServices, IOKit
- Uses FSEvents API for efficient filesystem monitoring
- SQLite for reliable timeline storage
- CommonCrypto for SHA-256 hashing

---

**CYBERSPEC WATCHDOG** — *Silent Guardian, Vigilant Protector*

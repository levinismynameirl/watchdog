# watchdog

Endpoint detection and response daemon for macOS, written in C++20. Monitors process execution, filesystem changes, persistence installs, network behavior, and privilege escalation. Emits scored alerts, doesn't block or kill anything -- pure visibility.

Requires root and Full Disk Access for full coverage.

## How it works

Seven modules run concurrently and emit typed signals onto a shared bus. A correlation engine matches signals against known attack patterns (dropper behavior, C2 beaconing, post-exploitation escalation chains, etc.) and assigns a risk score. High-severity events trigger macOS notifications. Everything gets written to a SQLite timeline.

```
modules → SignalBus → Timeline (SQLite)
                    → Risk Engine → Alerts
                    → Notifications
```

## Modules

| Module | What it watches |
|--------|----------------|
| Process | Executions, parent chains, write-chmod-exec patterns, first-seen tracking |
| Filesystem | FSEvents on sensitive paths, binary replacement |
| Persistence | LaunchAgents/Daemons, new/modified/removed entries |
| Network | Connections, beacon pattern detection, per-process profiling |
| Privilege | sudo/su usage, SUID binaries, escalation sequences |
| Baseline | Merkle-tree system snapshot, drift detection |
| Anti-tamper | Self-integrity check, library injection detection |

## Building

```bash
cd watchdog
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(sysctl -n hw.ncpu)
```

Requires CMake 3.20+, Clang with C++20 support, macOS 12+.

## Install

```bash
sudo ./install.sh
```

Installs `watchdogd` and `watchdog` to `/usr/local/bin`, sets up a launchd service, starts the daemon.

## Usage

```bash
watchdog status
watchdog alerts       # recent alerts
watchdog alerts 50    # last 50
watchdog timeline
sudo watchdog stop
```

Run in foreground for debug output:

```bash
sudo watchdogd -f
```

## Configuration

`/Library/Application Support/Watchdog/watchdog.conf`

```ini
proc.enabled = true
fs.enabled = true
persist.enabled = true
net.enabled = true
priv.enabled = true
baseline.enabled = true
antitamper.enabled = true

proc.poll_interval_ms = 1000
net.beacon_min_intervals = 5

risk.medium_threshold = 30
risk.high_threshold = 50
risk.critical_threshold = 80

notify.min_severity = 2  # 0=info 1=low 2=medium 3=high 4=critical
```

Reload without restart:
```bash
sudo kill -HUP $(cat /var/lib/watchdog/watchdogd.pid)
```

## Permissions

Full Disk Access is required for filesystem monitoring of protected paths. Add `/usr/local/bin/watchdogd` under System Settings > Privacy & Security > Full Disk Access.

## Uninstall

```bash
sudo ./uninstall.sh
```

## License

MIT

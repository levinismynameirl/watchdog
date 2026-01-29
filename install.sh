#!/bin/bash
#
# CYBERSPEC WATCHDOG - Installation Script
# Run with: sudo ./install.sh
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/Library/Application Support/Watchdog"
STATE_DIR="/var/lib/watchdog"
LOG_DIR="/var/log/watchdog"
LAUNCHD_PLIST="/Library/LaunchDaemons/com.cyberspec.watchdog.plist"

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║     CYBERSPEC WATCHDOG - Installation                     ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: This script must be run as root (sudo)${NC}"
    exit 1
fi

# Check if binaries exist
if [ ! -f "build/watchdogd" ] || [ ! -f "build/watchdog" ]; then
    echo -e "${YELLOW}Binaries not found. Building...${NC}"
    
    # Create build directory
    mkdir -p build
    cd build
    
    # Configure and build
    cmake .. -DCMAKE_BUILD_TYPE=Release
    make -j$(sysctl -n hw.ncpu)
    
    cd ..
fi

echo -e "${GREEN}Installing CYBERSPEC WATCHDOG...${NC}"

# Create directories
echo "Creating directories..."
mkdir -p "$CONFIG_DIR"
mkdir -p "$STATE_DIR"
mkdir -p "$LOG_DIR"

# Set permissions
chmod 755 "$CONFIG_DIR"
chmod 700 "$STATE_DIR"
chmod 755 "$LOG_DIR"

# Install binaries
echo "Installing binaries..."
cp build/watchdogd "$INSTALL_DIR/"
cp build/watchdog "$INSTALL_DIR/"
chmod 755 "$INSTALL_DIR/watchdogd"
chmod 755 "$INSTALL_DIR/watchdog"

# Install configuration file
if [ ! -f "$CONFIG_DIR/watchdog.conf" ]; then
    echo "Installing default configuration..."
    cat > "$CONFIG_DIR/watchdog.conf" << 'EOF'
# CYBERSPEC WATCHDOG Configuration
# Edit this file to customize behavior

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

# Filesystem Watcher
fs.poll_interval_ms = 500
fs.detect_binary_replacement = true

# Persistence Watcher
persist.poll_interval_ms = 5000

# Network Watcher
net.poll_interval_ms = 2000
net.beacon_detection_enabled = true
net.beacon_min_intervals = 5

# Privilege Watcher
priv.poll_interval_ms = 5000

# Baseline Watcher
baseline.poll_interval_ms = 60000

# Anti-Tamper Watcher
antitamper.poll_interval_ms = 10000

# Risk Engine
risk.medium_threshold = 30
risk.high_threshold = 50
risk.critical_threshold = 80

# Notifications
notify.enabled = true
notify.min_severity = 2

# Logging
log.level = info
log.file = /var/log/watchdog/watchdog.log
EOF
    chmod 644 "$CONFIG_DIR/watchdog.conf"
else
    echo "Configuration file already exists, skipping..."
fi

# Install launchd plist
echo "Installing launchd service..."
cat > "$LAUNCHD_PLIST" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.cyberspec.watchdog</string>
    
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/watchdogd</string>
        <string>-f</string>
    </array>
    
    <key>RunAtLoad</key>
    <true/>
    
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    
    <key>WorkingDirectory</key>
    <string>/var/lib/watchdog</string>
    
    <key>StandardOutPath</key>
    <string>/var/log/watchdog/watchdog.log</string>
    
    <key>StandardErrorPath</key>
    <string>/var/log/watchdog/watchdog.err</string>
    
    <key>ProcessType</key>
    <string>Background</string>
    
    <key>Nice</key>
    <integer>-5</integer>
    
    <key>ThrottleInterval</key>
    <integer>10</integer>
    
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>4096</integer>
    </dict>
    
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>4096</integer>
    </dict>
</dict>
</plist>
EOF
chmod 644 "$LAUNCHD_PLIST"

# Unload if already running
launchctl unload "$LAUNCHD_PLIST" 2>/dev/null || true

# Load the service
echo "Starting watchdog service..."
launchctl load "$LAUNCHD_PLIST"

# Verify service is running
sleep 2
if launchctl list | grep -q "com.cyberspec.watchdog"; then
    echo -e "${GREEN}"
    echo "╔═══════════════════════════════════════════════════════════╗"
    echo "║     Installation Complete!                                ║"
    echo "╠═══════════════════════════════════════════════════════════╣"
    echo "║                                                           ║"
    echo "║  Daemon:  watchdogd is running                            ║"
    echo "║  CLI:     Use 'watchdog' command                          ║"
    echo "║  Config:  /Library/Application Support/Watchdog/          ║"
    echo "║  Logs:    /var/log/watchdog/                              ║"
    echo "║                                                           ║"
    echo "║  Quick commands:                                          ║"
    echo "║    watchdog status    - Check daemon status               ║"
    echo "║    watchdog alerts    - View recent alerts                ║"
    echo "║    watchdog timeline  - View event timeline               ║"
    echo "║    watchdog help      - Show all commands                 ║"
    echo "║                                                           ║"
    echo "╚═══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
else
    echo -e "${RED}Warning: Service may not have started correctly${NC}"
    echo "Check logs: cat /var/log/watchdog/watchdog.err"
fi

#!/bin/bash
#
# CYBERSPEC WATCHDOG - Uninstallation Script
# Run with: sudo ./uninstall.sh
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
echo "║     CYBERSPEC WATCHDOG - Uninstallation                   ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: This script must be run as root (sudo)${NC}"
    exit 1
fi

# Confirm
echo -e "${YELLOW}This will remove CYBERSPEC WATCHDOG from your system.${NC}"
read -p "Continue? [y/N] " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted."
    exit 0
fi

echo -e "${GREEN}Uninstalling CYBERSPEC WATCHDOG...${NC}"

# Stop and unload service
if [ -f "$LAUNCHD_PLIST" ]; then
    echo "Stopping watchdog service..."
    launchctl unload "$LAUNCHD_PLIST" 2>/dev/null || true
    rm -f "$LAUNCHD_PLIST"
fi

# Remove binaries
echo "Removing binaries..."
rm -f "$INSTALL_DIR/watchdogd"
rm -f "$INSTALL_DIR/watchdog"

# Ask about configuration and data
read -p "Remove configuration files? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -rf "$CONFIG_DIR"
    echo "Configuration removed."
fi

read -p "Remove state data (timeline, baseline)? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -rf "$STATE_DIR"
    echo "State data removed."
fi

read -p "Remove log files? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -rf "$LOG_DIR"
    echo "Logs removed."
fi

echo -e "${GREEN}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║     Uninstallation Complete!                              ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

echo "CYBERSPEC WATCHDOG has been removed from your system."

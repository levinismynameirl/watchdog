#!/bin/bash
#
# CYBERSPEC WATCHDOG - Build Script
# Requires: CMake 3.20+, Xcode Command Line Tools
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║     CYBERSPEC WATCHDOG - Build Script                     ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check for cmake
if ! command -v cmake &> /dev/null; then
    echo -e "${RED}Error: cmake not found${NC}"
    echo "Install with: brew install cmake"
    exit 1
fi

# Check for Xcode Command Line Tools
if ! xcode-select -p &> /dev/null; then
    echo -e "${RED}Error: Xcode Command Line Tools not found${NC}"
    echo "Install with: xcode-select --install"
    exit 1
fi

# Parse arguments
BUILD_TYPE="Release"
CLEAN=false

for arg in "$@"; do
    case $arg in
        --debug)
            BUILD_TYPE="Debug"
            ;;
        --clean)
            CLEAN=true
            ;;
        *)
            ;;
    esac
done

# Get script directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

# Clean if requested
if [ "$CLEAN" = true ]; then
    echo -e "${YELLOW}Cleaning build directory...${NC}"
    rm -rf build
fi

# Create build directory
mkdir -p build
cd build

# Configure
echo -e "${GREEN}Configuring with CMake...${NC}"
cmake .. -DCMAKE_BUILD_TYPE=$BUILD_TYPE

# Build
echo -e "${GREEN}Building...${NC}"
make -j$(sysctl -n hw.ncpu)

# Report success
echo -e "${GREEN}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║     Build Complete!                                       ║"
echo "╠═══════════════════════════════════════════════════════════╣"
echo "║                                                           ║"
echo "║  Binaries:                                                ║"
echo "║    build/watchdogd  - Daemon                              ║"
echo "║    build/watchdog   - CLI                                 ║"
echo "║                                                           ║"
echo "║  To install:                                              ║"
echo "║    sudo ./install.sh                                      ║"
echo "║                                                           ║"
echo "║  To run in foreground (debug):                            ║"
echo "║    sudo ./build/watchdogd -f                              ║"
echo "║                                                           ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

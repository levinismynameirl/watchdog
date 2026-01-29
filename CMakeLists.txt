cmake_minimum_required(VERSION 3.20)
project(cyberspec_watchdog VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Compiler flags
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic -Werror=return-type")
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG")

# macOS specific
if(APPLE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS version")
    find_library(SECURITY_FRAMEWORK Security REQUIRED)
    find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
    find_library(CORESERVICES_FRAMEWORK CoreServices REQUIRED)
    find_library(SYSTEMCONFIGURATION_FRAMEWORK SystemConfiguration REQUIRED)
    find_library(IOKIT_FRAMEWORK IOKit REQUIRED)
    find_library(FOUNDATION_FRAMEWORK Foundation REQUIRED)
    find_library(USERNOTIFICATIONS_FRAMEWORK UserNotifications REQUIRED)
endif()

# Find dependencies
find_package(Threads REQUIRED)

# Find SQLite3
find_library(SQLITE3_LIBRARY sqlite3 REQUIRED)

# CommonCrypto is part of macOS SDK
include_directories(/usr/include)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
)

# Source files - Core library
set(WATCHDOG_CORE_SOURCES
    src/core/signal.cpp
    src/core/timeline.cpp
    src/core/risk_engine.cpp
    src/core/config.cpp
    src/core/ipc_server.cpp
    src/core/ipc_client.cpp
    src/core/notification.cpp
    src/core/hash_utils.cpp
    src/core/utils.cpp
    src/core/plist_parser.cpp
    src/core/process_utils.cpp
)

# Source files - Modules
set(WATCHDOG_MODULE_SOURCES
    src/modules/module_base.cpp
    src/modules/process_watcher.cpp
    src/modules/filesystem_watcher.cpp
    src/modules/persistence_watcher.cpp
    src/modules/network_watcher.cpp
    src/modules/privilege_watcher.cpp
    src/modules/baseline_watcher.cpp
    src/modules/antitamper_watcher.cpp
)

# Core library (shared between daemon and CLI)
add_library(watchdog_core STATIC
    ${WATCHDOG_CORE_SOURCES}
    ${WATCHDOG_MODULE_SOURCES}
)

target_link_libraries(watchdog_core
    ${SECURITY_FRAMEWORK}
    ${COREFOUNDATION_FRAMEWORK}
    ${CORESERVICES_FRAMEWORK}
    ${SYSTEMCONFIGURATION_FRAMEWORK}
    ${IOKIT_FRAMEWORK}
    ${FOUNDATION_FRAMEWORK}
    ${SQLITE3_LIBRARY}
    Threads::Threads
)

# Daemon executable
add_executable(watchdogd
    src/daemon/main.cpp
)

target_link_libraries(watchdogd
    watchdog_core
    ${USERNOTIFICATIONS_FRAMEWORK}
)

# CLI executable
add_executable(watchdog
    src/cli/main.cpp
)

target_link_libraries(watchdog
    watchdog_core
)

# Install targets
install(TARGETS watchdogd DESTINATION /usr/local/bin)
install(TARGETS watchdog DESTINATION /usr/local/bin)
install(DIRECTORY DESTINATION /var/lib/watchdog)
install(DIRECTORY DESTINATION /var/log/watchdog)
install(DIRECTORY DESTINATION /etc/watchdog)

# Create config directory
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/config)

/**
 * CYBERSPEC WATCHDOG - Daemon Entry Point
 */

#include "watchdog/types.hpp"
#include "watchdog/config.hpp"
#include "watchdog/timeline.hpp"
#include "watchdog/risk_engine.hpp"
#include "watchdog/notification.hpp"
#include "watchdog/ipc.hpp"
#include "watchdog/signal.hpp"
#include "watchdog/utils.hpp"

#include "watchdog/modules/process_watcher.hpp"
#include "watchdog/modules/filesystem_watcher.hpp"
#include "watchdog/modules/persistence_watcher.hpp"
#include "watchdog/modules/network_watcher.hpp"
#include "watchdog/modules/privilege_watcher.hpp"
#include "watchdog/modules/baseline_watcher.hpp"
#include "watchdog/modules/antitamper_watcher.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <csignal>
#include <unistd.h>
#include <sys/stat.h>
#include <thread>

namespace {

volatile sig_atomic_t g_shutdown_requested = 0;
volatile sig_atomic_t g_reload_requested = 0;

void signal_handler(int sig) {
    if (sig == SIGTERM || sig == SIGINT) {
        g_shutdown_requested = 1;
    } else if (sig == SIGHUP) {
        g_reload_requested = 1;
    }
}

void daemonize() {
    // Fork and exit parent
    pid_t pid = fork();
    if (pid < 0) {
        std::cerr << "Failed to fork" << std::endl;
        exit(1);
    }
    if (pid > 0) {
        // Parent exits
        exit(0);
    }
    
    // Create new session
    if (setsid() < 0) {
        std::cerr << "Failed to create session" << std::endl;
        exit(1);
    }
    
    // Fork again to prevent terminal acquisition
    pid = fork();
    if (pid < 0) {
        exit(1);
    }
    if (pid > 0) {
        exit(0);
    }
    
    // Change working directory
    chdir("/");
    
    // Set file permissions
    umask(0);
    
    // Close standard file descriptors
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
}

void write_pid_file() {
    std::string pid_path = std::string(watchdog::paths::DATA_DIR) + "/watchdogd.pid";
    watchdog::utils::ensure_directory(watchdog::paths::DATA_DIR);
    
    std::ofstream file(pid_path);
    if (file.is_open()) {
        file << getpid() << std::endl;
    }
}

void remove_pid_file() {
    std::string pid_path = std::string(watchdog::paths::DATA_DIR) + "/watchdogd.pid";
    unlink(pid_path.c_str());
}

void print_banner() {
    std::cout << R"(
╔═══════════════════════════════════════════════════════════╗
║     _____ ___ _____ _____ ___  ___ ___ __                 ║
║    / __\ V / _ \ __| _ \/ __| _ \ __/ __|                 ║
║   | (__ |\| _ \ _||   /\__ \  _/ _| (__                   ║
║    \___||_|___/___|_|_\|___/_| |___\___|                  ║
║                                                           ║
║     W A T C H D O G   -   D E F E N D E R   M O D E       ║
║                                                           ║
║  DETECT → CORRELATE → SCORE → NOTIFY                      ║
╚═══════════════════════════════════════════════════════════╝
)" << std::endl;
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    bool run_foreground = false;
    
    // Parse arguments
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-f" || arg == "--foreground") {
            run_foreground = true;
        } else if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: watchdogd [options]" << std::endl;
            std::cout << "Options:" << std::endl;
            std::cout << "  -f, --foreground  Run in foreground (don't daemonize)" << std::endl;
            std::cout << "  -h, --help        Show this help message" << std::endl;
            return 0;
        }
    }
    
    if (run_foreground) {
        print_banner();
    }
    
    // Initialize configuration
    auto& cfg = watchdog::config();
    cfg.set_defaults();
    std::string config_path = std::string(watchdog::paths::CONFIG_FILE);
    cfg.load(config_path);
    
    // Daemonize if not in foreground mode
    if (!run_foreground) {
        daemonize();
    }
    
    // Set up signal handlers
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);
    signal(SIGPIPE, SIG_IGN);
    
    // Write PID file
    write_pid_file();
    
    // Initialize timeline
    watchdog::utils::ensure_directory(watchdog::paths::DATA_DIR);
    watchdog::Timeline timeline(watchdog::paths::TIMELINE_DB);
    
    // Initialize risk engine
    watchdog::RiskEngine risk_engine;
    
    // Initialize notification system
    auto& notifier = watchdog::Notification::instance();
    notifier.initialize();
    
    // Set up risk engine to send notifications on alerts
    risk_engine.set_alert_callback([&notifier, &timeline](const watchdog::Alert& alert) {
        // Store alert
        timeline.store_alert(alert);
        
        // Send notification
        notifier.send_alert(alert);
    });
    
    // Create modules
    std::vector<std::unique_ptr<watchdog::ModuleBase>> modules;
    
    // Process watcher
    if (cfg.get_bool("process.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::ProcessWatcher>());
    }
    
    // Filesystem watcher
    if (cfg.get_bool("filesystem.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::FilesystemWatcher>());
    }
    
    // Persistence watcher
    if (cfg.get_bool("persistence.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::PersistenceWatcher>());
    }
    
    // Network watcher
    if (cfg.get_bool("network.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::NetworkWatcher>());
    }
    
    // Privilege watcher
    if (cfg.get_bool("privilege.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::PrivilegeWatcher>());
    }
    
    // Baseline watcher
    if (cfg.get_bool("baseline.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::BaselineWatcher>());
    }
    
    // Anti-tamper watcher
    if (cfg.get_bool("antitamper.enabled", true)) {
        modules.push_back(std::make_unique<watchdog::AntiTamperWatcher>());
    }
    
    // Start all modules
    for (auto& module : modules) {
        if (!module->start()) {
            if (run_foreground) {
                std::cerr << "Failed to start module: " << module->name() << std::endl;
            }
        } else {
            if (run_foreground) {
                std::cout << "Started module: " << module->name() << std::endl;
            }
        }
    }
    
    // Start IPC server
    watchdog::ipc::Server ipc_server(watchdog::paths::IPC_SOCKET);
    
    // Set up IPC handler
    ipc_server.set_handler([&modules, &timeline, &risk_engine](const watchdog::ipc::Message& req) {
        watchdog::ipc::Message response;
        
        switch (req.type) {
            case watchdog::ipc::MessageType::GetStatus: {
                response.type = watchdog::ipc::MessageType::StatusResponse;
                
                std::ostringstream oss;
                oss << "STATUS\n";
                oss << "running=true\n";
                oss << "modules=" << modules.size() << "\n";
                
                for (const auto& module : modules) {
                    oss << "module." << module->name() << "=" 
                        << (module->is_running() ? "running" : "stopped") << "\n";
                }
                
                response.payload = oss.str();
                break;
            }
            
            case watchdog::ipc::MessageType::GetAlerts: {
                response.type = watchdog::ipc::MessageType::AlertsResponse;
                
                int limit = 100;
                if (!req.payload.empty()) {
                    try {
                        limit = std::stoi(req.payload);
                    } catch (...) {}
                }
                
                auto alerts = timeline.get_alerts(limit);
                
                std::ostringstream oss;
                oss << "ALERTS\n";
                oss << "count=" << alerts.size() << "\n";
                
                for (const auto& alert : alerts) {
                    oss << "---\n";
                    oss << "id=" << alert.id << "\n";
                    oss << "title=" << alert.title << "\n";
                    oss << "severity=" << static_cast<int>(alert.severity) << "\n";
                    oss << "timestamp=" << alert.timestamp << "\n";
                    oss << "risk_score=" << alert.risk_score << "\n";
                }
                
                response.payload = oss.str();
                break;
            }
            
            case watchdog::ipc::MessageType::GetTimeline: {
                response.type = watchdog::ipc::MessageType::TimelineResponse;
                
                watchdog::TimelineQuery query;
                query.limit = 100;
                
                auto signals = timeline.query(query);
                
                std::ostringstream oss;
                oss << "TIMELINE\n";
                oss << "count=" << signals.size() << "\n";
                
                for (const auto& sig : signals) {
                    oss << "---\n";
                    oss << "type=" << static_cast<int>(sig.type) << "\n";
                    oss << "severity=" << static_cast<int>(sig.severity) << "\n";
                    oss << "timestamp=" << sig.timestamp << "\n";
                    oss << "summary=" << sig.summary << "\n";
                }
                
                response.payload = oss.str();
                break;
            }
            
            case watchdog::ipc::MessageType::Ping: {
                response.type = watchdog::ipc::MessageType::Pong;
                response.payload = "pong";
                break;
            }
            
            default: {
                response.type = watchdog::ipc::MessageType::Error;
                response.payload = "Unknown message type";
                break;
            }
        }
        
        return response;
    });
    
    if (!ipc_server.start()) {
        if (run_foreground) {
            std::cerr << "Failed to start IPC server" << std::endl;
        }
    } else {
        if (run_foreground) {
            std::cout << "IPC server started on " << watchdog::paths::IPC_SOCKET << std::endl;
        }
    }
    
    // Emit startup signal
    watchdog::make_signal(watchdog::SignalType::DaemonStarted, watchdog::ModuleId::System)
        .severity(watchdog::Severity::Info)
        .summary("Watchdog daemon started")
        .details("PID: " + std::to_string(getpid()))
        .emit();
    
    if (run_foreground) {
        std::cout << "Watchdog daemon running. Press Ctrl+C to stop." << std::endl;
    }
    
    // Main loop
    while (!g_shutdown_requested) {
        // Handle reload request
        if (g_reload_requested) {
            g_reload_requested = 0;
            cfg.load(config_path);
            if (run_foreground) {
                std::cout << "Configuration reloaded" << std::endl;
            }
        }
        
        // Sleep for a bit
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    // Shutdown
    if (run_foreground) {
        std::cout << "Shutting down..." << std::endl;
    }
    
    // Emit shutdown signal
    watchdog::make_signal(watchdog::SignalType::DaemonStopping, watchdog::ModuleId::System)
        .severity(watchdog::Severity::Info)
        .summary("Watchdog daemon stopping")
        .emit();
    
    // Stop IPC server
    ipc_server.stop();
    
    // Stop all modules
    for (auto& module : modules) {
        module->stop();
        if (run_foreground) {
            std::cout << "Stopped module: " << module->name() << std::endl;
        }
    }
    
    // Remove PID file
    remove_pid_file();
    
    if (run_foreground) {
        std::cout << "Watchdog daemon stopped." << std::endl;
    }
    
    return 0;
}

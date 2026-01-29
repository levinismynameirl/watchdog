/**
 * CYBERSPEC WATCHDOG - Anti-Tamper Watcher Implementation
 */

#include "watchdog/modules/antitamper_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <unistd.h>

namespace watchdog {

// Static members
std::atomic<uint64_t> AntiTamperWatcher::signal_count_{0};
std::atomic<int> AntiTamperWatcher::last_signal_{0};

// Global instance for signal handler
static AntiTamperWatcher* g_instance = nullptr;

void AntiTamperWatcher::signal_handler(int sig) {
    signal_count_.fetch_add(1);
    last_signal_.store(sig);
}

AntiTamperWatcher::AntiTamperWatcher()
    : ModuleBase(ModuleId::AntiTamperWatcher, "antitamper") {
    
    check_interval_ = std::chrono::seconds{
        config().get_int("antitamper.check_interval_secs", 10)
    };
    
    g_instance = this;
}

AntiTamperWatcher::~AntiTamperWatcher() {
    if (g_instance == this) {
        g_instance = nullptr;
    }
}

bool AntiTamperWatcher::on_start() {
    // Capture initial state
    capture_initial_state();
    
    // Set up signal handlers
    setup_signal_handlers();
    
    return true;
}

void AntiTamperWatcher::on_stop() {
    // Restore default signal handlers
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
}

void AntiTamperWatcher::run_loop() {
    // Check binary integrity
    check_binary_integrity();
    
    // Check config integrity
    check_config_integrity();
    
    // Check process integrity
    check_process_integrity();
    
    // Check for kill attempts
    check_for_kill_attempts();
    
    sleep_for(check_interval_);
}

void AntiTamperWatcher::capture_initial_state() {
    std::lock_guard<std::mutex> lock(state_mutex_);
    
    binary_path_ = get_own_binary_path();
    config_path_ = paths::config_dir() + "/watchdog.conf";
    
    if (!binary_path_.empty() && utils::file_exists(binary_path_)) {
        initial_state_.binary_hash = utils::sha256_file(binary_path_);
        
        struct stat st;
        if (stat(binary_path_.c_str(), &st) == 0) {
            initial_state_.binary_size = st.st_size;
            initial_state_.binary_mtime = st.st_mtime;
        }
    }
    
    if (utils::file_exists(config_path_)) {
        initial_state_.config_hash = utils::sha256_file(config_path_);
        
        struct stat st;
        if (stat(config_path_.c_str(), &st) == 0) {
            initial_state_.config_size = st.st_size;
            initial_state_.config_mtime = st.st_mtime;
        }
    }
    
    initial_state_.our_pid = getpid();
    initial_state_.our_ppid = getppid();
}

SelfState AntiTamperWatcher::capture_current_state() {
    SelfState state;
    
    if (!binary_path_.empty() && utils::file_exists(binary_path_)) {
        state.binary_hash = utils::sha256_file(binary_path_);
        
        struct stat st;
        if (stat(binary_path_.c_str(), &st) == 0) {
            state.binary_size = st.st_size;
            state.binary_mtime = st.st_mtime;
        }
    }
    
    if (utils::file_exists(config_path_)) {
        state.config_hash = utils::sha256_file(config_path_);
        
        struct stat st;
        if (stat(config_path_.c_str(), &st) == 0) {
            state.config_size = st.st_size;
            state.config_mtime = st.st_mtime;
        }
    }
    
    state.our_pid = getpid();
    state.our_ppid = getppid();
    
    return state;
}

void AntiTamperWatcher::check_binary_integrity() {
    std::lock_guard<std::mutex> lock(state_mutex_);
    
    if (binary_path_.empty()) return;
    
    if (!utils::file_exists(binary_path_)) {
        make_signal(SignalType::WatchdogTamperAttempt, Severity::Critical)
            .summary("Watchdog binary deleted")
            .details("Binary path: " + binary_path_)
            .confidence(1.0)
            .emit();
        return;
    }
    
    std::string current_hash = utils::sha256_file(binary_path_);
    if (current_hash != initial_state_.binary_hash) {
        make_signal(SignalType::WatchdogTamperAttempt, Severity::Critical)
            .summary("Watchdog binary modified")
            .details("Hash changed from " + initial_state_.binary_hash.substr(0, 16) + 
                    "... to " + current_hash.substr(0, 16) + "...")
            .confidence(1.0)
            .emit();
    }
}

void AntiTamperWatcher::check_config_integrity() {
    std::lock_guard<std::mutex> lock(state_mutex_);
    
    if (config_path_.empty() || !utils::file_exists(config_path_)) {
        return;
    }
    
    std::string current_hash = utils::sha256_file(config_path_);
    if (!initial_state_.config_hash.empty() && 
        current_hash != initial_state_.config_hash) {
        make_signal(SignalType::ConfigTamperAttempt, Severity::High)
            .summary("Watchdog config modified")
            .details("Config file: " + config_path_)
            .emit();
        
        // Update the hash so we don't keep alerting
        initial_state_.config_hash = current_hash;
    }
}

void AntiTamperWatcher::check_process_integrity() {
    // Check if our parent process changed (re-parenting attack)
    ProcessId current_ppid = getppid();
    if (current_ppid != initial_state_.our_ppid && initial_state_.our_ppid != 1) {
        // Re-parented to init (1) is normal when parent dies
        if (current_ppid != 1) {
            make_signal(SignalType::WatchdogTamperAttempt, Severity::High)
                .summary("Watchdog process re-parented")
                .details("Parent changed from " + std::to_string(initial_state_.our_ppid) +
                        " to " + std::to_string(current_ppid))
                .emit();
        }
        initial_state_.our_ppid = current_ppid;
    }
}

void AntiTamperWatcher::check_for_kill_attempts() {
    uint64_t count = signal_count_.load();
    int last = last_signal_.load();
    
    static uint64_t last_reported_count = 0;
    
    if (count > last_reported_count) {
        std::string sig_name;
        switch (last) {
            case SIGTERM: sig_name = "SIGTERM"; break;
            case SIGINT: sig_name = "SIGINT"; break;
            case SIGHUP: sig_name = "SIGHUP"; break;
            default: sig_name = "signal " + std::to_string(last);
        }
        
        make_signal(SignalType::KillAttempt, Severity::High)
            .summary("Kill signal received: " + sig_name)
            .details("Total signals received: " + std::to_string(count))
            .emit();
        
        last_reported_count = count;
    }
}

std::string AntiTamperWatcher::get_own_binary_path() {
    char path[PATH_MAX];
    uint32_t size = sizeof(path);
    
    if (_NSGetExecutablePath(path, &size) == 0) {
        return utils::realpath(path);
    }
    
    return "";
}

void AntiTamperWatcher::setup_signal_handlers() {
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);
}

SelfState AntiTamperWatcher::get_self_state() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return initial_state_;
}

bool AntiTamperWatcher::is_binary_tampered() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    
    if (binary_path_.empty() || !utils::file_exists(binary_path_)) {
        return true;
    }
    
    std::string current_hash = utils::sha256_file(binary_path_);
    return current_hash != initial_state_.binary_hash;
}

bool AntiTamperWatcher::is_config_tampered() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    
    if (config_path_.empty() || !utils::file_exists(config_path_)) {
        return false;
    }
    
    std::string current_hash = utils::sha256_file(config_path_);
    return current_hash != initial_state_.config_hash;
}

std::string AntiTamperWatcher::get_binary_path() const {
    return binary_path_;
}

std::string AntiTamperWatcher::get_config_path() const {
    return config_path_;
}

} // namespace watchdog

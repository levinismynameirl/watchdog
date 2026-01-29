/**
 * CYBERSPEC WATCHDOG - Privilege Watcher Implementation
 */

#include "watchdog/modules/privilege_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <sys/stat.h>
#include <fstream>
#include <sstream>
#include <regex>
#include <unistd.h>
#include <dirent.h>
#include <Security/Security.h>

namespace watchdog {

PrivilegeWatcher::PrivilegeWatcher()
    : ModuleBase(ModuleId::PrivilegeWatcher, "privilege") {
    
    poll_interval_ = std::chrono::milliseconds{
        config().get_int(config_keys::NET_POLL_INTERVAL_MS, 5000)
    };
    
    sudo_log_path_ = "/var/log/system.log";
    auth_log_path_ = "/var/log/authd.log";
    helper_tool_dir_ = "/Library/PrivilegedHelperTools";
    
    sudo_burst_threshold_ = config().get_int("privilege.sudo_burst_threshold", 10);
    auth_failure_threshold_ = config().get_int("privilege.auth_failure_threshold", 5);
}

PrivilegeWatcher::~PrivilegeWatcher() = default;

bool PrivilegeWatcher::on_start() {
    // Initialize log positions
    sudo_log_position_ = get_file_size(sudo_log_path_);
    auth_log_position_ = get_file_size(auth_log_path_);
    
    // Scan existing helper tools
    if (utils::file_exists(helper_tool_dir_)) {
        auto entries = utils::list_directory(helper_tool_dir_);
        for (const auto& entry : entries) {
            known_helpers_.insert(helper_tool_dir_ + "/" + entry);
        }
    }
    
    return true;
}

void PrivilegeWatcher::on_stop() {
    // Nothing special
}

void PrivilegeWatcher::run_loop() {
    // Monitor sudo log
    monitor_sudo_log();
    
    // Monitor authorization events
    monitor_authorization_events();
    
    // Monitor helper tools installation
    monitor_helper_tools();
    
    // Monitor SUID binary changes
    monitor_setuid_binaries();
    
    sleep_for(poll_interval_);
}

// -----------------------------------------------------------------------------
// Log Monitoring
// -----------------------------------------------------------------------------

void PrivilegeWatcher::monitor_sudo_log() {
    std::string content = read_new_log_content(sudo_log_path_, sudo_log_position_);
    if (content.empty()) return;
    
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        parse_sudo_log_line(line);
    }
}

void PrivilegeWatcher::monitor_authorization_events() {
    std::string content = read_new_log_content(auth_log_path_, auth_log_position_);
    if (content.empty()) return;
    
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        parse_auth_log_line(line);
    }
}

void PrivilegeWatcher::parse_sudo_log_line(const std::string& line) {
    // Look for sudo entries: "user : TTY=tty ; PWD=... ; USER=root ; COMMAND=..."
    static std::regex sudo_regex(R"((\w+)\s+:\s+TTY=\S+\s+;\s+PWD=([^\s;]+)\s+;\s+USER=(\w+)\s+;\s+COMMAND=(.+))");
    std::smatch match;
    
    if (std::regex_search(line, match, sudo_regex)) {
        std::string username = match[1].str();
        std::string target_user = match[3].str();
        std::string command = match[4].str();
        
        // Create privilege event
        PrivilegeEvent event;
        event.type = PrivilegeEventType::SudoUsage;
        event.timestamp = now_timestamp();
        event.uid = utils::get_uid_for_username(username);
        event.target_uid = utils::get_uid_for_username(target_user);
        event.process_name = command;
        event.success = true;  // Sudo log means it succeeded
        
        // Store event
        {
            std::lock_guard<std::mutex> lock(events_mutex_);
            recent_events_.push_back(event);
            if (recent_events_.size() > 1000) {
                recent_events_.pop_front();
            }
        }
        
        // Update user history
        {
            std::lock_guard<std::mutex> lock(history_mutex_);
            auto& history = user_history_[event.uid];
            history.uid = event.uid;
            history.username = username;
            history.sudo_count++;
            history.last_event = event.timestamp;
            if (history.first_event == 0) {
                history.first_event = event.timestamp;
            }
            history.recent_events.push_back(event);
            if (history.recent_events.size() > 100) {
                history.recent_events.pop_front();
            }
        }
        
        // Detect unusual patterns
        detect_unusual_sudo_pattern(event);
        detect_privilege_escalation(event);
    }
    
    // Look for sudo failures
    static std::regex sudo_fail_regex(R"(sudo:\s+(\w+)\s+:\s+.*authentication failure)");
    if (std::regex_search(line, match, sudo_fail_regex)) {
        std::string username = match[1].str();
        
        PrivilegeEvent event;
        event.type = PrivilegeEventType::SudoUsage;
        event.timestamp = now_timestamp();
        event.uid = utils::get_uid_for_username(username);
        event.success = false;
        
        {
            std::lock_guard<std::mutex> lock(events_mutex_);
            recent_events_.push_back(event);
        }
        
        {
            std::lock_guard<std::mutex> lock(history_mutex_);
            auto& history = user_history_[event.uid];
            history.auth_failure_count++;
        }
        
        // Check for brute force
        detect_auth_failure_pattern(event.uid);
    }
}

void PrivilegeWatcher::parse_auth_log_line(const std::string& line) {
    // Look for authorization successes/failures
    static std::regex auth_success_regex(R"(authorizationhost.*succeeded.*for user (\w+))");
    static std::regex auth_failure_regex(R"(authorizationhost.*failed.*for user (\w+))");
    std::smatch match;
    
    if (std::regex_search(line, match, auth_success_regex)) {
        std::string username = match[1].str();
        
        PrivilegeEvent event;
        event.type = PrivilegeEventType::AuthorizationGranted;
        event.timestamp = now_timestamp();
        event.uid = utils::get_uid_for_username(username);
        event.success = true;
        
        {
            std::lock_guard<std::mutex> lock(events_mutex_);
            recent_events_.push_back(event);
        }
        
        {
            std::lock_guard<std::mutex> lock(history_mutex_);
            user_history_[event.uid].auth_success_count++;
        }
    }
    
    if (std::regex_search(line, match, auth_failure_regex)) {
        std::string username = match[1].str();
        
        PrivilegeEvent event;
        event.type = PrivilegeEventType::AuthorizationDenied;
        event.timestamp = now_timestamp();
        event.uid = utils::get_uid_for_username(username);
        event.success = false;
        
        {
            std::lock_guard<std::mutex> lock(events_mutex_);
            recent_events_.push_back(event);
        }
        
        {
            std::lock_guard<std::mutex> lock(history_mutex_);
            user_history_[event.uid].auth_failure_count++;
        }
        
        detect_auth_failure_pattern(event.uid);
    }
}

// -----------------------------------------------------------------------------
// Helper Tool Monitoring
// -----------------------------------------------------------------------------

void PrivilegeWatcher::monitor_helper_tools() {
    if (!utils::file_exists(helper_tool_dir_)) return;
    
    auto entries = utils::list_directory(helper_tool_dir_);
    for (const auto& entry : entries) {
        std::string full_path = helper_tool_dir_ + "/" + entry;
        if (known_helpers_.find(full_path) == known_helpers_.end()) {
            // New helper tool detected
            detect_helper_tool_install(full_path);
            known_helpers_.insert(full_path);
        }
    }
}

void PrivilegeWatcher::detect_helper_tool_install(const std::string& path) {
    PrivilegeEvent event;
    event.type = PrivilegeEventType::HelperToolInstall;
    event.timestamp = now_timestamp();
    event.process_path = path;
    event.success = true;
    
    {
        std::lock_guard<std::mutex> lock(events_mutex_);
        recent_events_.push_back(event);
    }
    
    // Get binary info
    std::string hash = utils::sha256_file(path);
    
    make_signal(SignalType::HelperToolInstalled, Severity::Medium)
        .summary("Privileged helper tool installed: " + path)
        .details("Hash: " + hash)
        .file(FileInfo{path, hash, 0, 0, 0, 0, 0, 0, true, false, ""})
        .emit();
}

// -----------------------------------------------------------------------------
// SUID Binary Monitoring
// -----------------------------------------------------------------------------

void PrivilegeWatcher::monitor_setuid_binaries() {
    // Check critical paths for SUID changes
    std::vector<std::string> check_paths = {
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/bin",
        "/sbin"
    };
    
    for (const auto& dir : check_paths) {
        if (!utils::file_exists(dir)) continue;
        
        auto entries = utils::list_directory(dir);
        for (const auto& entry : entries) {
            std::string path = dir + "/" + entry;
            struct stat st;
            if (stat(path.c_str(), &st) == 0) {
                // Check for SUID/SGID bits
                if ((st.st_mode & S_ISUID) || (st.st_mode & S_ISGID)) {
                    // For a real implementation, we'd track known SUID binaries
                    // and alert on new ones
                }
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Detection Logic
// -----------------------------------------------------------------------------

void PrivilegeWatcher::detect_unusual_sudo_pattern(const PrivilegeEvent& event) {
    std::lock_guard<std::mutex> lock(history_mutex_);
    auto it = user_history_.find(event.uid);
    if (it == user_history_.end()) return;
    
    // Count sudo in burst window
    Timestamp window_start = now_timestamp() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(sudo_burst_window_).count();
    
    size_t count = 0;
    for (const auto& e : it->second.recent_events) {
        if (e.type == PrivilegeEventType::SudoUsage && e.timestamp >= window_start) {
            count++;
        }
    }
    
    if (count >= sudo_burst_threshold_) {
        make_signal(SignalType::PrivilegeEscalation, Severity::High)
            .summary("Sudo burst detected for user: " + it->second.username)
            .details("Count: " + std::to_string(count) + " in " + 
                    std::to_string(std::chrono::duration_cast<std::chrono::minutes>(sudo_burst_window_).count()) + " minutes")
            .confidence(0.8)
            .emit();
    }
}

void PrivilegeWatcher::detect_auth_failure_pattern(UserId uid) {
    std::lock_guard<std::mutex> lock(history_mutex_);
    auto it = user_history_.find(uid);
    if (it == user_history_.end()) return;
    
    if (it->second.auth_failure_count >= auth_failure_threshold_) {
        make_signal(SignalType::AuthorizationFailed, Severity::High)
            .summary("Multiple auth failures for user: " + it->second.username)
            .details("Failure count: " + std::to_string(it->second.auth_failure_count))
            .confidence(0.9)
            .emit();
    }
}

void PrivilegeWatcher::detect_privilege_escalation(const PrivilegeEvent& event) {
    // Check for suspicious commands in process_name
    std::vector<std::string> suspicious_commands = {
        "chmod +s",
        "chown root",
        "visudo",
        "/etc/sudoers",
        "launchctl load"
    };
    
    for (const auto& cmd : suspicious_commands) {
        if (event.process_name.find(cmd) != std::string::npos) {
            make_signal(SignalType::PrivilegeEscalation, Severity::High)
                .summary("Suspicious sudo command: " + cmd)
                .details("Command: " + event.process_name)
                .confidence(0.75)
                .emit();
            break;
        }
    }
}

// -----------------------------------------------------------------------------
// File Operations
// -----------------------------------------------------------------------------

void PrivilegeWatcher::watch_sudo_log() {
    // Already handled in monitor_sudo_log
}

off_t PrivilegeWatcher::get_file_size(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) == 0) {
        return st.st_size;
    }
    return 0;
}

std::string PrivilegeWatcher::read_new_log_content(const std::string& path, off_t& last_pos) {
    std::string content;
    
    off_t current_size = get_file_size(path);
    if (current_size <= last_pos) {
        // File might have been rotated
        last_pos = 0;
    }
    
    std::ifstream file(path, std::ios::binary);
    if (!file) return content;
    
    file.seekg(last_pos);
    
    std::ostringstream oss;
    oss << file.rdbuf();
    content = oss.str();
    
    last_pos = current_size;
    return content;
}

// -----------------------------------------------------------------------------
// Public Query Methods
// -----------------------------------------------------------------------------

std::vector<PrivilegeEvent> PrivilegeWatcher::get_recent_events(Duration window) const {
    std::vector<PrivilegeEvent> result;
    
    Timestamp cutoff = now_timestamp() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(window).count();
    
    std::lock_guard<std::mutex> lock(events_mutex_);
    for (const auto& event : recent_events_) {
        if (event.timestamp >= cutoff) {
            result.push_back(event);
        }
    }
    
    return result;
}

std::vector<PrivilegeEvent> PrivilegeWatcher::get_events_for_user(UserId uid) const {
    std::vector<PrivilegeEvent> result;
    
    std::lock_guard<std::mutex> lock(events_mutex_);
    for (const auto& event : recent_events_) {
        if (event.uid == uid || event.target_uid == uid) {
            result.push_back(event);
        }
    }
    
    return result;
}

std::optional<PrivilegeHistory> PrivilegeWatcher::get_user_history(UserId uid) const {
    std::lock_guard<std::mutex> lock(history_mutex_);
    auto it = user_history_.find(uid);
    if (it != user_history_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<std::pair<std::string, Timestamp>> PrivilegeWatcher::get_recent_sudo_commands() const {
    std::vector<std::pair<std::string, Timestamp>> result;
    
    std::lock_guard<std::mutex> lock(events_mutex_);
    for (const auto& event : recent_events_) {
        if (event.type == PrivilegeEventType::SudoUsage && !event.process_name.empty()) {
            result.emplace_back(event.process_name, event.timestamp);
        }
    }
    
    return result;
}

} // namespace watchdog

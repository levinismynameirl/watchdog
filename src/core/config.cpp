/**
 * CYBERSPEC WATCHDOG - Configuration Implementation
 */

#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <fstream>
#include <sstream>

namespace watchdog {

// -----------------------------------------------------------------------------
// Config Singleton
// -----------------------------------------------------------------------------

Config& Config::instance() {
    static Config config;
    return config;
}

// -----------------------------------------------------------------------------
// Load / Save
// -----------------------------------------------------------------------------

bool Config::load(const std::string& path) {
    auto content = utils::read_file(path);
    if (!content) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(mutex_);
    config_path_ = path;
    
    // Simple key=value parser
    std::istringstream iss(*content);
    std::string line;
    
    while (std::getline(iss, line)) {
        line = utils::trim(line);
        
        // Skip comments and empty lines
        if (line.empty() || line[0] == '#') {
            continue;
        }
        
        auto pos = line.find('=');
        if (pos == std::string::npos) {
            continue;
        }
        
        std::string key = utils::trim(line.substr(0, pos));
        std::string value = utils::trim(line.substr(pos + 1));
        
        // Parse value type
        if (value == "true" || value == "false") {
            values_[key] = (value == "true");
        } else if (value.front() == '"' && value.back() == '"') {
            values_[key] = value.substr(1, value.size() - 2);
        } else if (value.front() == '[' && value.back() == ']') {
            // Parse array
            std::string inner = value.substr(1, value.size() - 2);
            std::vector<std::string> arr;
            std::istringstream arr_iss(inner);
            std::string item;
            while (std::getline(arr_iss, item, ',')) {
                item = utils::trim(item);
                if (item.front() == '"' && item.back() == '"') {
                    item = item.substr(1, item.size() - 2);
                }
                arr.push_back(item);
            }
            values_[key] = arr;
        } else if (value.find('.') != std::string::npos) {
            try {
                values_[key] = std::stod(value);
            } catch (...) {
                values_[key] = value;
            }
        } else {
            try {
                values_[key] = std::stoll(value);
            } catch (...) {
                values_[key] = value;
            }
        }
    }
    
    return true;
}

bool Config::save(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::ostringstream oss;
    oss << "# CYBERSPEC WATCHDOG Configuration\n";
    oss << "# Generated automatically\n\n";
    
    for (const auto& [key, value] : values_) {
        oss << key << " = ";
        
        std::visit([&oss](auto&& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, bool>) {
                oss << (v ? "true" : "false");
            } else if constexpr (std::is_same_v<T, int64_t>) {
                oss << v;
            } else if constexpr (std::is_same_v<T, double>) {
                oss << v;
            } else if constexpr (std::is_same_v<T, std::string>) {
                oss << "\"" << v << "\"";
            } else if constexpr (std::is_same_v<T, std::vector<std::string>>) {
                oss << "[";
                for (size_t i = 0; i < v.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << "\"" << v[i] << "\"";
                }
                oss << "]";
            }
        }, value);
        
        oss << "\n";
    }
    
    return utils::write_file(path, oss.str());
}

bool Config::load_or_create_default(const std::string& path) {
    if (utils::file_exists(path)) {
        return load(path);
    }
    
    set_defaults();
    config_path_ = path;
    return save(path);
}

// -----------------------------------------------------------------------------
// Getters
// -----------------------------------------------------------------------------

bool Config::get_bool(const std::string& key, bool default_val) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return default_val;
    }
    if (auto* v = std::get_if<bool>(&it->second)) {
        return *v;
    }
    return default_val;
}

int64_t Config::get_int(const std::string& key, int64_t default_val) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return default_val;
    }
    if (auto* v = std::get_if<int64_t>(&it->second)) {
        return *v;
    }
    return default_val;
}

double Config::get_double(const std::string& key, double default_val) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return default_val;
    }
    if (auto* v = std::get_if<double>(&it->second)) {
        return *v;
    }
    return default_val;
}

std::string Config::get_string(const std::string& key, const std::string& default_val) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return default_val;
    }
    if (auto* v = std::get_if<std::string>(&it->second)) {
        return *v;
    }
    return default_val;
}

std::vector<std::string> Config::get_string_list(const std::string& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return {};
    }
    if (auto* v = std::get_if<std::vector<std::string>>(&it->second)) {
        return *v;
    }
    return {};
}

// -----------------------------------------------------------------------------
// Setters
// -----------------------------------------------------------------------------

void Config::set(const std::string& key, bool value) {
    std::lock_guard<std::mutex> lock(mutex_);
    values_[key] = value;
}

void Config::set(const std::string& key, int64_t value) {
    std::lock_guard<std::mutex> lock(mutex_);
    values_[key] = value;
}

void Config::set(const std::string& key, double value) {
    std::lock_guard<std::mutex> lock(mutex_);
    values_[key] = value;
}

void Config::set(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(mutex_);
    values_[key] = value;
}

void Config::set(const std::string& key, const std::vector<std::string>& value) {
    std::lock_guard<std::mutex> lock(mutex_);
    values_[key] = value;
}

bool Config::has(const std::string& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return values_.find(key) != values_.end();
}

std::optional<ConfigValue> Config::get_raw(const std::string& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = values_.find(key);
    if (it == values_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::vector<std::string> Config::keys() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> result;
    result.reserve(values_.size());
    for (const auto& [key, _] : values_) {
        result.push_back(key);
    }
    return result;
}

std::string Config::to_json() const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::ostringstream oss;
    oss << "{\n";
    
    bool first = true;
    for (const auto& [key, value] : values_) {
        if (!first) oss << ",\n";
        first = false;
        
        oss << "  \"" << key << "\": ";
        
        std::visit([&oss](auto&& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, bool>) {
                oss << (v ? "true" : "false");
            } else if constexpr (std::is_same_v<T, int64_t>) {
                oss << v;
            } else if constexpr (std::is_same_v<T, double>) {
                oss << v;
            } else if constexpr (std::is_same_v<T, std::string>) {
                oss << "\"" << utils::escape_json_string(v) << "\"";
            } else if constexpr (std::is_same_v<T, std::vector<std::string>>) {
                oss << "[";
                for (size_t i = 0; i < v.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << "\"" << utils::escape_json_string(v[i]) << "\"";
                }
                oss << "]";
            }
        }, value);
    }
    
    oss << "\n}";
    return oss.str();
}

// -----------------------------------------------------------------------------
// Defaults
// -----------------------------------------------------------------------------

void Config::set_defaults() {
    using namespace config_keys;
    
    // General
    set(LOG_LEVEL, std::string("info"));
    set(LOG_FILE, std::string("/var/log/watchdog/watchdog.log"));
    set(DATA_DIR, std::string("/var/lib/watchdog"));
    
    // Timeline
    set(TIMELINE_DB_PATH, std::string("/var/lib/watchdog/timeline.db"));
    set(TIMELINE_RETENTION_DAYS, int64_t{30});
    set(TIMELINE_MAX_SIZE_MB, int64_t{500});
    
    // Risk Engine
    set(RISK_ALERT_THRESHOLD, int64_t{50});
    set(RISK_CORRELATION_WINDOW_SECS, int64_t{300});
    
    // Notifications
    set(NOTIFY_ENABLED, true);
    set(NOTIFY_MIN_SEVERITY, std::string("medium"));
    
    // Modules
    set(MODULE_PROCESS_ENABLED, true);
    set(MODULE_FILESYSTEM_ENABLED, true);
    set(MODULE_PERSISTENCE_ENABLED, true);
    set(MODULE_NETWORK_ENABLED, true);
    set(MODULE_PRIVILEGE_ENABLED, true);
    set(MODULE_BASELINE_ENABLED, true);
    set(MODULE_ANTITAMPER_ENABLED, true);
    
    // Process Watcher
    set(PROCESS_POLL_INTERVAL_MS, int64_t{500});
    set(PROCESS_TRACK_UNSIGNED, true);
    set(PROCESS_WRITABLE_LOCATIONS, utils::get_default_writable_locations());
    
    // Filesystem Watcher
    set(FS_WATCH_PATHS, std::vector<std::string>{
        "/Applications",
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
        utils::get_home_directory() + "/Library/LaunchAgents"
    });
    set(FS_HASH_NEW_BINARIES, true);
    
    // Network Watcher
    set(NET_POLL_INTERVAL_MS, int64_t{2000});
    set(NET_BEACON_DETECTION_ENABLED, true);
    set(NET_BEACON_MIN_INTERVALS, int64_t{5});
    
    // Baseline
    set(BASELINE_PATHS, std::vector<std::string>{
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/System/Library/LaunchDaemons"
    });
    set(BASELINE_AUTO_UPDATE, false);
    
    // IPC
    set(IPC_SOCKET_PATH, std::string("/var/run/watchdog.sock"));
}

} // namespace watchdog

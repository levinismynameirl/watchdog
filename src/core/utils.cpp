/**
 * CYBERSPEC WATCHDOG - Additional Utility Functions Implementation
 */

#include "watchdog/utils.hpp"
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <pwd.h>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <ctime>
#include <limits.h>

namespace watchdog::utils {

// -----------------------------------------------------------------------------
// Directory Operations
// -----------------------------------------------------------------------------

bool create_directory(const std::string& path) {
    return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
}

bool create_directories(const std::string& path) {
    std::string current;
    for (char c : path) {
        current += c;
        if (c == '/') {
            if (!current.empty() && current != "/") {
                mkdir(current.c_str(), 0755);
            }
        }
    }
    return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
}

std::vector<std::string> list_directory(const std::string& path) {
    std::vector<std::string> entries;
    
    DIR* dir = opendir(path.c_str());
    if (!dir) return entries;
    
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name = entry->d_name;
        if (name != "." && name != "..") {
            entries.push_back(name);
        }
    }
    
    closedir(dir);
    return entries;
}

std::vector<std::string> list_directory_recursive(const std::string& path) {
    std::vector<std::string> entries;
    
    DIR* dir = opendir(path.c_str());
    if (!dir) return entries;
    
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name = entry->d_name;
        if (name == "." || name == "..") continue;
        
        std::string full_path = path + "/" + name;
        entries.push_back(full_path);
        
        if (entry->d_type == DT_DIR) {
            auto sub_entries = list_directory_recursive(full_path);
            entries.insert(entries.end(), sub_entries.begin(), sub_entries.end());
        }
    }
    
    closedir(dir);
    return entries;
}

// -----------------------------------------------------------------------------
// Path Operations
// -----------------------------------------------------------------------------

std::string expand_path(const std::string& path) {
    if (path.empty()) return path;
    
    if (path[0] == '~') {
        const char* home = getenv("HOME");
        if (home) {
            return std::string(home) + path.substr(1);
        }
    }
    
    return path;
}

std::string join_path(const std::string& base, const std::string& child) {
    if (base.empty()) return child;
    if (child.empty()) return base;
    
    if (base.back() == '/') {
        return base + child;
    }
    return base + "/" + child;
}

std::string get_filename(const std::string& path) {
    auto pos = path.rfind('/');
    if (pos == std::string::npos) return path;
    return path.substr(pos + 1);
}

std::string get_directory(const std::string& path) {
    auto pos = path.rfind('/');
    if (pos == std::string::npos) return ".";
    if (pos == 0) return "/";
    return path.substr(0, pos);
}

std::string get_home_directory() {
    const char* home = getenv("HOME");
    if (home) return home;
    
    struct passwd* pw = getpwuid(getuid());
    if (pw && pw->pw_dir) return pw->pw_dir;
    
    return "/tmp";
}

// Path utility aliases used by modules
std::string basename(const std::string& path) {
    return get_filename(path);
}

std::string extension(const std::string& path) {
    std::string name = get_filename(path);
    auto pos = name.rfind('.');
    if (pos == std::string::npos || pos == 0) return "";
    return name.substr(pos);
}

std::string realpath(const std::string& path) {
    char resolved[PATH_MAX];
    if (::realpath(path.c_str(), resolved) != nullptr) {
        return resolved;
    }
    return path;
}

void ensure_directory(const std::string& path) {
    create_directories(path);
}

// -----------------------------------------------------------------------------
// String Operations
// -----------------------------------------------------------------------------

std::string trim(const std::string& str) {
    auto start = str.find_first_not_of(" \t\n\r");
    if (start == std::string::npos) return "";
    auto end = str.find_last_not_of(" \t\n\r");
    return str.substr(start, end - start + 1);
}

std::vector<std::string> split(const std::string& str, char delimiter) {
    std::vector<std::string> parts;
    std::istringstream iss(str);
    std::string part;
    while (std::getline(iss, part, delimiter)) {
        parts.push_back(part);
    }
    return parts;
}

std::string join(const std::vector<std::string>& parts, const std::string& delimiter) {
    if (parts.empty()) return "";
    
    std::string result = parts[0];
    for (size_t i = 1; i < parts.size(); ++i) {
        result += delimiter + parts[i];
    }
    return result;
}

bool starts_with(const std::string& str, const std::string& prefix) {
    if (prefix.size() > str.size()) return false;
    return str.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string& str, const std::string& suffix) {
    if (suffix.size() > str.size()) return false;
    return str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool contains(const std::string& str, const std::string& substr) {
    return str.find(substr) != std::string::npos;
}

std::string to_lower(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

std::string to_upper(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return result;
}

// -----------------------------------------------------------------------------
// Time Operations
// -----------------------------------------------------------------------------

std::string format_timestamp(Timestamp ts, const std::string& format) {
    auto time = static_cast<time_t>(ts / 1000);
    struct tm tm_info;
    localtime_r(&time, &tm_info);
    
    char buffer[128];
    strftime(buffer, sizeof(buffer), format.c_str(), &tm_info);
    return buffer;
}

std::string format_duration(Duration d) {
    auto ms = d.count();
    if (ms < 1000) return std::to_string(ms) + "ms";
    
    auto secs = ms / 1000;
    if (secs < 60) return std::to_string(secs) + "s";
    
    auto mins = secs / 60;
    secs %= 60;
    if (mins < 60) return std::to_string(mins) + "m " + std::to_string(secs) + "s";
    
    auto hours = mins / 60;
    mins %= 60;
    if (hours < 24) return std::to_string(hours) + "h " + std::to_string(mins) + "m";
    
    auto days = hours / 24;
    hours %= 24;
    return std::to_string(days) + "d " + std::to_string(hours) + "h";
}

std::string format_relative_time(Timestamp ts) {
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    auto diff_ms = now - ts;
    if (diff_ms < 0) return "in the future";
    
    auto diff_sec = diff_ms / 1000;
    if (diff_sec < 60) return std::to_string(diff_sec) + " seconds ago";
    
    auto diff_min = diff_sec / 60;
    if (diff_min < 60) return std::to_string(diff_min) + " minutes ago";
    
    auto diff_hour = diff_min / 60;
    if (diff_hour < 24) return std::to_string(diff_hour) + " hours ago";
    
    auto diff_day = diff_hour / 24;
    return std::to_string(diff_day) + " days ago";
}

Timestamp parse_timestamp(const std::string& str, const std::string& format) {
    struct tm tm_info = {};
    if (strptime(str.c_str(), format.c_str(), &tm_info) == nullptr) {
        return 0;
    }
    return static_cast<Timestamp>(mktime(&tm_info)) * 1000;
}

Duration parse_duration(const std::string& str) {
    if (str.empty()) return Duration{0};
    
    int64_t value = std::stoll(str);
    char unit = str.back();
    
    switch (unit) {
        case 's': return Duration{value * 1000};
        case 'm': return Duration{value * 60 * 1000};
        case 'h': return Duration{value * 60 * 60 * 1000};
        case 'd': return Duration{value * 24 * 60 * 60 * 1000};
        default: return Duration{value};  // Assume milliseconds
    }
}

// -----------------------------------------------------------------------------
// JSON Operations
// -----------------------------------------------------------------------------

std::string escape_json_string(const std::string& str) {
    std::string result;
    result.reserve(str.size() + 10);
    
    for (char c : str) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    result += buf;
                } else {
                    result += c;
                }
        }
    }
    return result;
}

std::string to_json_value(const std::string& str) {
    return "\"" + escape_json_string(str) + "\"";
}

std::string to_json_value(int64_t val) {
    return std::to_string(val);
}

std::string to_json_value(double val) {
    std::ostringstream oss;
    oss << val;
    return oss.str();
}

std::string to_json_value(bool val) {
    return val ? "true" : "false";
}

// -----------------------------------------------------------------------------
// System Information
// -----------------------------------------------------------------------------

std::string get_hostname() {
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        return hostname;
    }
    return "unknown";
}

std::string get_os_version() {
    // Read from sw_vers on macOS
    FILE* pipe = popen("sw_vers -productVersion", "r");
    if (pipe) {
        char buffer[128];
        std::string result;
        while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
            result += buffer;
        }
        pclose(pipe);
        return trim(result);
    }
    return "unknown";
}

std::string get_username() {
    const char* user = getenv("USER");
    if (user) return user;
    
    struct passwd* pw = getpwuid(getuid());
    if (pw && pw->pw_name) return pw->pw_name;
    
    return "unknown";
}

UserId get_current_uid() {
    return getuid();
}

UserId get_uid_for_username(const std::string& username) {
    struct passwd* pw = getpwnam(username.c_str());
    if (pw) {
        return pw->pw_uid;
    }
    return static_cast<UserId>(-1);  // Invalid UID
}

bool is_running_as_root() {
    return getuid() == 0;
}

// -----------------------------------------------------------------------------
// Writable Location Detection
// -----------------------------------------------------------------------------

bool is_writable_location(const std::string& path) {
    static const std::vector<std::string> writable_prefixes = {
        "/tmp/",
        "/var/tmp/",
        "/private/tmp/",
        "/private/var/tmp/",
        "/Users/",
        "/var/folders/"
    };
    
    for (const auto& prefix : writable_prefixes) {
        if (starts_with(path, prefix)) {
            return true;
        }
    }
    
    // Check user home directory
    std::string home = get_home_directory();
    if (starts_with(path, home)) {
        return true;
    }
    
    return false;
}

std::vector<std::string> get_default_writable_locations() {
    std::vector<std::string> locations = {
        "/tmp",
        "/var/tmp",
        get_home_directory(),
        get_home_directory() + "/Downloads",
        get_home_directory() + "/Desktop",
        get_home_directory() + "/Documents"
    };
    return locations;
}

// -----------------------------------------------------------------------------
// SHA-256 Aliases (convenience functions used by modules)
// -----------------------------------------------------------------------------

HashValue sha256_file(const std::string& path) {
    return hash_file(path);
}

HashValue sha256_string(const std::string& str) {
    return hash_string(str);
}

HashValue sha256_data(const void* data, size_t size) {
    return hash_data(data, size);
}

} // namespace watchdog::utils

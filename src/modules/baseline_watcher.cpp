/**
 * CYBERSPEC WATCHDOG - Baseline Watcher Implementation
 */

#include "watchdog/modules/baseline_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <sys/stat.h>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <algorithm>

namespace watchdog {

// Default paths to baseline
const std::vector<std::string> BaselineWatcher::default_baseline_paths_ = {
    "/System/Library/CoreServices",
    "/usr/bin",
    "/usr/sbin",
    "/usr/libexec"
};

// BaselineNode methods
std::string BaselineNode::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"path\":" << utils::to_json_value(path) << ",";
    oss << "\"is_directory\":" << (is_directory ? "true" : "false") << ",";
    oss << "\"hash\":\"" << hash << "\",";
    oss << "\"size\":" << size << ",";
    oss << "\"mode\":" << mode << ",";
    oss << "\"owner\":" << owner << ",";
    oss << "\"mtime\":" << mtime;
    oss << "}";
    return oss.str();
}

BaselineNode BaselineNode::from_json(const std::string& /*json*/) {
    // Simplified - would need proper JSON parser
    return BaselineNode{};
}

// BaselineSnapshot methods
bool BaselineSnapshot::save_to_file(const std::string& path) const {
    std::ofstream file(path, std::ios::binary);
    if (!file) return false;
    
    // Write header
    uint32_t magic = 0x42534C4E;  // "BSLN"
    file.write(reinterpret_cast<const char*>(&magic), sizeof(magic));
    
    // Write metadata
    uint32_t id_len = static_cast<uint32_t>(id.size());
    file.write(reinterpret_cast<const char*>(&id_len), sizeof(id_len));
    file.write(id.data(), id_len);
    
    file.write(reinterpret_cast<const char*>(&created_at), sizeof(created_at));
    
    uint32_t desc_len = static_cast<uint32_t>(description.size());
    file.write(reinterpret_cast<const char*>(&desc_len), sizeof(desc_len));
    file.write(description.data(), desc_len);
    
    uint32_t hash_len = static_cast<uint32_t>(root_hash.size());
    file.write(reinterpret_cast<const char*>(&hash_len), sizeof(hash_len));
    file.write(root_hash.data(), hash_len);
    
    file.write(reinterpret_cast<const char*>(&total_files), sizeof(total_files));
    file.write(reinterpret_cast<const char*>(&total_size), sizeof(total_size));
    
    // Write nodes
    uint32_t node_count = static_cast<uint32_t>(nodes.size());
    file.write(reinterpret_cast<const char*>(&node_count), sizeof(node_count));
    
    for (const auto& [path, node] : nodes) {
        uint32_t path_len = static_cast<uint32_t>(path.size());
        file.write(reinterpret_cast<const char*>(&path_len), sizeof(path_len));
        file.write(path.data(), path_len);
        
        std::string json = node.to_json();
        uint32_t json_len = static_cast<uint32_t>(json.size());
        file.write(reinterpret_cast<const char*>(&json_len), sizeof(json_len));
        file.write(json.data(), json_len);
    }
    
    return true;
}

std::optional<BaselineSnapshot> BaselineSnapshot::load_from_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return std::nullopt;
    
    uint32_t magic;
    file.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    if (magic != 0x42534C4E) return std::nullopt;
    
    BaselineSnapshot snapshot;
    
    uint32_t id_len;
    file.read(reinterpret_cast<char*>(&id_len), sizeof(id_len));
    snapshot.id.resize(id_len);
    file.read(snapshot.id.data(), id_len);
    
    file.read(reinterpret_cast<char*>(&snapshot.created_at), sizeof(snapshot.created_at));
    
    uint32_t desc_len;
    file.read(reinterpret_cast<char*>(&desc_len), sizeof(desc_len));
    snapshot.description.resize(desc_len);
    file.read(snapshot.description.data(), desc_len);
    
    uint32_t hash_len;
    file.read(reinterpret_cast<char*>(&hash_len), sizeof(hash_len));
    snapshot.root_hash.resize(hash_len);
    file.read(snapshot.root_hash.data(), hash_len);
    
    file.read(reinterpret_cast<char*>(&snapshot.total_files), sizeof(snapshot.total_files));
    file.read(reinterpret_cast<char*>(&snapshot.total_size), sizeof(snapshot.total_size));
    
    uint32_t node_count;
    file.read(reinterpret_cast<char*>(&node_count), sizeof(node_count));
    
    for (uint32_t i = 0; i < node_count; ++i) {
        uint32_t path_len;
        file.read(reinterpret_cast<char*>(&path_len), sizeof(path_len));
        std::string node_path(path_len, '\0');
        file.read(node_path.data(), path_len);
        
        uint32_t json_len;
        file.read(reinterpret_cast<char*>(&json_len), sizeof(json_len));
        std::string json(json_len, '\0');
        file.read(json.data(), json_len);
        
        snapshot.nodes[node_path] = BaselineNode::from_json(json);
        snapshot.nodes[node_path].path = node_path;
    }
    
    return snapshot;
}

// BaselineWatcher implementation
BaselineWatcher::BaselineWatcher()
    : ModuleBase(ModuleId::BaselineWatcher, "baseline") {
    
    check_interval_ = std::chrono::minutes{
        config().get_int("baseline.check_interval_mins", 15)
    };
    
    baseline_dir_ = paths::state_dir() + "/baselines";
    
    // Add default paths
    for (const auto& path : default_baseline_paths_) {
        baseline_paths_.insert(path);
    }
}

BaselineWatcher::~BaselineWatcher() = default;

bool BaselineWatcher::on_start() {
    // Ensure baseline directory exists
    utils::create_directories(baseline_dir_);
    
    // Try to load existing baseline
    std::string default_baseline = baseline_dir_ + "/current.baseline";
    if (utils::file_exists(default_baseline)) {
        load_baseline(default_baseline);
    }
    
    return true;
}

void BaselineWatcher::on_stop() {
    // Save current baseline if we have one
    if (current_baseline_) {
        std::string path = baseline_dir_ + "/current.baseline";
        current_baseline_->save_to_file(path);
    }
}

void BaselineWatcher::run_loop() {
    if (!current_baseline_) {
        // No baseline yet, create one
        create_baseline("Auto-generated baseline");
    } else {
        // Check for drift
        auto drifts = get_drift();
        for (const auto& drift : drifts) {
            Severity sev = Severity::Medium;
            std::string action;
            
            switch (drift.type) {
                case DriftType::NewFile:
                    action = "added";
                    break;
                case DriftType::MissingFile:
                    action = "removed";
                    sev = Severity::High;
                    break;
                case DriftType::HashMismatch:
                    action = "modified";
                    sev = Severity::High;
                    break;
                case DriftType::ModeMismatch:
                    action = "permissions changed";
                    break;
                default:
                    action = "changed";
                    break;
            }
            
            std::string expected_hash = drift.expected_hash.empty() ? "none" : drift.expected_hash.substr(0, 16) + "...";
            std::string actual_hash = drift.actual_hash.empty() ? "none" : drift.actual_hash.substr(0, 16) + "...";
            
            make_signal(SignalType::DriftDetected, sev)
                .summary("Baseline drift: " + drift.path + " " + action)
                .details("Expected hash: " + expected_hash + 
                        " Current: " + actual_hash)
                .file(FileInfo{drift.path, "", 0, 0, 0, 0, 0, 0, false, false, ""})
                .emit();
        }
    }
    
    sleep_for(check_interval_);
}

bool BaselineWatcher::create_baseline(const std::string& description) {
    std::vector<std::string> paths;
    {
        std::lock_guard<std::mutex> lock(paths_mutex_);
        paths.assign(baseline_paths_.begin(), baseline_paths_.end());
    }
    return create_baseline_for_paths(paths, description);
}

bool BaselineWatcher::create_baseline_for_paths(const std::vector<std::string>& paths,
                                                 const std::string& description) {
    BaselineSnapshot snapshot;
    snapshot.id = utils::sha256_string(std::to_string(now_timestamp())).substr(0, 16);
    snapshot.created_at = now_timestamp();
    snapshot.description = description;
    
    for (const auto& path : paths) {
        if (utils::file_exists(path)) {
            scan_directory(path, snapshot);
        }
    }
    
    // Compute root hash
    std::string combined;
    for (const auto& [path, node] : snapshot.nodes) {
        combined += node.hash;
    }
    snapshot.root_hash = utils::sha256_string(combined);
    
    {
        std::lock_guard<std::mutex> lock(baseline_mutex_);
        current_baseline_ = snapshot;
    }
    
    // Save to disk
    std::string save_path = baseline_dir_ + "/current.baseline";
    return snapshot.save_to_file(save_path);
}

bool BaselineWatcher::load_baseline(const std::string& path) {
    auto snapshot = BaselineSnapshot::load_from_file(path);
    if (!snapshot) return false;
    
    std::lock_guard<std::mutex> lock(baseline_mutex_);
    current_baseline_ = std::move(*snapshot);
    return true;
}

bool BaselineWatcher::has_baseline() const {
    std::lock_guard<std::mutex> lock(baseline_mutex_);
    return current_baseline_.has_value();
}

std::vector<DriftEntry> BaselineWatcher::get_drift() {
    std::vector<DriftEntry> drifts;
    
    std::lock_guard<std::mutex> lock(baseline_mutex_);
    if (!current_baseline_) return drifts;
    
    // Build current state
    BaselineSnapshot current;
    std::vector<std::string> paths;
    {
        std::lock_guard<std::mutex> plock(paths_mutex_);
        paths.assign(baseline_paths_.begin(), baseline_paths_.end());
    }
    
    for (const auto& path : paths) {
        if (utils::file_exists(path)) {
            scan_directory(path, current);
        }
    }
    
    // Compare with baseline
    for (const auto& [path, baseline_node] : current_baseline_->nodes) {
        auto it = current.nodes.find(path);
        if (it == current.nodes.end()) {
            // File removed
            DriftEntry drift;
            drift.path = path;
            drift.type = DriftType::MissingFile;
            drift.expected_hash = baseline_node.hash;
            drift.detected_time = now_timestamp();
            drifts.push_back(drift);
        } else if (it->second.hash != baseline_node.hash) {
            // File modified
            DriftEntry drift;
            drift.path = path;
            drift.type = DriftType::HashMismatch;
            drift.expected_hash = baseline_node.hash;
            drift.actual_hash = it->second.hash;
            drift.detected_time = now_timestamp();
            drifts.push_back(drift);
        } else if (it->second.mode != baseline_node.mode) {
            // Permissions changed
            DriftEntry drift;
            drift.path = path;
            drift.type = DriftType::ModeMismatch;
            drift.expected_hash = baseline_node.hash;
            drift.actual_hash = it->second.hash;
            drift.detected_time = now_timestamp();
            drifts.push_back(drift);
        }
    }
    
    // Check for new files
    for (const auto& [path, current_node] : current.nodes) {
        if (current_baseline_->nodes.find(path) == current_baseline_->nodes.end()) {
            DriftEntry drift;
            drift.path = path;
            drift.type = DriftType::NewFile;
            drift.actual_hash = current_node.hash;
            drift.detected_time = now_timestamp();
            drifts.push_back(drift);
        }
    }
    
    return drifts;
}

std::optional<BaselineSnapshot> BaselineWatcher::get_current_baseline() const {
    std::lock_guard<std::mutex> lock(baseline_mutex_);
    return current_baseline_;
}

Timestamp BaselineWatcher::baseline_created_at() const {
    std::lock_guard<std::mutex> lock(baseline_mutex_);
    if (current_baseline_) {
        return current_baseline_->created_at;
    }
    return 0;
}

std::vector<std::string> BaselineWatcher::list_baselines() const {
    std::vector<std::string> baselines;
    
    auto entries = utils::list_directory(baseline_dir_);
    for (const auto& entry : entries) {
        if (utils::ends_with(entry, ".baseline")) {
            baselines.push_back(baseline_dir_ + "/" + entry);
        }
    }
    
    return baselines;
}

void BaselineWatcher::add_baseline_path(const std::string& path) {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    baseline_paths_.insert(path);
}

void BaselineWatcher::remove_baseline_path(const std::string& path) {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    baseline_paths_.erase(path);
}

std::vector<std::string> BaselineWatcher::get_baseline_paths() const {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    return std::vector<std::string>(baseline_paths_.begin(), baseline_paths_.end());
}

BaselineNode BaselineWatcher::build_node(const std::string& path) {
    BaselineNode node;
    node.path = path;
    
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) {
        return node;
    }
    
    node.is_directory = S_ISDIR(st.st_mode);
    node.size = st.st_size;
    node.mode = st.st_mode;
    node.owner = st.st_uid;
    node.mtime = st.st_mtime;
    
    if (!node.is_directory) {
        node.hash = utils::sha256_file(path);
    }
    
    return node;
}

HashValue BaselineWatcher::compute_directory_hash(const std::vector<std::string>& children) {
    std::string combined;
    for (const auto& child : children) {
        combined += child;
    }
    return utils::sha256_string(combined);
}

void BaselineWatcher::compute_diff(const BaselineNode& baseline,
                                   const BaselineNode& current,
                                   std::vector<DriftEntry>& diffs) {
    if (baseline.hash != current.hash) {
        DriftEntry drift;
        drift.path = baseline.path;
        drift.type = DriftType::HashMismatch;
        drift.expected_hash = baseline.hash;
        drift.actual_hash = current.hash;
        drift.detected_time = now_timestamp();
        diffs.push_back(drift);
    }
}

void BaselineWatcher::scan_directory(const std::string& path, BaselineSnapshot& snapshot) {
    DIR* dir = opendir(path.c_str());
    if (!dir) {
        // Might be a file
        if (utils::file_exists(path) && !utils::is_directory(path)) {
            BaselineNode node = build_node(path);
            snapshot.nodes[path] = node;
            snapshot.total_files++;
            snapshot.total_size += node.size;
        }
        return;
    }
    
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name = entry->d_name;
        if (name == "." || name == "..") continue;
        
        std::string full_path = path + "/" + name;
        
        BaselineNode node = build_node(full_path);
        snapshot.nodes[full_path] = node;
        
        if (!node.is_directory) {
            snapshot.total_files++;
            snapshot.total_size += node.size;
        } else {
            // Recurse into subdirectories (limit depth)
            static int depth = 0;
            if (depth < 5) {
                depth++;
                scan_directory(full_path, snapshot);
                depth--;
            }
        }
    }
    
    closedir(dir);
}

bool BaselineWatcher::verify_node(const BaselineNode& node) {
    if (!utils::file_exists(node.path)) {
        return false;
    }
    
    if (node.is_directory) {
        return utils::is_directory(node.path);
    }
    
    return utils::sha256_file(node.path) == node.hash;
}

} // namespace watchdog

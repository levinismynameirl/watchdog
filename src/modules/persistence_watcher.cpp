/**
 * CYBERSPEC WATCHDOG - Persistence Watcher Implementation
 */

#include "watchdog/modules/persistence_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <dirent.h>

namespace watchdog {

PersistenceWatcher::PersistenceWatcher()
    : ModuleBase(ModuleId::PersistenceWatcher, "persistence") {
    
    std::string home = utils::get_home_directory();
    
    launch_agent_dirs_ = {
        "/Library/LaunchAgents",
        home + "/Library/LaunchAgents"
    };
    
    launch_daemon_dirs_ = {
        "/Library/LaunchDaemons",
        "/System/Library/LaunchDaemons"
    };
}

PersistenceWatcher::~PersistenceWatcher() = default;

bool PersistenceWatcher::on_start() {
    // Initial scan
    rescan();
    return true;
}

void PersistenceWatcher::on_stop() {
    // Nothing special needed
}

void PersistenceWatcher::run_loop() {
    rescan();
    sleep_for(scan_interval_);
}

void PersistenceWatcher::rescan() {
    scan_launch_agents();
    scan_launch_daemons();
    scan_login_items();
    detect_multiple_persistence_same_binary();
}

void PersistenceWatcher::scan_launch_agents() {
    for (const auto& dir : launch_agent_dirs_) {
        scan_directory(dir, PersistenceType::LaunchAgent);
    }
}

void PersistenceWatcher::scan_launch_daemons() {
    for (const auto& dir : launch_daemon_dirs_) {
        scan_directory(dir, PersistenceType::LaunchDaemon);
    }
}

void PersistenceWatcher::scan_directory(const std::string& dir, PersistenceType type) {
    if (!utils::is_directory(dir)) {
        return;
    }
    
    DIR* d = opendir(dir.c_str());
    if (!d) {
        return;
    }
    
    std::unordered_set<std::string> current_entries;
    
    struct dirent* entry;
    while ((entry = readdir(d)) != nullptr) {
        std::string name = entry->d_name;
        
        // Skip hidden and non-plist files
        if (name[0] == '.' || !utils::ends_with(name, ".plist")) {
            continue;
        }
        
        std::string path = utils::join_path(dir, name);
        auto persistence_entry = parse_plist_file(path, type);
        
        if (persistence_entry) {
            std::string key = entry_key(*persistence_entry);
            current_entries.insert(key);
            
            std::lock_guard<std::mutex> lock(cache_mutex_);
            
            auto it = persistence_cache_.find(key);
            if (it == persistence_cache_.end()) {
                // New persistence entry
                PersistenceStateEntry state;
                state.entry = *persistence_entry;
                state.last_checked = now_timestamp();
                persistence_cache_[key] = state;
                
                detect_new_persistence(*persistence_entry);
            } else {
                // Check for modifications
                if (it->second.was_removed) {
                    // Reappeared after removal
                    detect_reappeared_persistence(*persistence_entry, it->second);
                    it->second.was_removed = false;
                } else if (persistence_entry->plist_hash != it->second.entry.plist_hash) {
                    // Modified
                    detect_modified_persistence(*persistence_entry, it->second);
                }
                
                it->second.entry = *persistence_entry;
                it->second.last_checked = now_timestamp();
            }
            
            // Track binary to persistence mapping
            if (!persistence_entry->program_hash.empty()) {
                binary_to_persistence_[persistence_entry->program_hash].push_back(key);
            }
        }
    }
    
    closedir(d);
    
    // Check for removed entries
    std::lock_guard<std::mutex> lock(cache_mutex_);
    for (auto& [key, state] : persistence_cache_) {
        if (state.entry.type == type && 
            utils::starts_with(state.entry.plist_path, dir) &&
            current_entries.find(key) == current_entries.end() &&
            !state.was_removed) {
            
            detect_removed_persistence(state);
            state.was_removed = true;
            state.removed_at = now_timestamp();
        }
    }
}

std::optional<PersistenceEntry> PersistenceWatcher::parse_plist_file(
    const std::string& path, PersistenceType type) {
    
    auto plist = utils::parse_plist_file(path);
    if (!plist) {
        return std::nullopt;
    }
    
    PersistenceEntry entry;
    entry.type = type;
    entry.plist_path = path;
    entry.plist_hash = utils::hash_file(path);
    entry.first_seen = now_timestamp();
    entry.last_modified = utils::file_mtime(path);
    
    // Get Label
    auto it = plist->find("Label");
    if (it != plist->end() && it->second) {
        entry.label = it->second->as_string();
    }
    
    // Get Program
    it = plist->find("Program");
    if (it != plist->end() && it->second) {
        entry.program_path = it->second->as_string();
    }
    
    // Get ProgramArguments
    it = plist->find("ProgramArguments");
    if (it != plist->end() && it->second && it->second->is_array()) {
        auto arr = it->second->as_array();
        for (const auto& arg : arr) {
            if (arg) {
                entry.program_args.push_back(arg->as_string());
            }
        }
        
        // If no Program, first arg is the program
        if (entry.program_path.empty() && !entry.program_args.empty()) {
            entry.program_path = entry.program_args[0];
        }
    }
    
    // Get RunAtLoad
    it = plist->find("RunAtLoad");
    if (it != plist->end() && it->second) {
        entry.run_at_load = it->second->as_bool();
    }
    
    // Get KeepAlive
    it = plist->find("KeepAlive");
    if (it != plist->end() && it->second) {
        entry.keep_alive = it->second->as_bool();
    }
    
    // Hash the program if it exists
    if (!entry.program_path.empty() && utils::file_exists(entry.program_path)) {
        entry.program_hash = utils::hash_file(entry.program_path);
    }
    
    if (entry.program_path.empty()) {
        return std::nullopt;
    }
    
    return entry;
}

void PersistenceWatcher::scan_login_items() {
    // macOS login items are stored in a more complex location
    // This is a simplified version
    
    std::string home = utils::get_home_directory();
    std::string login_items_path = home + "/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm";
    
    // Modern macOS uses a binary format, would need more complex parsing
    // For now, just note that we should monitor this location
}

void PersistenceWatcher::scan_cron_jobs() {
    // Scan user crontab
    // crontab -l would show user's cron jobs
}

void PersistenceWatcher::detect_new_persistence(const PersistenceEntry& entry) {
    Severity sev = Severity::Medium;
    
    // Higher severity for unsigned binaries
    if (!entry.program_hash.empty() && !utils::is_code_signed(entry.program_path)) {
        sev = Severity::High;
    }
    
    make_signal(SignalType::PersistenceAdded, sev)
        .summary("New persistence entry: " + entry.label)
        .details("Type: " + std::string(persistence_type_name(entry.type)) + 
                "\nProgram: " + entry.program_path +
                "\nPlist: " + entry.plist_path)
        .persistence(entry)
        .emit();
}

void PersistenceWatcher::detect_modified_persistence(
    const PersistenceEntry& entry,
    const PersistenceStateEntry& old_state) {
    
    std::string changes;
    
    if (entry.program_path != old_state.entry.program_path) {
        changes += "Program path changed from " + old_state.entry.program_path + 
                   " to " + entry.program_path + "\n";
    }
    
    if (entry.program_hash != old_state.entry.program_hash) {
        changes += "Program binary changed\n";
    }
    
    make_signal(SignalType::PersistenceModified, Severity::High)
        .summary("Persistence entry modified: " + entry.label)
        .details(changes + "Plist: " + entry.plist_path)
        .persistence(entry)
        .emit();
}

void PersistenceWatcher::detect_removed_persistence(const PersistenceStateEntry& old_state) {
    make_signal(SignalType::PersistenceRemoved, Severity::Low)
        .summary("Persistence entry removed: " + old_state.entry.label)
        .persistence(old_state.entry)
        .emit();
}

void PersistenceWatcher::detect_reappeared_persistence(
    const PersistenceEntry& entry,
    const PersistenceStateEntry& old_state) {
    
    auto removed_duration = now_timestamp() - old_state.removed_at;
    
    make_signal(SignalType::PersistenceReappeared, Severity::High)
        .summary("Persistence entry reappeared after removal: " + entry.label)
        .details("Entry was removed " + utils::format_relative_time(old_state.removed_at) +
                " and has now reappeared. This could indicate malware re-establishing persistence.")
        .persistence(entry)
        .confidence(0.85)
        .emit();
}

void PersistenceWatcher::detect_multiple_persistence_same_binary() {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    for (const auto& [hash, keys] : binary_to_persistence_) {
        if (keys.size() > 1) {
            // Same binary has multiple persistence entries
            auto it = persistence_cache_.find(keys[0]);
            if (it != persistence_cache_.end()) {
                std::string details = "Binary " + it->second.entry.program_path + 
                                     " has " + std::to_string(keys.size()) + 
                                     " persistence entries:\n";
                
                for (const auto& key : keys) {
                    auto entry_it = persistence_cache_.find(key);
                    if (entry_it != persistence_cache_.end()) {
                        details += "  - " + entry_it->second.entry.label + 
                                  " (" + entry_it->second.entry.plist_path + ")\n";
                    }
                }
                
                make_signal(SignalType::MultiplePersistenceSameBinary, Severity::High)
                    .summary("Multiple persistence entries for same binary")
                    .details(details)
                    .persistence(it->second.entry)
                    .emit();
            }
        }
    }
    
    // Clear for next scan
    binary_to_persistence_.clear();
}

std::string PersistenceWatcher::entry_key(const PersistenceEntry& entry) const {
    return std::to_string(static_cast<int>(entry.type)) + ":" + entry.plist_path;
}

std::vector<PersistenceEntry> PersistenceWatcher::get_all_entries() const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<PersistenceEntry> result;
    result.reserve(persistence_cache_.size());
    
    for (const auto& [key, state] : persistence_cache_) {
        if (!state.was_removed) {
            result.push_back(state.entry);
        }
    }
    
    return result;
}

std::vector<PersistenceEntry> PersistenceWatcher::get_entries_by_type(PersistenceType type) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<PersistenceEntry> result;
    
    for (const auto& [key, state] : persistence_cache_) {
        if (!state.was_removed && state.entry.type == type) {
            result.push_back(state.entry);
        }
    }
    
    return result;
}

std::vector<PersistenceEntry> PersistenceWatcher::get_entries_for_binary(
    const std::string& binary_path) const {
    
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<PersistenceEntry> result;
    
    for (const auto& [key, state] : persistence_cache_) {
        if (!state.was_removed && state.entry.program_path == binary_path) {
            result.push_back(state.entry);
        }
    }
    
    return result;
}

} // namespace watchdog

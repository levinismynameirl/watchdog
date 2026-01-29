/**
 * CYBERSPEC WATCHDOG - Process Watcher Implementation
 */

#include "watchdog/modules/process_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/timeline.hpp"
#include "watchdog/utils.hpp"
#include <sys/sysctl.h>
#include <libproc.h>

namespace watchdog {

ProcessWatcher::ProcessWatcher() 
    : ModuleBase(ModuleId::ProcessWatcher, "process") {
    
    // Load writable locations from config
    writable_locations_ = config().get_string_list(config_keys::PROCESS_WRITABLE_LOCATIONS);
    if (writable_locations_.empty()) {
        writable_locations_ = utils::get_default_writable_locations();
    }
    
    poll_interval_ = std::chrono::milliseconds{
        config().get_int(config_keys::PROCESS_POLL_INTERVAL_MS, 500)
    };
}

ProcessWatcher::~ProcessWatcher() = default;

bool ProcessWatcher::on_start() {
    // Initial process enumeration
    refresh_process_list();
    return true;
}

void ProcessWatcher::on_stop() {
    // Nothing special needed
}

void ProcessWatcher::run_loop() {
    detect_new_processes();
    detect_exited_processes();
    
    sleep_for(poll_interval_);
}

std::vector<ProcessId> ProcessWatcher::enumerate_pids() {
    return utils::get_all_pids();
}

ProcessInfo ProcessWatcher::gather_process_info(ProcessId pid) {
    return utils::get_process_info(pid);
}

void ProcessWatcher::refresh_process_list() {
    auto pids = enumerate_pids();
    
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    for (ProcessId pid : pids) {
        if (process_cache_.find(pid) == process_cache_.end()) {
            auto info = gather_process_info(pid);
            if (info.is_valid()) {
                ProcessCacheEntry entry;
                entry.info = info;
                entry.first_seen = now_timestamp();
                process_cache_[pid] = entry;
                
                // Track known hashes
                if (!info.binary_hash.empty()) {
                    known_hashes_.insert(info.binary_hash);
                }
            }
        }
    }
}

void ProcessWatcher::detect_new_processes() {
    auto pids = enumerate_pids();
    
    for (ProcessId pid : pids) {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        
        if (process_cache_.find(pid) == process_cache_.end()) {
            auto info = gather_process_info(pid);
            if (!info.is_valid()) continue;
            
            ProcessCacheEntry entry;
            entry.info = info;
            entry.first_seen = now_timestamp();
            
            // Check if this is a first-seen binary
            bool is_first_seen = false;
            if (!info.binary_hash.empty()) {
                is_first_seen = known_hashes_.find(info.binary_hash) == known_hashes_.end();
                known_hashes_.insert(info.binary_hash);
                
                // Also check timeline
                if (!is_first_seen) {
                    is_first_seen = get_timeline().is_first_seen_binary(info.binary_hash);
                    if (is_first_seen) {
                        get_timeline().record_first_seen(info.binary_hash, info.path);
                    }
                }
            }
            
            process_cache_[pid] = entry;
            
            // Emit process created signal
            make_signal(SignalType::ProcessCreated, Severity::Info)
                .summary("Process created: " + info.name)
                .process(info)
                .emit();
            
            // Check for suspicious characteristics
            check_for_suspicious_execution(info);
            
            // First-seen binary
            if (is_first_seen && !entry.notified_first_seen) {
                make_signal(SignalType::ProcessFirstSeen, Severity::Low)
                    .summary("First-seen binary executed: " + info.path)
                    .process(info)
                    .emit();
                entry.notified_first_seen = true;
            }
            
            // Unsigned binary
            if (!info.is_signed && !entry.notified_unsigned) {
                if (config().get_bool(config_keys::PROCESS_TRACK_UNSIGNED, true)) {
                    make_signal(SignalType::ProcessUnsigned, Severity::Low)
                        .summary("Unsigned binary executed: " + info.path)
                        .process(info)
                        .emit();
                    entry.notified_unsigned = true;
                }
            }
            
            // Check write-chmod-exec pattern
            check_write_chmod_exec(info);
        }
    }
}

void ProcessWatcher::detect_exited_processes() {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<ProcessId> exited;
    
    for (const auto& [pid, entry] : process_cache_) {
        if (!utils::is_process_running(pid)) {
            exited.push_back(pid);
            
            make_signal(SignalType::ProcessExited, Severity::Info)
                .summary("Process exited: " + entry.info.name)
                .process(entry.info)
                .emit();
        }
    }
    
    for (ProcessId pid : exited) {
        process_cache_.erase(pid);
    }
}

void ProcessWatcher::check_for_suspicious_execution(const ProcessInfo& proc) {
    // Check if executed from writable location
    if (is_writable_location(proc.path)) {
        make_signal(SignalType::ProcessExecFromWritable, Severity::Medium)
            .summary("Binary executed from writable location: " + proc.path)
            .details("Process " + proc.name + " (PID " + std::to_string(proc.pid) + 
                    ") executed from a writable location that is commonly used for malware staging.")
            .process(proc)
            .emit();
    }
}

void ProcessWatcher::check_write_chmod_exec(const ProcessInfo& proc) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    // Check recent file writes for this path
    auto now = now_timestamp();
    auto cutoff = now - 60000; // 60 seconds
    
    for (auto it = recent_writes_.begin(); it != recent_writes_.end(); ) {
        if (it->write_time < cutoff) {
            it = recent_writes_.erase(it);
            continue;
        }
        
        if (it->path == proc.path && it->made_executable) {
            make_signal(SignalType::ProcessWriteChmodExec, Severity::High)
                .summary("Write-chmod-exec pattern detected: " + proc.path)
                .details("File was written, made executable, and executed within " +
                        std::to_string((now - it->write_time) / 1000) + " seconds. " +
                        "This is a common malware dropper pattern.")
                .process(proc)
                .confidence(0.9)
                .emit();
            
            it = recent_writes_.erase(it);
            return;
        }
        
        ++it;
    }
}

bool ProcessWatcher::is_writable_location(const std::string& path) const {
    for (const auto& loc : writable_locations_) {
        if (utils::starts_with(path, loc)) {
            return true;
        }
    }
    return utils::is_writable_location(path);
}

void ProcessWatcher::record_file_write(const std::string& path) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    // Check if already tracking this path
    for (auto& record : recent_writes_) {
        if (record.path == path) {
            record.write_time = now_timestamp();
            return;
        }
    }
    
    FileWriteRecord record;
    record.path = path;
    record.write_time = now_timestamp();
    recent_writes_.push_back(record);
    
    // Limit size
    while (recent_writes_.size() > 1000) {
        recent_writes_.pop_front();
    }
}

void ProcessWatcher::record_chmod_exec(const std::string& path) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    for (auto& record : recent_writes_) {
        if (record.path == path) {
            record.chmod_time = now_timestamp();
            record.made_executable = true;
            return;
        }
    }
}

std::vector<ProcessInfo> ProcessWatcher::get_process_list() const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<ProcessInfo> result;
    result.reserve(process_cache_.size());
    
    for (const auto& [pid, entry] : process_cache_) {
        result.push_back(entry.info);
    }
    
    return result;
}

std::optional<ProcessInfo> ProcessWatcher::get_process(ProcessId pid) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    auto it = process_cache_.find(pid);
    if (it != process_cache_.end()) {
        return it->second.info;
    }
    return std::nullopt;
}

std::vector<ProcessInfo> ProcessWatcher::get_lineage(ProcessId pid) const {
    std::vector<ProcessInfo> lineage;
    
    ProcessId current = pid;
    std::unordered_set<ProcessId> seen;
    
    while (current > 1 && seen.find(current) == seen.end()) {
        seen.insert(current);
        
        auto info = get_process(current);
        if (!info) {
            // Try to get info for processes not in cache
            auto fresh_info = utils::get_process_info(current);
            if (fresh_info.is_valid()) {
                lineage.push_back(fresh_info);
                current = fresh_info.ppid;
            } else {
                break;
            }
        } else {
            lineage.push_back(*info);
            current = info->ppid;
        }
    }
    
    return lineage;
}

std::vector<ProcessId> ProcessWatcher::get_children(ProcessId pid) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    std::vector<ProcessId> children;
    for (const auto& [child_pid, entry] : process_cache_) {
        if (entry.info.ppid == pid) {
            children.push_back(child_pid);
        }
    }
    
    return children;
}

bool ProcessWatcher::is_first_seen(const HashValue& hash) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    return known_hashes_.find(hash) == known_hashes_.end();
}

} // namespace watchdog

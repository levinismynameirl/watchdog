/**
 * CYBERSPEC WATCHDOG - Filesystem Watcher Implementation
 */

#include "watchdog/modules/filesystem_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <fstream>

namespace watchdog {

FilesystemWatcher::FilesystemWatcher()
    : ModuleBase(ModuleId::FilesystemWatcher, "filesystem") {
    
    // Load watch paths from config
    watch_paths_ = config().get_string_list(config_keys::FS_WATCH_PATHS);
    if (watch_paths_.empty()) {
        watch_paths_ = {
            "/Applications",
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            utils::get_home_directory() + "/Library/LaunchAgents"
        };
    }
}

FilesystemWatcher::~FilesystemWatcher() {
    teardown_fsevents();
}

bool FilesystemWatcher::on_start() {
    return setup_fsevents();
}

void FilesystemWatcher::on_stop() {
    teardown_fsevents();
}

void FilesystemWatcher::run_loop() {
    // FSEvents runs on its own thread via CFRunLoop
    // This loop just keeps the module alive and processes periodic tasks
    sleep_for(std::chrono::seconds{1});
}

bool FilesystemWatcher::setup_fsevents() {
    if (watch_paths_.empty()) {
        return false;
    }
    
    // Create CFArray of paths to watch
    std::vector<CFStringRef> cf_paths;
    cf_paths.reserve(watch_paths_.size());
    
    for (const auto& path : watch_paths_) {
        CFStringRef cf_path = CFStringCreateWithCString(
            kCFAllocatorDefault,
            path.c_str(),
            kCFStringEncodingUTF8
        );
        if (cf_path) {
            cf_paths.push_back(cf_path);
        }
    }
    
    if (cf_paths.empty()) {
        return false;
    }
    
    CFArrayRef paths_array = CFArrayCreate(
        kCFAllocatorDefault,
        reinterpret_cast<const void**>(cf_paths.data()),
        cf_paths.size(),
        &kCFTypeArrayCallBacks
    );
    
    // Release individual strings
    for (CFStringRef cf_path : cf_paths) {
        CFRelease(cf_path);
    }
    
    if (!paths_array) {
        return false;
    }
    
    // Create context
    FSEventStreamContext context = {0, this, nullptr, nullptr, nullptr};
    
    // Create stream
    event_stream_ = FSEventStreamCreate(
        kCFAllocatorDefault,
        &FilesystemWatcher::fs_event_callback,
        &context,
        paths_array,
        kFSEventStreamEventIdSinceNow,
        1.0, // Latency in seconds
        kFSEventStreamCreateFlagFileEvents | 
        kFSEventStreamCreateFlagNoDefer |
        kFSEventStreamCreateFlagWatchRoot
    );
    
    CFRelease(paths_array);
    
    if (!event_stream_) {
        return false;
    }
    
    // Start run loop thread
    run_loop_running_ = true;
    run_loop_thread_ = std::thread([this]() {
        run_loop_ = CFRunLoopGetCurrent();
        
        FSEventStreamScheduleWithRunLoop(
            event_stream_,
            run_loop_,
            kCFRunLoopDefaultMode
        );
        
        if (!FSEventStreamStart(event_stream_)) {
            run_loop_running_ = false;
            return;
        }
        
        while (run_loop_running_.load()) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, true);
        }
        
        FSEventStreamStop(event_stream_);
        FSEventStreamInvalidate(event_stream_);
    });
    
    return true;
}

void FilesystemWatcher::teardown_fsevents() {
    run_loop_running_ = false;
    
    if (run_loop_) {
        CFRunLoopStop(run_loop_);
    }
    
    if (run_loop_thread_.joinable()) {
        run_loop_thread_.join();
    }
    
    if (event_stream_) {
        FSEventStreamRelease(event_stream_);
        event_stream_ = nullptr;
    }
    
    run_loop_ = nullptr;
}

void FilesystemWatcher::fs_event_callback(
    ConstFSEventStreamRef /*stream*/,
    void* context,
    size_t num_events,
    void* event_paths,
    const FSEventStreamEventFlags* event_flags,
    const FSEventStreamEventId* /*event_ids*/) {
    
    FilesystemWatcher* watcher = static_cast<FilesystemWatcher*>(context);
    char** paths = static_cast<char**>(event_paths);
    
    for (size_t i = 0; i < num_events; ++i) {
        watcher->handle_fs_event(paths[i], event_flags[i]);
    }
}

void FilesystemWatcher::handle_fs_event(const std::string& path, FSEventStreamEventFlags flags) {
    // Determine event type
    FileEventType event_type;
    
    if (flags & kFSEventStreamEventFlagItemCreated) {
        event_type = FileEventType::Created;
    } else if (flags & kFSEventStreamEventFlagItemRemoved) {
        event_type = FileEventType::Deleted;
    } else if (flags & kFSEventStreamEventFlagItemRenamed) {
        event_type = FileEventType::Renamed;
    } else if (flags & kFSEventStreamEventFlagItemModified) {
        event_type = FileEventType::Modified;
    } else if (flags & kFSEventStreamEventFlagItemChangeOwner ||
               flags & kFSEventStreamEventFlagItemXattrMod) {
        event_type = FileEventType::AttributeChanged;
    } else {
        return; // Not an event we care about
    }
    
    // Skip directories
    if (flags & kFSEventStreamEventFlagItemIsDir) {
        return;
    }
    
    // Analyze the file
    FileInfo file_info = analyze_file(path);
    
    // Get old state if exists
    std::optional<FileStateEntry> old_state;
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = file_cache_.find(path);
        if (it != file_cache_.end()) {
            old_state = it->second;
        }
    }
    
    // Emit appropriate signals
    switch (event_type) {
        case FileEventType::Created:
            make_signal(SignalType::FileCreated, Severity::Info)
                .summary("File created: " + path)
                .file(file_info)
                .emit();
            
            // Check if binary in writable location
            if (file_info.is_executable && utils::is_writable_location(path)) {
                make_signal(SignalType::BinaryWrittenToWritable, Severity::Medium)
                    .summary("Binary written to writable location: " + path)
                    .file(file_info)
                    .emit();
            }
            break;
            
        case FileEventType::Modified:
            make_signal(SignalType::FileModified, Severity::Info)
                .summary("File modified: " + path)
                .file(file_info)
                .emit();
            
            // Check for binary replacement
            if (old_state && file_info.is_executable) {
                check_binary_replacement(path, *old_state);
            }
            break;
            
        case FileEventType::Deleted:
            make_signal(SignalType::FileDeleted, Severity::Info)
                .summary("File deleted: " + path)
                .file(file_info)
                .emit();
            break;
            
        default:
            break;
    }
    
    // Update cache
    update_file_state(path);
}

FileInfo FilesystemWatcher::analyze_file(const std::string& path) {
    FileInfo info;
    info.path = path;
    
    if (!utils::file_exists(path)) {
        return info;
    }
    
    info.size = utils::file_size(path);
    info.mtime = utils::file_mtime(path);
    info.is_executable = utils::is_executable(path);
    
    // Hash if configured and file is binary
    if (config().get_bool(config_keys::FS_HASH_NEW_BINARIES, true)) {
        if (info.is_executable || is_binary_file(path)) {
            info.hash = utils::hash_file(path);
            info.is_signed = utils::is_code_signed(path);
            if (info.is_signed) {
                info.signing_id = utils::get_signing_identity(path);
            }
        }
    }
    
    return info;
}

bool FilesystemWatcher::is_binary_file(const std::string& path) {
    // Check for Mach-O magic number
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return false;
    }
    
    uint32_t magic = 0;
    file.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    
    if (!file) {
        return false;
    }
    
    // Check for Mach-O signatures
    return magic == MH_MAGIC ||
           magic == MH_MAGIC_64 ||
           magic == MH_CIGAM ||
           magic == MH_CIGAM_64 ||
           magic == FAT_MAGIC ||
           magic == FAT_CIGAM;
}

void FilesystemWatcher::update_file_state(const std::string& path) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    if (!utils::file_exists(path)) {
        file_cache_.erase(path);
        return;
    }
    
    FileStateEntry entry;
    entry.path = path;
    entry.size = utils::file_size(path);
    entry.mtime = utils::file_mtime(path);
    entry.is_binary = is_binary_file(path);
    
    if (entry.is_binary) {
        entry.hash = utils::hash_file(path);
        entry.is_signed = utils::is_code_signed(path);
    }
    
    auto it = file_cache_.find(path);
    if (it == file_cache_.end()) {
        entry.first_seen = now_timestamp();
    } else {
        entry.first_seen = it->second.first_seen;
    }
    
    file_cache_[path] = entry;
}

void FilesystemWatcher::check_binary_replacement(const std::string& path, 
                                                  const FileStateEntry& old_state) {
    if (!old_state.is_binary) {
        return;
    }
    
    // Calculate new hash
    HashValue new_hash = utils::hash_file(path);
    
    if (new_hash != old_state.hash) {
        FileInfo file_info = analyze_file(path);
        
        make_signal(SignalType::BinaryReplaced, Severity::High)
            .summary("Binary replaced: " + path)
            .details("Hash changed from " + old_state.hash + " to " + new_hash)
            .file(file_info)
            .confidence(0.95)
            .emit();
    }
}

void FilesystemWatcher::add_watch_path(const std::string& path) {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    
    for (const auto& existing : watch_paths_) {
        if (existing == path) {
            return;
        }
    }
    
    watch_paths_.push_back(path);
    
    // Would need to restart FSEvents to add new path
    // For now, just track it
}

void FilesystemWatcher::remove_watch_path(const std::string& path) {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    
    watch_paths_.erase(
        std::remove(watch_paths_.begin(), watch_paths_.end(), path),
        watch_paths_.end()
    );
}

std::vector<std::string> FilesystemWatcher::get_watch_paths() const {
    std::lock_guard<std::mutex> lock(paths_mutex_);
    return watch_paths_;
}

std::optional<FileStateEntry> FilesystemWatcher::get_file_state(const std::string& path) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    auto it = file_cache_.find(path);
    if (it != file_cache_.end()) {
        return it->second;
    }
    return std::nullopt;
}

void FilesystemWatcher::rescan_path(const std::string& path) {
    update_file_state(path);
}

} // namespace watchdog

/**
 * CYBERSPEC WATCHDOG - Process Utilities Implementation
 */

#include "watchdog/utils.hpp"
#include <sys/sysctl.h>
#include <sys/proc_info.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <pwd.h>
#include <unistd.h>
#include <Security/Security.h>
#include <cstring>
#include <iomanip>

namespace watchdog::utils {

// -----------------------------------------------------------------------------
// Process Operations
// -----------------------------------------------------------------------------

std::vector<ProcessId> get_all_pids() {
    std::vector<ProcessId> pids;
    
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;
    
    if (sysctl(mib, 4, nullptr, &size, nullptr, 0) < 0) {
        return pids;
    }
    
    std::vector<kinfo_proc> procs(size / sizeof(kinfo_proc));
    if (sysctl(mib, 4, procs.data(), &size, nullptr, 0) < 0) {
        return pids;
    }
    
    size_t count = size / sizeof(kinfo_proc);
    pids.reserve(count);
    
    for (size_t i = 0; i < count; ++i) {
        pids.push_back(procs[i].kp_proc.p_pid);
    }
    
    return pids;
}

std::string get_process_path(ProcessId pid) {
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(pid, path, sizeof(path)) <= 0) {
        return "";
    }
    return path;
}

std::string get_process_name(ProcessId pid) {
    char name[MAXCOMLEN + 1];
    if (proc_name(pid, name, sizeof(name)) <= 0) {
        return "";
    }
    return name;
}

std::string get_process_cmdline(ProcessId pid) {
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t size = 0;
    
    if (sysctl(mib, 3, nullptr, &size, nullptr, 0) < 0) {
        return "";
    }
    
    std::vector<char> buffer(size);
    if (sysctl(mib, 3, buffer.data(), &size, nullptr, 0) < 0) {
        return "";
    }
    
    // Skip argc
    if (size < sizeof(int)) {
        return "";
    }
    
    // Extract command line
    const char* p = buffer.data() + sizeof(int);
    const char* end = buffer.data() + size;
    
    // Skip executable path
    while (p < end && *p != '\0') ++p;
    while (p < end && *p == '\0') ++p;
    
    // Collect arguments
    std::string cmdline;
    while (p < end) {
        if (*p == '\0') {
            if (p + 1 < end && *(p + 1) != '\0') {
                cmdline += ' ';
            } else {
                break;
            }
        } else {
            cmdline += *p;
        }
        ++p;
    }
    
    return cmdline;
}

ProcessId get_parent_pid(ProcessId pid) {
    struct kinfo_proc info;
    size_t size = sizeof(info);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    
    if (sysctl(mib, 4, &info, &size, nullptr, 0) < 0) {
        return 0;
    }
    
    return info.kp_eproc.e_ppid;
}

UserId get_process_uid(ProcessId pid) {
    struct kinfo_proc info;
    size_t size = sizeof(info);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    
    if (sysctl(mib, 4, &info, &size, nullptr, 0) < 0) {
        return 0;
    }
    
    return info.kp_eproc.e_ucred.cr_uid;
}

bool is_process_running(ProcessId pid) {
    return kill(pid, 0) == 0;
}

ProcessInfo get_process_info(ProcessId pid) {
    ProcessInfo info;
    info.pid = pid;
    info.path = get_process_path(pid);
    info.name = get_process_name(pid);
    info.cmdline = get_process_cmdline(pid);
    info.ppid = get_parent_pid(pid);
    info.uid = get_process_uid(pid);
    info.start_time = now_timestamp(); // Simplified
    
    if (!info.path.empty()) {
        info.binary_hash = hash_file(info.path);
        info.is_signed = is_code_signed(info.path);
        if (info.is_signed) {
            info.signing_id = get_signing_identity(info.path);
            info.team_id = get_team_id(info.path);
        }
    }
    
    return info;
}

// -----------------------------------------------------------------------------
// Code Signing
// -----------------------------------------------------------------------------

bool is_code_signed(const std::string& path) {
    SecStaticCodeRef code = nullptr;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(path.c_str()),
        path.length(),
        false
    );
    
    if (!url) {
        return false;
    }
    
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    
    if (status != errSecSuccess || !code) {
        return false;
    }
    
    status = SecStaticCodeCheckValidity(code, kSecCSBasicValidateOnly, nullptr);
    CFRelease(code);
    
    return status == errSecSuccess;
}

std::string get_signing_identity(const std::string& path) {
    SecStaticCodeRef code = nullptr;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(path.c_str()),
        path.length(),
        false
    );
    
    if (!url) {
        return "";
    }
    
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    
    if (status != errSecSuccess || !code) {
        return "";
    }
    
    CFDictionaryRef info = nullptr;
    status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    
    if (status != errSecSuccess || !info) {
        return "";
    }
    
    std::string identity;
    CFStringRef id_ref = static_cast<CFStringRef>(
        CFDictionaryGetValue(info, kSecCodeInfoIdentifier)
    );
    
    if (id_ref) {
        char buffer[256];
        if (CFStringGetCString(id_ref, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
            identity = buffer;
        }
    }
    
    CFRelease(info);
    return identity;
}

std::string get_team_id(const std::string& path) {
    SecStaticCodeRef code = nullptr;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(path.c_str()),
        path.length(),
        false
    );
    
    if (!url) {
        return "";
    }
    
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    
    if (status != errSecSuccess || !code) {
        return "";
    }
    
    CFDictionaryRef info = nullptr;
    status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    
    if (status != errSecSuccess || !info) {
        return "";
    }
    
    std::string team_id;
    CFStringRef team_ref = static_cast<CFStringRef>(
        CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier)
    );
    
    if (team_ref) {
        char buffer[64];
        if (CFStringGetCString(team_ref, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
            team_id = buffer;
        }
    }
    
    CFRelease(info);
    return team_id;
}

bool verify_code_signature(const std::string& path) {
    SecStaticCodeRef code = nullptr;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(path.c_str()),
        path.length(),
        false
    );
    
    if (!url) {
        return false;
    }
    
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    
    if (status != errSecSuccess || !code) {
        return false;
    }
    
    // Full validation
    status = SecStaticCodeCheckValidity(code, kSecCSCheckAllArchitectures, nullptr);
    CFRelease(code);
    
    return status == errSecSuccess;
}

} // namespace watchdog::utils

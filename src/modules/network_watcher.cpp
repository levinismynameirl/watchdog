/**
 * CYBERSPEC WATCHDOG - Network Watcher Implementation
 */

#include "watchdog/modules/network_watcher.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <libproc.h>
#include <cstring>
#include <cmath>

namespace watchdog {

NetworkWatcher::NetworkWatcher()
    : ModuleBase(ModuleId::NetworkWatcher, "network") {
    
    poll_interval_ = std::chrono::milliseconds{
        config().get_int(config_keys::NET_POLL_INTERVAL_MS, 2000)
    };
    
    beacon_min_samples_ = config().get_int(config_keys::NET_BEACON_MIN_INTERVALS, 5);
    
    // Known applications that legitimately use network
    expected_network_apps_ = {
        "com.apple.Safari",
        "com.google.Chrome",
        "com.mozilla.Firefox",
        "com.apple.mail",
        "com.apple.AppStore",
        "com.apple.softwareupdate",
        "com.apple.nsurlsessiond",
        "com.apple.cloudd",
        "com.apple.iCloudHelper"
    };
}

NetworkWatcher::~NetworkWatcher() = default;

bool NetworkWatcher::on_start() {
    return true;
}

void NetworkWatcher::on_stop() {
    // Nothing special
}

void NetworkWatcher::run_loop() {
    auto connections = enumerate_connections();
    
    // Track current connection keys
    std::unordered_set<std::string> current_keys;
    
    for (const auto& conn : connections) {
        std::string key = connection_key(conn);
        current_keys.insert(key);
        
        std::lock_guard<std::mutex> lock(connections_mutex_);
        
        auto it = active_connections_.find(key);
        if (it == active_connections_.end()) {
            // New connection
            active_connections_[key] = conn;
            process_new_connection(conn);
        }
        
        // Update connection history
        auto hist_it = connection_history_.find(key);
        if (hist_it == connection_history_.end()) {
            ConnectionHistoryEntry history;
            history.conn = conn;
            history.connection_times.push_back(now_timestamp());
            connection_history_[key] = history;
        } else {
            hist_it->second.connection_times.push_back(now_timestamp());
            
            // Limit history size
            while (hist_it->second.connection_times.size() > 100) {
                hist_it->second.connection_times.erase(
                    hist_it->second.connection_times.begin()
                );
            }
        }
    }
    
    // Check for closed connections
    {
        std::lock_guard<std::mutex> lock(connections_mutex_);
        std::vector<std::string> closed;
        
        for (const auto& [key, conn] : active_connections_) {
            if (current_keys.find(key) == current_keys.end()) {
                closed.push_back(key);
            }
        }
        
        for (const auto& key : closed) {
            process_closed_connection(key);
            active_connections_.erase(key);
        }
    }
    
    // Periodic beacon analysis
    if (config().get_bool(config_keys::NET_BEACON_DETECTION_ENABLED, true)) {
        analyze_beacon_patterns();
    }
    
    sleep_for(poll_interval_);
}

std::vector<NetworkConnection> NetworkWatcher::enumerate_connections() {
    std::vector<NetworkConnection> connections;
    
    // Get all TCP connections using proc_pidinfo
    auto pids = utils::get_all_pids();
    
    for (ProcessId pid : pids) {
        // Get file descriptors for this process
        int buffer_size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
        if (buffer_size <= 0) continue;
        
        std::vector<proc_fdinfo> fds(buffer_size / sizeof(proc_fdinfo));
        int actual_size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), buffer_size);
        if (actual_size <= 0) continue;
        
        int fd_count = actual_size / sizeof(proc_fdinfo);
        
        for (int i = 0; i < fd_count; ++i) {
            if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            
            socket_fdinfo socket_info;
            int info_size = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO,
                                           &socket_info, sizeof(socket_info));
            
            if (info_size != sizeof(socket_info)) continue;
            
            // Only interested in TCP/UDP
            if (socket_info.psi.soi_family != AF_INET && 
                socket_info.psi.soi_family != AF_INET6) continue;
            
            if (socket_info.psi.soi_kind != SOCKINFO_TCP &&
                socket_info.psi.soi_kind != SOCKINFO_IN) continue;
            
            NetworkConnection conn;
            conn.pid = pid;
            conn.process_name = utils::get_process_name(pid);
            conn.first_seen = now_timestamp();
            conn.last_seen = now_timestamp();
            
            if (socket_info.psi.soi_kind == SOCKINFO_TCP) {
                conn.protocol = "tcp";
                
                auto& tcp = socket_info.psi.soi_proto.pri_tcp;
                
                // Local address
                if (socket_info.psi.soi_family == AF_INET) {
                    char addr[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4,
                             addr, sizeof(addr));
                    conn.local_addr = addr;
                    conn.local_port = ntohs(tcp.tcpsi_ini.insi_lport);
                    
                    inet_ntop(AF_INET, &tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4,
                             addr, sizeof(addr));
                    conn.remote_addr = addr;
                    conn.remote_port = ntohs(tcp.tcpsi_ini.insi_fport);
                } else {
                    char addr[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, &tcp.tcpsi_ini.insi_laddr.ina_6,
                             addr, sizeof(addr));
                    conn.local_addr = addr;
                    conn.local_port = ntohs(tcp.tcpsi_ini.insi_lport);
                    
                    inet_ntop(AF_INET6, &tcp.tcpsi_ini.insi_faddr.ina_6,
                             addr, sizeof(addr));
                    conn.remote_addr = addr;
                    conn.remote_port = ntohs(tcp.tcpsi_ini.insi_fport);
                }
                
                // Connection state
                switch (tcp.tcpsi_state) {
                    case TSI_S_ESTABLISHED:
                        conn.state = ConnectionState::Established;
                        break;
                    case TSI_S_LISTEN:
                        conn.state = ConnectionState::Listen;
                        break;
                    case TSI_S_CLOSED:
                        conn.state = ConnectionState::Closed;
                        break;
                    case TSI_S_TIME_WAIT:
                        conn.state = ConnectionState::TimeWait;
                        break;
                    default:
                        conn.state = ConnectionState::Other;
                }
            }
            
            // Skip connections without remote address (listening sockets)
            if (conn.remote_addr.empty() || conn.remote_addr == "0.0.0.0" ||
                conn.remote_addr == "::") {
                continue;
            }
            
            conn.direction = ConnectionDirection::Outbound;
            
            connections.push_back(conn);
        }
    }
    
    return connections;
}

void NetworkWatcher::process_new_connection(const NetworkConnection& conn) {
    make_signal(SignalType::ConnectionEstablished, Severity::Info)
        .summary("Connection: " + conn.process_name + " -> " + 
                conn.remote_addr + ":" + std::to_string(conn.remote_port))
        .network(conn)
        .emit();
    
    // Check if this is an unexpected connection
    check_unexpected_connection(conn);
    
    // Update process profile
    update_process_profile(conn);
    
    // Check if connection to new IP
    {
        std::lock_guard<std::mutex> lock(profiles_mutex_);
        auto it = process_profiles_.find(conn.pid);
        if (it != process_profiles_.end()) {
            if (it->second.known_ips.find(conn.remote_addr) == it->second.known_ips.end()) {
                make_signal(SignalType::ConnectionToNewIP, Severity::Low)
                    .summary(conn.process_name + " connected to new IP: " + conn.remote_addr)
                    .network(conn)
                    .emit();
            }
        }
    }
}

void NetworkWatcher::process_closed_connection(const std::string& /*conn_key*/) {
    // Could emit a signal for closed connections if needed
}

void NetworkWatcher::check_unexpected_connection(const NetworkConnection& conn) {
    // Check if process is expected to make network connections
    if (!is_expected_network_process(conn.process_name)) {
        std::string process_path = utils::get_process_path(conn.pid);
        
        // Don't alert on system processes
        if (!utils::starts_with(process_path, "/System/") &&
            !utils::starts_with(process_path, "/usr/")) {
            
            make_signal(SignalType::UnexpectedAppConnection, Severity::Medium)
                .summary("Unexpected network connection from " + conn.process_name)
                .details("Process " + process_path + " initiated connection to " +
                        conn.remote_addr + ":" + std::to_string(conn.remote_port))
                .network(conn)
                .emit();
        }
    }
}

void NetworkWatcher::analyze_beacon_patterns() {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    for (auto& [key, history] : connection_history_) {
        if (history.beacon_detected) continue;
        if (history.connection_times.size() < beacon_min_samples_) continue;
        
        if (is_beacon_like(history)) {
            history.beacon_detected = true;
            
            make_signal(SignalType::BeaconLikeBehavior, Severity::High)
                .summary("Beacon-like behavior detected: " + history.conn.process_name)
                .details("Process is making regular connections (~" + 
                        std::to_string(static_cast<int>(history.beacon_interval_secs)) +
                        "s intervals) to " + history.conn.remote_addr)
                .network(history.conn)
                .confidence(0.8)
                .emit();
        }
    }
}

bool NetworkWatcher::is_beacon_like(const ConnectionHistoryEntry& history) {
    const auto& times = history.connection_times;
    if (times.size() < beacon_min_samples_) return false;
    
    // Calculate intervals between connections
    std::vector<double> intervals;
    for (size_t i = 1; i < times.size(); ++i) {
        intervals.push_back(static_cast<double>(times[i] - times[i-1]) / 1000.0);
    }
    
    // Calculate mean interval
    double sum = 0;
    for (double interval : intervals) {
        sum += interval;
    }
    double mean = sum / intervals.size();
    
    // Calculate standard deviation
    double sq_sum = 0;
    for (double interval : intervals) {
        sq_sum += (interval - mean) * (interval - mean);
    }
    double std_dev = std::sqrt(sq_sum / intervals.size());
    
    // Coefficient of variation (lower = more regular)
    double cv = std_dev / mean;
    
    // Beacon-like if:
    // 1. Mean interval is between 30 seconds and 1 hour
    // 2. Coefficient of variation is low (regular intervals)
    if (mean >= 30.0 && mean <= 3600.0 && cv < 0.2) {
        return true;
    }
    
    return false;
}

void NetworkWatcher::update_process_profile(const NetworkConnection& conn) {
    std::lock_guard<std::mutex> lock(profiles_mutex_);
    
    auto& profile = process_profiles_[conn.pid];
    
    if (profile.pid == 0) {
        profile.pid = conn.pid;
        profile.process_name = conn.process_name;
        profile.process_path = utils::get_process_path(conn.pid);
        profile.first_activity = now_timestamp();
        profile.is_expected_network_user = is_expected_network_process(conn.process_name);
    }
    
    profile.known_ips.insert(conn.remote_addr);
    profile.total_connections++;
    profile.last_activity = now_timestamp();
}

bool NetworkWatcher::is_expected_network_process(const std::string& process_name) const {
    // Check if in expected list
    if (expected_network_apps_.find(process_name) != expected_network_apps_.end()) {
        return true;
    }
    
    // Common patterns for network-using apps
    std::string lower = utils::to_lower(process_name);
    return utils::contains(lower, "browser") ||
           utils::contains(lower, "safari") ||
           utils::contains(lower, "chrome") ||
           utils::contains(lower, "firefox") ||
           utils::contains(lower, "mail") ||
           utils::contains(lower, "update") ||
           utils::contains(lower, "sync") ||
           utils::contains(lower, "cloud");
}

std::string NetworkWatcher::connection_key(const NetworkConnection& conn) const {
    return std::to_string(conn.pid) + ":" + 
           conn.remote_addr + ":" + 
           std::to_string(conn.remote_port);
}

std::vector<NetworkConnection> NetworkWatcher::get_connections() const {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    std::vector<NetworkConnection> result;
    result.reserve(active_connections_.size());
    
    for (const auto& [key, conn] : active_connections_) {
        result.push_back(conn);
    }
    
    return result;
}

std::vector<NetworkConnection> NetworkWatcher::get_connections_for_pid(ProcessId pid) const {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    std::vector<NetworkConnection> result;
    
    for (const auto& [key, conn] : active_connections_) {
        if (conn.pid == pid) {
            result.push_back(conn);
        }
    }
    
    return result;
}

std::vector<DnsQuery> NetworkWatcher::get_recent_dns_queries(Duration window) const {
    std::lock_guard<std::mutex> lock(dns_mutex_);
    
    auto cutoff = now_timestamp() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(window).count();
    
    std::vector<DnsQuery> result;
    
    for (const auto& query : dns_queries_) {
        if (query.timestamp >= cutoff) {
            result.push_back(query);
        }
    }
    
    return result;
}

std::optional<ProcessNetworkProfile> NetworkWatcher::get_process_profile(ProcessId pid) const {
    std::lock_guard<std::mutex> lock(profiles_mutex_);
    
    auto it = process_profiles_.find(pid);
    if (it != process_profiles_.end()) {
        return it->second;
    }
    return std::nullopt;
}

} // namespace watchdog

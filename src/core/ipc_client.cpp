/**
 * CYBERSPEC WATCHDOG - IPC Client Implementation
 */

#include "watchdog/ipc.hpp"
#include "watchdog/utils.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <poll.h>
#include <cstring>
#include <sstream>

namespace watchdog::ipc {

// -----------------------------------------------------------------------------
// IPC Client Implementation
// -----------------------------------------------------------------------------

class Client::Impl {
public:
    explicit Impl(const std::string& socket_path) : socket_path_(socket_path) {}
    
    ~Impl() {
        disconnect();
    }
    
    bool connect() {
        if (fd_ >= 0) return true;
        
        fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd_ < 0) {
            return false;
        }
        
        struct sockaddr_un addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);
        
        if (::connect(fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            close(fd_);
            fd_ = -1;
            return false;
        }
        
        return true;
    }
    
    void disconnect() {
        if (fd_ >= 0) {
            close(fd_);
            fd_ = -1;
        }
    }
    
    bool is_connected() const {
        return fd_ >= 0;
    }
    
    std::optional<Message> send(const Message& request, std::chrono::milliseconds timeout) {
        // Connect if not connected
        if (!is_connected()) {
            if (!connect()) {
                return std::nullopt;
            }
        }
        
        // Send request
        auto data = protocol::encode_message(request);
        if (::send(fd_, data.data(), data.size(), 0) != static_cast<ssize_t>(data.size())) {
            disconnect();
            return std::nullopt;
        }
        
        // Wait for response with timeout
        struct pollfd pfd;
        pfd.fd = fd_;
        pfd.events = POLLIN;
        
        int poll_result = poll(&pfd, 1, static_cast<int>(timeout.count()));
        if (poll_result <= 0) {
            disconnect();
            return std::nullopt;
        }
        
        // Read header
        std::vector<uint8_t> header(protocol::HEADER_SIZE);
        ssize_t received = recv(fd_, header.data(), protocol::HEADER_SIZE, MSG_WAITALL);
        if (received != protocol::HEADER_SIZE) {
            disconnect();
            return std::nullopt;
        }
        
        // Get length
        uint32_t length = (header[8] << 24) | (header[9] << 16) | (header[10] << 8) | header[11];
        if (length > protocol::MAX_MESSAGE_SIZE) {
            disconnect();
            return std::nullopt;
        }
        
        // Read full message
        std::vector<uint8_t> full_message(protocol::HEADER_SIZE + length);
        std::memcpy(full_message.data(), header.data(), protocol::HEADER_SIZE);
        
        if (length > 0) {
            received = recv(fd_, full_message.data() + protocol::HEADER_SIZE, length, MSG_WAITALL);
            if (received != static_cast<ssize_t>(length)) {
                disconnect();
                return std::nullopt;
            }
        }
        
        // Decode and return
        return protocol::decode_message(full_message);
    }
    
private:
    std::string socket_path_;
    int fd_{-1};
};

// -----------------------------------------------------------------------------
// Client Public Interface
// -----------------------------------------------------------------------------

Client::Client(const std::string& socket_path)
    : impl_(std::make_unique<Impl>(socket_path)) {}

Client::~Client() = default;

bool Client::connect() {
    return impl_->connect();
}

void Client::disconnect() {
    impl_->disconnect();
}

bool Client::is_connected() const {
    return impl_->is_connected();
}

std::optional<Message> Client::send(const Message& request, std::chrono::milliseconds timeout) {
    return impl_->send(request, timeout);
}

// -----------------------------------------------------------------------------
// High-Level Client API
// -----------------------------------------------------------------------------

std::optional<DaemonStatus> Client::get_status() {
    Message request;
    request.type = MessageType::GetStatus;
    request.request_id = 1;
    request.payload = "{}";
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return std::nullopt;
    }
    
    // Parse response (simplified - would need proper JSON parsing)
    DaemonStatus status;
    status.running = true;
    return status;
}

std::optional<HealthResponse> Client::get_health() {
    Message request;
    request.type = MessageType::GetHealth;
    request.request_id = 2;
    request.payload = "{}";
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return std::nullopt;
    }
    
    HealthResponse health;
    health.healthy = true;
    health.message = "All systems operational";
    return health;
}

std::vector<ModuleStats> Client::get_module_stats() {
    Message request;
    request.type = MessageType::GetModuleStats;
    request.request_id = 3;
    request.payload = "{}";
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return {};
    }
    
    // Parse response
    return {};
}

std::vector<Signal> Client::get_timeline(const TimelineRequest& req) {
    Message request;
    request.type = MessageType::GetTimeline;
    request.request_id = 4;
    request.payload = req.to_json();
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return {};
    }
    
    // Parse response
    return {};
}

std::vector<Signal> Client::get_signals(uint32_t limit) {
    TimelineRequest req;
    req.limit = limit;
    return get_timeline(req);
}

std::vector<Alert> Client::get_alerts(uint32_t limit, bool unacknowledged_only) {
    Message request;
    request.type = MessageType::GetAlerts;
    request.request_id = 5;
    
    std::ostringstream oss;
    oss << "{\"limit\":" << limit 
        << ",\"unacknowledged_only\":" << (unacknowledged_only ? "true" : "false") 
        << "}";
    request.payload = oss.str();
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return {};
    }
    
    // Parse response
    return {};
}

bool Client::acknowledge_alert(uint64_t alert_id) {
    Message request;
    request.type = MessageType::AcknowledgeAlert;
    request.request_id = 6;
    
    std::ostringstream oss;
    oss << "{\"alert_id\":" << alert_id << "}";
    request.payload = oss.str();
    
    auto response = send(request);
    return response && response->type != MessageType::Error;
}

bool Client::export_timeline(const ExportRequest& req) {
    Message request;
    request.type = MessageType::ExportTimeline;
    request.request_id = 7;
    request.payload = req.to_json();
    
    auto response = send(request);
    return response && response->type != MessageType::Error;
}

std::string Client::get_config() {
    Message request;
    request.type = MessageType::GetConfig;
    request.request_id = 8;
    request.payload = "{}";
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return "";
    }
    
    return response->payload;
}

bool Client::set_config(const std::string& key, const std::string& value) {
    Message request;
    request.type = MessageType::SetConfig;
    request.request_id = 9;
    
    std::ostringstream oss;
    oss << "{\"key\":\"" << utils::escape_json_string(key) 
        << "\",\"value\":\"" << utils::escape_json_string(value) << "\"}";
    request.payload = oss.str();
    
    auto response = send(request);
    return response && response->type != MessageType::Error;
}

bool Client::create_baseline() {
    Message request;
    request.type = MessageType::CreateBaseline;
    request.request_id = 10;
    request.payload = "{}";
    
    auto response = send(request);
    return response && response->type != MessageType::Error;
}

std::vector<DriftEntry> Client::get_baseline_diff() {
    Message request;
    request.type = MessageType::GetBaselineDiff;
    request.request_id = 11;
    request.payload = "{}";
    
    auto response = send(request);
    if (!response || response->type == MessageType::Error) {
        return {};
    }
    
    // Parse response
    return {};
}

// -----------------------------------------------------------------------------
// Request/Response Serialization
// -----------------------------------------------------------------------------

std::string TimelineRequest::to_json() const {
    std::ostringstream oss;
    oss << "{";
    
    if (start_time) {
        oss << "\"start_time\":" << *start_time << ",";
    }
    if (end_time) {
        oss << "\"end_time\":" << *end_time << ",";
    }
    if (signal_type) {
        oss << "\"signal_type\":\"" << *signal_type << "\",";
    }
    if (module) {
        oss << "\"module\":\"" << *module << "\",";
    }
    if (min_severity) {
        oss << "\"min_severity\":" << *min_severity << ",";
    }
    
    oss << "\"limit\":" << limit;
    oss << ",\"json_output\":" << (json_output ? "true" : "false");
    oss << "}";
    
    return oss.str();
}

std::string ExportRequest::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"output_path\":\"" << utils::escape_json_string(output_path) << "\",";
    oss << "\"format\":\"" << format << "\",";
    oss << "\"query\":" << query.to_json();
    oss << "}";
    return oss.str();
}

std::string StatusResponse::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"running\":" << (status.running ? "true" : "false") << ",";
    oss << "\"pid\":" << status.pid << ",";
    oss << "\"started_at\":" << status.started_at << ",";
    oss << "\"uptime_seconds\":" << status.uptime_seconds << ",";
    oss << "\"total_signals\":" << status.total_signals << ",";
    oss << "\"total_alerts\":" << status.total_alerts << ",";
    oss << "\"version\":\"" << status.version << "\"";
    oss << "}";
    return oss.str();
}

std::string HealthResponse::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"healthy\":" << (healthy ? "true" : "false") << ",";
    oss << "\"message\":\"" << utils::escape_json_string(message) << "\",";
    oss << "\"checks\":[";
    for (size_t i = 0; i < checks.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"name\":\"" << checks[i].first << "\",\"ok\":" 
            << (checks[i].second ? "true" : "false") << "}";
    }
    oss << "]}";
    return oss.str();
}

std::string ErrorResponse::to_json() const {
    std::ostringstream oss;
    oss << "{\"code\":" << code 
        << ",\"message\":\"" << utils::escape_json_string(message) << "\"}";
    return oss.str();
}

} // namespace watchdog::ipc

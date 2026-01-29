/**
 * CYBERSPEC WATCHDOG - IPC Server Implementation
 */

#include "watchdog/ipc.hpp"
#include "watchdog/utils.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <thread>
#include <atomic>
#include <sstream>
#include <cstring>

namespace watchdog::ipc {

// -----------------------------------------------------------------------------
// Protocol Helpers
// -----------------------------------------------------------------------------

namespace protocol {

std::vector<uint8_t> encode_message(const Message& msg) {
    std::string payload = msg.serialize();
    size_t total_size = HEADER_SIZE + payload.size();
    
    std::vector<uint8_t> buffer(total_size);
    
    // Magic (4 bytes)
    buffer[0] = (MAGIC >> 24) & 0xFF;
    buffer[1] = (MAGIC >> 16) & 0xFF;
    buffer[2] = (MAGIC >> 8) & 0xFF;
    buffer[3] = MAGIC & 0xFF;
    
    // Version (2 bytes)
    buffer[4] = (VERSION >> 8) & 0xFF;
    buffer[5] = VERSION & 0xFF;
    
    // Type (2 bytes)
    uint16_t type = static_cast<uint16_t>(msg.type);
    buffer[6] = (type >> 8) & 0xFF;
    buffer[7] = type & 0xFF;
    
    // Length (4 bytes)
    uint32_t length = static_cast<uint32_t>(payload.size());
    buffer[8] = (length >> 24) & 0xFF;
    buffer[9] = (length >> 16) & 0xFF;
    buffer[10] = (length >> 8) & 0xFF;
    buffer[11] = length & 0xFF;
    
    // Payload
    std::memcpy(buffer.data() + HEADER_SIZE, payload.data(), payload.size());
    
    return buffer;
}

std::optional<Message> decode_message(const std::vector<uint8_t>& data) {
    if (data.size() < HEADER_SIZE) {
        return std::nullopt;
    }
    
    // Check magic
    uint32_t magic = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
    if (magic != MAGIC) {
        return std::nullopt;
    }
    
    // Check version
    uint16_t version = (data[4] << 8) | data[5];
    if (version != VERSION) {
        return std::nullopt;
    }
    
    // Get type
    uint16_t type = (data[6] << 8) | data[7];
    
    // Get length
    uint32_t length = (data[8] << 24) | (data[9] << 16) | (data[10] << 8) | data[11];
    
    if (data.size() < HEADER_SIZE + length) {
        return std::nullopt;
    }
    
    Message msg;
    msg.type = static_cast<MessageType>(type);
    msg.payload = std::string(reinterpret_cast<const char*>(data.data() + HEADER_SIZE), length);
    
    return msg;
}

} // namespace protocol

// -----------------------------------------------------------------------------
// Message Serialization
// -----------------------------------------------------------------------------

std::string Message::serialize() const {
    std::ostringstream oss;
    oss << "{\"type\":" << static_cast<int>(type)
        << ",\"request_id\":" << request_id
        << ",\"payload\":" << utils::to_json_value(payload)
        << "}";
    return oss.str();
}

// -----------------------------------------------------------------------------
// IPC Server Implementation
// -----------------------------------------------------------------------------

class Server::Impl {
public:
    explicit Impl(const std::string& socket_path) : socket_path_(socket_path) {}
    
    ~Impl() {
        stop();
    }
    
    void set_handler(RequestHandler handler) {
        handler_ = handler;
    }
    
    bool start() {
        if (running_.load()) return true;
        
        // Remove old socket file if exists
        unlink(socket_path_.c_str());
        
        // Create socket
        server_fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        if (server_fd_ < 0) {
            return false;
        }
        
        // Bind
        struct sockaddr_un addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);
        
        if (bind(server_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            close(server_fd_);
            server_fd_ = -1;
            return false;
        }
        
        // Set permissions (allow all users to connect for CLI access)
        chmod(socket_path_.c_str(), 0666);
        
        // Listen
        if (listen(server_fd_, 5) < 0) {
            close(server_fd_);
            server_fd_ = -1;
            unlink(socket_path_.c_str());
            return false;
        }
        
        running_ = true;
        accept_thread_ = std::thread([this]() { accept_loop(); });
        
        return true;
    }
    
    void stop() {
        if (!running_.load()) return;
        
        running_ = false;
        
        if (server_fd_ >= 0) {
            shutdown(server_fd_, SHUT_RDWR);
            close(server_fd_);
            server_fd_ = -1;
        }
        
        unlink(socket_path_.c_str());
        
        if (accept_thread_.joinable()) {
            accept_thread_.join();
        }
    }
    
    bool is_running() const {
        return running_.load();
    }
    
    uint64_t requests_handled() const {
        return requests_handled_.load();
    }
    
private:
    void accept_loop() {
        while (running_.load()) {
            struct sockaddr_un client_addr;
            socklen_t client_len = sizeof(client_addr);
            
            int client_fd = accept(server_fd_, 
                                   reinterpret_cast<struct sockaddr*>(&client_addr),
                                   &client_len);
            
            if (client_fd < 0) {
                if (running_.load()) {
                    // Error accepting, but still running
                    continue;
                }
                break;
            }
            
            // Handle client in separate thread
            std::thread([this, client_fd]() {
                handle_client(client_fd);
            }).detach();
        }
    }
    
    void handle_client(int client_fd) {
        // Set timeout
        struct timeval tv;
        tv.tv_sec = 30;
        tv.tv_usec = 0;
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        
        // Read header
        std::vector<uint8_t> header(protocol::HEADER_SIZE);
        if (recv(client_fd, header.data(), protocol::HEADER_SIZE, MSG_WAITALL) != protocol::HEADER_SIZE) {
            close(client_fd);
            return;
        }
        
        // Check magic and get length
        uint32_t magic = (header[0] << 24) | (header[1] << 16) | (header[2] << 8) | header[3];
        if (magic != protocol::MAGIC) {
            close(client_fd);
            return;
        }
        
        uint32_t length = (header[8] << 24) | (header[9] << 16) | (header[10] << 8) | header[11];
        if (length > protocol::MAX_MESSAGE_SIZE) {
            close(client_fd);
            return;
        }
        
        // Read payload
        std::vector<uint8_t> full_message(protocol::HEADER_SIZE + length);
        std::memcpy(full_message.data(), header.data(), protocol::HEADER_SIZE);
        
        if (length > 0) {
            if (recv(client_fd, full_message.data() + protocol::HEADER_SIZE, length, MSG_WAITALL) != length) {
                close(client_fd);
                return;
            }
        }
        
        // Decode message
        auto request = protocol::decode_message(full_message);
        if (!request) {
            close(client_fd);
            return;
        }
        
        // Handle request
        Message response;
        if (handler_) {
            response = handler_(*request);
        } else {
            response.type = MessageType::Error;
            response.payload = "{\"error\":\"No handler\"}";
        }
        
        response.request_id = request->request_id;
        
        // Send response
        auto response_data = protocol::encode_message(response);
        send(client_fd, response_data.data(), response_data.size(), 0);
        
        requests_handled_.fetch_add(1);
        
        close(client_fd);
    }
    
    std::string socket_path_;
    int server_fd_{-1};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;
    RequestHandler handler_;
    std::atomic<uint64_t> requests_handled_{0};
};

// -----------------------------------------------------------------------------
// Server Public Interface
// -----------------------------------------------------------------------------

Server::Server(const std::string& socket_path) 
    : impl_(std::make_unique<Impl>(socket_path)) {}

Server::~Server() = default;

void Server::set_handler(RequestHandler handler) {
    impl_->set_handler(handler);
}

bool Server::start() {
    return impl_->start();
}

void Server::stop() {
    impl_->stop();
}

bool Server::is_running() const {
    return impl_->is_running();
}

uint64_t Server::requests_handled() const {
    return impl_->requests_handled();
}

} // namespace watchdog::ipc

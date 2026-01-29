/**
 * CYBERSPEC WATCHDOG - Hash Utilities Implementation
 */

#include "watchdog/utils.hpp"
#include <CommonCrypto/CommonDigest.h>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <sys/stat.h>

namespace watchdog::utils {

// -----------------------------------------------------------------------------
// SHA-256 Hashing
// -----------------------------------------------------------------------------

HashValue hash_data(const void* data, size_t size) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data, static_cast<CC_LONG>(size), hash);
    
    std::ostringstream oss;
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
        oss << std::hex << std::setfill('0') << std::setw(2) 
            << static_cast<int>(hash[i]);
    }
    return oss.str();
}

HashValue hash_string(const std::string& str) {
    return hash_data(str.data(), str.size());
}

HashValue hash_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return "";
    }
    
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    
    char buffer[8192];
    while (file.read(buffer, sizeof(buffer))) {
        CC_SHA256_Update(&ctx, buffer, static_cast<CC_LONG>(file.gcount()));
    }
    // Handle remaining bytes
    if (file.gcount() > 0) {
        CC_SHA256_Update(&ctx, buffer, static_cast<CC_LONG>(file.gcount()));
    }
    
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(hash, &ctx);
    
    std::ostringstream oss;
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
        oss << std::hex << std::setfill('0') << std::setw(2) 
            << static_cast<int>(hash[i]);
    }
    return oss.str();
}

// -----------------------------------------------------------------------------
// File Operations
// -----------------------------------------------------------------------------

std::optional<std::string> read_file(const std::string& path) {
    std::ifstream file(path);
    if (!file) {
        return std::nullopt;
    }
    
    std::ostringstream oss;
    oss << file.rdbuf();
    return oss.str();
}

std::optional<std::vector<uint8_t>> read_file_bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        return std::nullopt;
    }
    
    auto size = file.tellg();
    file.seekg(0);
    
    std::vector<uint8_t> data(size);
    file.read(reinterpret_cast<char*>(data.data()), size);
    
    return data;
}

bool write_file(const std::string& path, const std::string& content) {
    std::ofstream file(path);
    if (!file) {
        return false;
    }
    file << content;
    return true;
}

bool write_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream file(path, std::ios::binary);
    if (!file) {
        return false;
    }
    file.write(reinterpret_cast<const char*>(data.data()), data.size());
    return true;
}

bool file_exists(const std::string& path) {
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}

bool is_directory(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

bool is_executable(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return false;
    }
    return (st.st_mode & S_IXUSR) || (st.st_mode & S_IXGRP) || (st.st_mode & S_IXOTH);
}

uint64_t file_size(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return 0;
    }
    return st.st_size;
}

Timestamp file_mtime(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return 0;
    }
    return static_cast<Timestamp>(st.st_mtime) * 1000;
}

} // namespace watchdog::utils

/**
 * CYBERSPEC WATCHDOG - Signal Implementation
 */

#include "watchdog/signal.hpp"
#include "watchdog/utils.hpp"
#include <sstream>
#include <iomanip>

namespace watchdog {

// -----------------------------------------------------------------------------
// Signal Methods
// -----------------------------------------------------------------------------

Signal Signal::create(SignalType type, ModuleId source, Severity sev, 
                      const std::string& summary) {
    Signal sig;
    sig.type = type;
    sig.source = source;
    sig.severity = sev;
    sig.summary = summary;
    sig.timestamp = now_timestamp();
    return sig;
}

Signal& Signal::with_process(const ProcessInfo& proc) {
    payload = proc;
    related_pid = proc.pid;
    related_path = proc.path;
    related_hash = proc.binary_hash;
    return *this;
}

Signal& Signal::with_file(const FileInfo& file) {
    payload = file;
    related_path = file.path;
    related_hash = file.hash;
    return *this;
}

Signal& Signal::with_network(const NetworkConnection& conn) {
    payload = conn;
    related_pid = conn.pid;
    return *this;
}

Signal& Signal::with_persistence(const PersistenceEntry& entry) {
    payload = entry;
    related_path = entry.plist_path;
    related_hash = entry.program_hash;
    return *this;
}

Signal& Signal::with_privilege(const PrivilegeEvent& event) {
    payload = event;
    related_pid = event.pid;
    related_path = event.process_path;
    return *this;
}

Signal& Signal::with_details(const std::string& det) {
    details = det;
    return *this;
}

Signal& Signal::with_confidence(Confidence conf) {
    confidence = conf;
    return *this;
}

Signal& Signal::relate_to(SignalId other_id) {
    related_signals.push_back(other_id);
    return *this;
}

std::string Signal::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"id\":" << id << ",";
    oss << "\"type\":\"" << signal_type_name(type) << "\",";
    oss << "\"type_code\":" << static_cast<int>(type) << ",";
    oss << "\"source\":\"" << module_name(source) << "\",";
    oss << "\"severity\":\"" << severity_name(severity) << "\",";
    oss << "\"severity_level\":" << severity_to_int(severity) << ",";
    oss << "\"confidence\":" << std::fixed << std::setprecision(2) << confidence << ",";
    oss << "\"timestamp\":" << timestamp << ",";
    oss << "\"timestamp_str\":\"" << utils::format_timestamp(timestamp) << "\",";
    oss << "\"summary\":\"" << utils::escape_json_string(summary) << "\",";
    oss << "\"details\":\"" << utils::escape_json_string(details) << "\"";
    
    if (related_pid > 0) {
        oss << ",\"related_pid\":" << related_pid;
    }
    if (!related_path.empty()) {
        oss << ",\"related_path\":\"" << utils::escape_json_string(related_path) << "\"";
    }
    if (!related_hash.empty()) {
        oss << ",\"related_hash\":\"" << related_hash << "\"";
    }
    if (!related_signals.empty()) {
        oss << ",\"related_signals\":[";
        for (size_t i = 0; i < related_signals.size(); ++i) {
            if (i > 0) oss << ",";
            oss << related_signals[i];
        }
        oss << "]";
    }
    
    oss << "}";
    return oss.str();
}

// -----------------------------------------------------------------------------
// Signal Bus Implementation
// -----------------------------------------------------------------------------

SignalBus& SignalBus::instance() {
    static SignalBus bus;
    return bus;
}

SignalId SignalBus::next_signal_id() {
    return next_id_.fetch_add(1);
}

void SignalBus::emit(Signal signal) {
    signal.id = next_signal_id();
    total_emitted_.fetch_add(1);
    
    std::lock_guard<std::mutex> lock(mutex_);
    
    for (const auto& sub : subscriptions_) {
        bool matches = true;
        
        if (sub.filter_type && *sub.filter_type != signal.type) {
            matches = false;
        }
        if (sub.filter_module && *sub.filter_module != signal.source) {
            matches = false;
        }
        
        if (matches) {
            try {
                sub.handler(signal);
            } catch (...) {
                // Don't let one handler break others
            }
        }
    }
}

SignalBus::SubscriptionId SignalBus::subscribe(SignalHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto id = next_sub_id_.fetch_add(1);
    subscriptions_.push_back({id, handler, std::nullopt, std::nullopt});
    return id;
}

SignalBus::SubscriptionId SignalBus::subscribe(SignalType type, SignalHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto id = next_sub_id_.fetch_add(1);
    subscriptions_.push_back({id, handler, type, std::nullopt});
    return id;
}

SignalBus::SubscriptionId SignalBus::subscribe(ModuleId module, SignalHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto id = next_sub_id_.fetch_add(1);
    subscriptions_.push_back({id, handler, std::nullopt, module});
    return id;
}

void SignalBus::unsubscribe(SubscriptionId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    subscriptions_.erase(
        std::remove_if(subscriptions_.begin(), subscriptions_.end(),
            [id](const Subscription& sub) { return sub.id == id; }),
        subscriptions_.end()
    );
}

// -----------------------------------------------------------------------------
// Signal Builder Implementation
// -----------------------------------------------------------------------------

SignalBuilder::SignalBuilder(SignalType type, ModuleId source) {
    signal_.type = type;
    signal_.source = source;
    signal_.timestamp = now_timestamp();
}

SignalBuilder& SignalBuilder::severity(Severity sev) {
    signal_.severity = sev;
    return *this;
}

SignalBuilder& SignalBuilder::confidence(Confidence conf) {
    signal_.confidence = conf;
    return *this;
}

SignalBuilder& SignalBuilder::summary(const std::string& text) {
    signal_.summary = text;
    return *this;
}

SignalBuilder& SignalBuilder::details(const std::string& text) {
    signal_.details = text;
    return *this;
}

SignalBuilder& SignalBuilder::process(const ProcessInfo& proc) {
    signal_.with_process(proc);
    return *this;
}

SignalBuilder& SignalBuilder::file(const FileInfo& file) {
    signal_.with_file(file);
    return *this;
}

SignalBuilder& SignalBuilder::network(const NetworkConnection& conn) {
    signal_.with_network(conn);
    return *this;
}

SignalBuilder& SignalBuilder::persistence(const PersistenceEntry& entry) {
    signal_.with_persistence(entry);
    return *this;
}

SignalBuilder& SignalBuilder::privilege(const PrivilegeEvent& event) {
    signal_.with_privilege(event);
    return *this;
}

SignalBuilder& SignalBuilder::drift(const DriftEntry& d) {
    signal_.payload = d;
    signal_.related_path = d.path;
    signal_.related_hash = d.expected_hash;
    return *this;
}

SignalBuilder& SignalBuilder::relate_pid(ProcessId pid) {
    signal_.related_pid = pid;
    return *this;
}

SignalBuilder& SignalBuilder::relate_path(const std::string& path) {
    signal_.related_path = path;
    return *this;
}

SignalBuilder& SignalBuilder::relate_hash(const HashValue& hash) {
    signal_.related_hash = hash;
    return *this;
}

SignalBuilder& SignalBuilder::relate_signal(SignalId id) {
    signal_.related_signals.push_back(id);
    return *this;
}

Signal SignalBuilder::build() const {
    return signal_;
}

void SignalBuilder::emit() {
    SignalBus::instance().emit(build());
}

} // namespace watchdog

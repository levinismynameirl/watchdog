/**
 * CYBERSPEC WATCHDOG - Risk Correlation Engine Implementation
 */

#include "watchdog/risk_engine.hpp"
#include "watchdog/signal.hpp"
#include "watchdog/timeline.hpp"
#include "watchdog/notification.hpp"
#include "watchdog/utils.hpp"
#include <algorithm>
#include <cmath>
#include <sstream>
#include <thread>
#include <condition_variable>
#include <deque>
#include <unordered_set>

namespace watchdog {

// -----------------------------------------------------------------------------
// Risk Engine Implementation
// -----------------------------------------------------------------------------

class RiskEngine::Impl {
public:
    Impl() {
        // Load default rules
        for (const auto& rule : rules::default_rules()) {
            rules_.push_back(rule);
        }
    }
    
    ~Impl() {
        stop();
    }
    
    void start() {
        if (running_.load()) return;
        
        running_ = true;
        
        // Subscribe to signal bus
        subscription_id_ = SignalBus::instance().subscribe([this](const Signal& sig) {
            on_signal(sig);
        });
        
        // Start correlation thread
        correlation_thread_ = std::thread([this]() {
            correlation_loop();
        });
    }
    
    void stop() {
        if (!running_.load()) return;
        
        running_ = false;
        cv_.notify_all();
        
        SignalBus::instance().unsubscribe(subscription_id_);
        
        if (correlation_thread_.joinable()) {
            correlation_thread_.join();
        }
    }
    
    bool is_running() const {
        return running_.load();
    }
    
    void set_alert_threshold(RiskScore threshold) {
        alert_threshold_ = threshold;
    }
    
    RiskScore get_alert_threshold() const {
        return alert_threshold_;
    }
    
    void set_correlation_window(Duration window) {
        correlation_window_ = window;
    }
    
    Duration get_correlation_window() const {
        return correlation_window_;
    }
    
    void add_rule(const CorrelationRule& rule) {
        std::lock_guard<std::mutex> lock(rules_mutex_);
        rules_.push_back(rule);
    }
    
    void remove_rule(const std::string& name) {
        std::lock_guard<std::mutex> lock(rules_mutex_);
        rules_.erase(
            std::remove_if(rules_.begin(), rules_.end(),
                [&name](const CorrelationRule& r) { return r.name == name; }),
            rules_.end()
        );
    }
    
    void enable_rule(const std::string& name, bool enabled) {
        std::lock_guard<std::mutex> lock(rules_mutex_);
        for (auto& rule : rules_) {
            if (rule.name == name) {
                rule.enabled = enabled;
                break;
            }
        }
    }
    
    std::vector<CorrelationRule> get_rules() const {
        std::lock_guard<std::mutex> lock(rules_mutex_);
        return rules_;
    }
    
    void set_alert_callback(AlertCallback callback) {
        std::lock_guard<std::mutex> lock(callback_mutex_);
        alert_callback_ = callback;
    }
    
    void process_signal(const Signal& signal) {
        on_signal(signal);
    }
    
    uint64_t signals_processed() const {
        return signals_processed_.load();
    }
    
    uint64_t alerts_generated() const {
        return alerts_generated_.load();
    }
    
    uint64_t rules_triggered() const {
        return rules_triggered_.load();
    }
    
private:
    void on_signal(const Signal& signal) {
        signals_processed_.fetch_add(1);
        
        // Store signal in timeline
        get_timeline().store(signal);
        
        // Add to recent signals buffer
        {
            std::lock_guard<std::mutex> lock(buffer_mutex_);
            signal_buffer_.push_back(signal);
            
            // Prune old signals
            auto cutoff = now_timestamp() - 
                std::chrono::duration_cast<std::chrono::milliseconds>(correlation_window_).count();
            while (!signal_buffer_.empty() && signal_buffer_.front().timestamp < cutoff) {
                signal_buffer_.pop_front();
            }
        }
        
        // Wake up correlation thread
        cv_.notify_one();
    }
    
    void correlation_loop() {
        while (running_.load()) {
            std::unique_lock<std::mutex> lock(buffer_mutex_);
            cv_.wait_for(lock, std::chrono::seconds{1}, [this]() {
                return !running_.load() || !signal_buffer_.empty();
            });
            
            if (!running_.load()) break;
            
            // Get copy of recent signals
            std::vector<Signal> signals(signal_buffer_.begin(), signal_buffer_.end());
            lock.unlock();
            
            // Run correlation
            correlate_signals(signals);
        }
    }
    
    void correlate_signals(const std::vector<Signal>& signals) {
        if (signals.empty()) return;
        
        std::lock_guard<std::mutex> lock(rules_mutex_);
        
        for (const auto& rule : rules_) {
            if (!rule.enabled) continue;
            
            auto context = try_match_rule(rule, signals);
            if (context) {
                rules_triggered_.fetch_add(1);
                
                auto score = RiskCalculator::calculate(*context, rule);
                
                if (score >= alert_threshold_) {
                    auto alert = AlertGenerator::generate(*context, rule, score);
                    trigger_alert(alert);
                }
            }
        }
    }
    
    std::optional<CorrelationContext> try_match_rule(
        const CorrelationRule& rule,
        const std::vector<Signal>& signals) {
        
        // Check if all required signal types are present
        std::unordered_map<SignalType, std::vector<const Signal*>> by_type;
        for (const auto& sig : signals) {
            by_type[sig.type].push_back(&sig);
        }
        
        for (auto required_type : rule.required_signals) {
            if (by_type.find(required_type) == by_type.end()) {
                return std::nullopt;
            }
        }
        
        // Build correlation context
        CorrelationContext ctx;
        
        // Find signals that might be related (same PID, path, or hash)
        for (auto required_type : rule.required_signals) {
            for (const Signal* sig : by_type[required_type]) {
                // Check temporal proximity
                if (ctx.matched_signals.empty() || 
                    (sig->timestamp - ctx.first_signal_time) <= 
                    std::chrono::duration_cast<std::chrono::milliseconds>(rule.time_window).count()) {
                    
                    ctx.matched_signals.push_back(*sig);
                    
                    if (ctx.first_signal_time == 0 || sig->timestamp < ctx.first_signal_time) {
                        ctx.first_signal_time = sig->timestamp;
                    }
                    if (sig->timestamp > ctx.last_signal_time) {
                        ctx.last_signal_time = sig->timestamp;
                    }
                    
                    // Track correlation factors
                    if (sig->related_pid > 0 && ctx.primary_pid == 0) {
                        ctx.primary_pid = sig->related_pid;
                    }
                    if (!sig->related_path.empty() && ctx.primary_path.empty()) {
                        ctx.primary_path = sig->related_path;
                    }
                    if (!sig->related_hash.empty() && ctx.primary_hash.empty()) {
                        ctx.primary_hash = sig->related_hash;
                    }
                    
                    // Check for specific factors
                    if (sig->type == SignalType::ProcessUnsigned) {
                        ctx.involves_unsigned = true;
                    }
                    if (sig->type == SignalType::ProcessExecFromWritable ||
                        sig->type == SignalType::BinaryWrittenToWritable) {
                        ctx.involves_writable_location = true;
                    }
                    if (sig->type == SignalType::ProcessFirstSeen) {
                        ctx.involves_first_seen = true;
                    }
                    if (static_cast<int>(sig->type) >= 300 && 
                        static_cast<int>(sig->type) < 400) {
                        ctx.involves_persistence = true;
                    }
                    if (static_cast<int>(sig->type) >= 400 && 
                        static_cast<int>(sig->type) < 500) {
                        ctx.involves_network = true;
                    }
                    if (static_cast<int>(sig->type) >= 500 && 
                        static_cast<int>(sig->type) < 600) {
                        ctx.involves_privilege = true;
                    }
                }
            }
        }
        
        // Verify we matched all required types
        std::unordered_set<SignalType> matched_types;
        for (const auto& sig : ctx.matched_signals) {
            matched_types.insert(sig.type);
        }
        
        for (auto required : rule.required_signals) {
            if (matched_types.find(required) == matched_types.end()) {
                return std::nullopt;
            }
        }
        
        ctx.total_time_span = std::chrono::milliseconds{
            ctx.last_signal_time - ctx.first_signal_time
        };
        
        return ctx;
    }
    
    void trigger_alert(const Alert& alert) {
        alerts_generated_.fetch_add(1);
        
        // Store in timeline
        get_timeline().store_alert(alert);
        
        // Emit system signal
        make_signal(SignalType::AlertTriggered, ModuleId::RiskEngine)
            .severity(alert.severity)
            .summary(alert.title)
            .details(alert.summary)
            .emit();
        
        // Send notification
        notify_alert(alert);
        
        // Call callback if set
        {
            std::lock_guard<std::mutex> lock(callback_mutex_);
            if (alert_callback_) {
                alert_callback_(alert);
            }
        }
    }
    
    std::atomic<bool> running_{false};
    std::thread correlation_thread_;
    std::condition_variable cv_;
    
    mutable std::mutex buffer_mutex_;
    std::deque<Signal> signal_buffer_;
    
    mutable std::mutex rules_mutex_;
    std::vector<CorrelationRule> rules_;
    
    std::mutex callback_mutex_;
    AlertCallback alert_callback_;
    
    SignalBus::SubscriptionId subscription_id_{0};
    
    RiskScore alert_threshold_{50};
    Duration correlation_window_{std::chrono::minutes{5}};
    
    std::atomic<uint64_t> signals_processed_{0};
    std::atomic<uint64_t> alerts_generated_{0};
    std::atomic<uint64_t> rules_triggered_{0};
};

// -----------------------------------------------------------------------------
// RiskEngine Public Interface
// -----------------------------------------------------------------------------

RiskEngine::RiskEngine() : impl_(std::make_unique<Impl>()) {}
RiskEngine::~RiskEngine() = default;

void RiskEngine::start() { impl_->start(); }
void RiskEngine::stop() { impl_->stop(); }
bool RiskEngine::is_running() const { return impl_->is_running(); }

void RiskEngine::set_alert_threshold(RiskScore threshold) {
    impl_->set_alert_threshold(threshold);
}

RiskScore RiskEngine::get_alert_threshold() const {
    return impl_->get_alert_threshold();
}

void RiskEngine::set_correlation_window(Duration window) {
    impl_->set_correlation_window(window);
}

Duration RiskEngine::get_correlation_window() const {
    return impl_->get_correlation_window();
}

void RiskEngine::add_rule(const CorrelationRule& rule) {
    impl_->add_rule(rule);
}

void RiskEngine::remove_rule(const std::string& name) {
    impl_->remove_rule(name);
}

void RiskEngine::enable_rule(const std::string& name, bool enabled) {
    impl_->enable_rule(name, enabled);
}

std::vector<CorrelationRule> RiskEngine::get_rules() const {
    return impl_->get_rules();
}

void RiskEngine::set_alert_callback(AlertCallback callback) {
    impl_->set_alert_callback(callback);
}

void RiskEngine::process_signal(const Signal& signal) {
    impl_->process_signal(signal);
}

uint64_t RiskEngine::signals_processed() const {
    return impl_->signals_processed();
}

uint64_t RiskEngine::alerts_generated() const {
    return impl_->alerts_generated();
}

uint64_t RiskEngine::rules_triggered() const {
    return impl_->rules_triggered();
}

// -----------------------------------------------------------------------------
// Risk Calculator
// -----------------------------------------------------------------------------

RiskScore RiskCalculator::calculate(const CorrelationContext& ctx, 
                                    const CorrelationRule& rule) {
    double score = rule.base_score;
    
    // Severity bonus
    Severity max_severity = Severity::Info;
    for (const auto& sig : ctx.matched_signals) {
        if (sig.severity > max_severity) {
            max_severity = sig.severity;
        }
    }
    score += base_severity_score(max_severity);
    
    // Temporal proximity bonus (faster = more suspicious)
    score += temporal_proximity_score(ctx.total_time_span);
    
    // Signal count bonus
    score += signal_count_score(ctx.matched_signals.size());
    
    // Apply modifiers
    if (ctx.involves_unsigned) {
        score *= rule.unsigned_binary_multiplier;
    }
    if (ctx.involves_writable_location) {
        score *= rule.writable_location_multiplier;
    }
    if (ctx.involves_first_seen) {
        score *= rule.first_seen_multiplier;
    }
    
    return clamp_score(score);
}

RiskScore RiskCalculator::base_severity_score(Severity sev) {
    switch (sev) {
        case Severity::Info: return 0;
        case Severity::Low: return 5;
        case Severity::Medium: return 10;
        case Severity::High: return 20;
        case Severity::Critical: return 30;
        default: return 0;
    }
}

RiskScore RiskCalculator::temporal_proximity_score(Duration time_span) {
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(time_span).count();
    if (secs < 60) return 20;      // Under 1 minute
    if (secs < 300) return 15;     // Under 5 minutes
    if (secs < 900) return 10;     // Under 15 minutes
    if (secs < 3600) return 5;     // Under 1 hour
    return 0;
}

RiskScore RiskCalculator::signal_count_score(size_t count) {
    if (count >= 10) return 20;
    if (count >= 5) return 15;
    if (count >= 3) return 10;
    return 5;
}

RiskScore RiskCalculator::clamp_score(double score) {
    if (score < 0) return 0;
    if (score > 100) return 100;
    return static_cast<RiskScore>(score);
}

// -----------------------------------------------------------------------------
// Alert Generator
// -----------------------------------------------------------------------------

Alert AlertGenerator::generate(const CorrelationContext& ctx,
                               const CorrelationRule& rule,
                               RiskScore score) {
    Alert alert;
    alert.timestamp = now_timestamp();
    alert.risk_score = score;
    alert.severity = rule.alert_severity;
    alert.title = generate_title(ctx, rule);
    alert.summary = generate_summary(ctx, rule);
    alert.analyst_notes = generate_analyst_notes(ctx);
    
    for (const auto& sig : ctx.matched_signals) {
        alert.signal_ids.push_back(sig.id);
    }
    
    return alert;
}

std::string AlertGenerator::generate_title(const CorrelationContext& ctx,
                                           const CorrelationRule& rule) {
    return rule.name;
}

std::string AlertGenerator::generate_summary(const CorrelationContext& ctx,
                                             const CorrelationRule& rule) {
    std::ostringstream oss;
    oss << rule.description;
    
    if (!ctx.primary_path.empty()) {
        oss << " Binary: " << ctx.primary_path;
    }
    
    if (ctx.primary_pid > 0) {
        oss << " (PID: " << ctx.primary_pid << ")";
    }
    
    auto duration_secs = std::chrono::duration_cast<std::chrono::seconds>(
        ctx.total_time_span).count();
    oss << ". Events occurred within " << duration_secs << " seconds.";
    
    return oss.str();
}

std::string AlertGenerator::generate_analyst_notes(const CorrelationContext& ctx) {
    std::ostringstream oss;
    oss << "Factors: ";
    
    std::vector<std::string> factors;
    if (ctx.involves_unsigned) factors.push_back("unsigned binary");
    if (ctx.involves_writable_location) factors.push_back("writable location");
    if (ctx.involves_first_seen) factors.push_back("first-seen binary");
    if (ctx.involves_persistence) factors.push_back("persistence mechanism");
    if (ctx.involves_network) factors.push_back("network activity");
    if (ctx.involves_privilege) factors.push_back("privilege activity");
    
    for (size_t i = 0; i < factors.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << factors[i];
    }
    
    oss << "\n\nSignal timeline:\n";
    for (const auto& sig : ctx.matched_signals) {
        oss << "  [" << utils::format_timestamp(sig.timestamp) << "] "
            << signal_type_name(sig.type) << ": " << sig.summary << "\n";
    }
    
    return oss.str();
}

// -----------------------------------------------------------------------------
// Built-in Correlation Rules
// -----------------------------------------------------------------------------

namespace rules {

CorrelationRule write_chmod_exec_rule() {
    CorrelationRule rule;
    rule.name = "Write-Chmod-Execute Pattern";
    rule.description = "Binary was written, made executable, and executed in quick succession";
    rule.required_signals = {
        SignalType::FileCreated,
        SignalType::ProcessExecFromWritable
    };
    rule.time_window = std::chrono::minutes{2};
    rule.base_score = 60;
    rule.alert_severity = Severity::High;
    return rule;
}

CorrelationRule exec_then_persist_rule() {
    CorrelationRule rule;
    rule.name = "Execution Followed by Persistence";
    rule.description = "Binary executed from writable location then installed persistence";
    rule.required_signals = {
        SignalType::ProcessExecFromWritable,
        SignalType::PersistenceAdded
    };
    rule.time_window = std::chrono::minutes{5};
    rule.base_score = 70;
    rule.alert_severity = Severity::High;
    return rule;
}

CorrelationRule persist_then_beacon_rule() {
    CorrelationRule rule;
    rule.name = "Persistence with Beacon Activity";
    rule.description = "Persistence installed followed by periodic network connections";
    rule.required_signals = {
        SignalType::PersistenceAdded,
        SignalType::BeaconLikeBehavior
    };
    rule.time_window = std::chrono::hours{1};
    rule.base_score = 75;
    rule.alert_severity = Severity::High;
    return rule;
}

CorrelationRule exec_then_privilege_rule() {
    CorrelationRule rule;
    rule.name = "Suspicious Execution with Privilege Request";
    rule.description = "Suspicious binary execution followed by privilege escalation attempt";
    rule.required_signals = {
        SignalType::ProcessExecFromWritable,
        SignalType::AuthorizationRequested
    };
    rule.time_window = std::chrono::minutes{10};
    rule.base_score = 65;
    rule.alert_severity = Severity::High;
    return rule;
}

CorrelationRule full_attack_chain_rule() {
    CorrelationRule rule;
    rule.name = "Full Attack Chain Detected";
    rule.description = "Complete attack chain: execution from writable location, "
                       "persistence installation, and network callback";
    rule.required_signals = {
        SignalType::ProcessExecFromWritable,
        SignalType::PersistenceAdded,
        SignalType::ConnectionEstablished
    };
    rule.time_window = std::chrono::minutes{10};
    rule.base_score = 85;
    rule.alert_severity = Severity::Critical;
    return rule;
}

CorrelationRule first_seen_network_rule() {
    CorrelationRule rule;
    rule.name = "First-Seen Binary Network Activity";
    rule.description = "Previously unseen binary initiated network connections";
    rule.required_signals = {
        SignalType::ProcessFirstSeen,
        SignalType::ConnectionEstablished
    };
    rule.time_window = std::chrono::minutes{5};
    rule.base_score = 50;
    rule.alert_severity = Severity::Medium;
    return rule;
}

CorrelationRule binary_replacement_rule() {
    CorrelationRule rule;
    rule.name = "Binary Replacement Detected";
    rule.description = "System binary was replaced and subsequently executed";
    rule.required_signals = {
        SignalType::BinaryReplaced,
        SignalType::ProcessCreated
    };
    rule.time_window = std::chrono::minutes{30};
    rule.base_score = 80;
    rule.alert_severity = Severity::Critical;
    return rule;
}

CorrelationRule multiple_persistence_rule() {
    CorrelationRule rule;
    rule.name = "Multiple Persistence Points";
    rule.description = "Same binary installed multiple persistence mechanisms";
    rule.required_signals = {
        SignalType::MultiplePersistenceSameBinary
    };
    rule.time_window = std::chrono::hours{24};
    rule.base_score = 70;
    rule.alert_severity = Severity::High;
    return rule;
}

CorrelationRule tamper_attempt_rule() {
    CorrelationRule rule;
    rule.name = "Watchdog Tamper Attempt";
    rule.description = "Attempt to tamper with watchdog binary or configuration";
    rule.required_signals = {
        SignalType::WatchdogTamperAttempt
    };
    rule.time_window = std::chrono::minutes{1};
    rule.base_score = 90;
    rule.alert_severity = Severity::Critical;
    return rule;
}

std::vector<CorrelationRule> default_rules() {
    return {
        write_chmod_exec_rule(),
        exec_then_persist_rule(),
        persist_then_beacon_rule(),
        exec_then_privilege_rule(),
        full_attack_chain_rule(),
        first_seen_network_rule(),
        binary_replacement_rule(),
        multiple_persistence_rule(),
        tamper_attempt_rule()
    };
}

} // namespace rules

// -----------------------------------------------------------------------------
// Global Risk Engine
// -----------------------------------------------------------------------------

static std::unique_ptr<RiskEngine> g_risk_engine;
static std::mutex g_risk_engine_mutex;

RiskEngine& get_risk_engine() {
    std::lock_guard<std::mutex> lock(g_risk_engine_mutex);
    if (!g_risk_engine) {
        g_risk_engine = std::make_unique<RiskEngine>();
    }
    return *g_risk_engine;
}

void init_risk_engine() {
    std::lock_guard<std::mutex> lock(g_risk_engine_mutex);
    g_risk_engine = std::make_unique<RiskEngine>();
}

} // namespace watchdog

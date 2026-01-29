/**
 * CYBERSPEC WATCHDOG - Module Base Implementation
 */

#include "watchdog/module_base.hpp"
#include <chrono>

namespace watchdog {

ModuleBase::ModuleBase(ModuleId id, const std::string& name)
    : id_(id), name_(name) {}

ModuleBase::~ModuleBase() {
    stop();
}

bool ModuleBase::start() {
    if (state_ == ModuleState::Running) {
        return true;
    }
    
    set_state(ModuleState::Starting);
    stop_requested_ = false;
    started_at_ = now_timestamp();
    
    if (!on_start()) {
        set_state(ModuleState::Error);
        return false;
    }
    
    set_state(ModuleState::Running);
    
    worker_thread_ = std::thread([this]() {
        while (!stop_requested_.load()) {
            try {
                run_loop();
            } catch (const std::exception& e) {
                record_error(e.what());
            }
        }
    });
    
    return true;
}

void ModuleBase::stop() {
    if (state_ == ModuleState::Stopped) {
        return;
    }
    
    set_state(ModuleState::Stopping);
    stop_requested_ = true;
    
    on_stop();
    
    if (worker_thread_.joinable()) {
        worker_thread_.join();
    }
    
    set_state(ModuleState::Stopped);
}

ModuleStats ModuleBase::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    
    ModuleStats stats;
    stats.id = id_;
    stats.state = state_.load();
    stats.signals_emitted = signals_emitted_;
    stats.errors = errors_;
    stats.last_signal = last_signal_time_;
    stats.started_at = started_at_;
    stats.last_error = last_error_;
    
    return stats;
}

void ModuleBase::emit_signal(Signal signal) {
    signal.source = id_;
    SignalBus::instance().emit(signal);
    increment_signals();
}

SignalBuilder ModuleBase::make_signal(SignalType type, Severity severity) {
    return SignalBuilder(type, id_).severity(severity);
}

void ModuleBase::set_state(ModuleState state) {
    state_ = state;
}

void ModuleBase::increment_signals() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    signals_emitted_++;
    last_signal_time_ = now_timestamp();
}

void ModuleBase::record_error(const std::string& error) {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    errors_++;
    last_error_ = error;
}

bool ModuleBase::sleep_for(Duration duration) {
    auto end_time = std::chrono::steady_clock::now() + duration;
    
    while (std::chrono::steady_clock::now() < end_time) {
        if (stop_requested_.load()) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    
    return !stop_requested_.load();
}

} // namespace watchdog

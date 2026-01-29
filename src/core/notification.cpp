/**
 * CYBERSPEC WATCHDOG - Notification Implementation
 */

#include "watchdog/notification.hpp"
#include "watchdog/utils.hpp"
#include <objc/objc.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <dlfcn.h>

namespace watchdog {

// -----------------------------------------------------------------------------
// Notification Implementation using Objective-C Runtime
// -----------------------------------------------------------------------------

class Notification::Impl {
public:
    Impl() = default;
    ~Impl() = default;
    
    bool initialize() {
        // Load UserNotifications framework dynamically
        void* un_framework = dlopen(
            "/System/Library/Frameworks/UserNotifications.framework/UserNotifications",
            RTLD_LAZY
        );
        
        if (!un_framework) {
            // Fall back to NSUserNotificationCenter for older macOS
            use_legacy_ = true;
        }
        
        initialized_ = true;
        return true;
    }
    
    void send(const std::string& title, const std::string& body, Severity severity) {
        if (!initialized_) {
            initialize();
        }
        
        // Use osascript as a fallback - most reliable cross-version approach
        send_via_osascript(title, body, severity);
    }
    
    void send_via_osascript(const std::string& title, const std::string& body, 
                            Severity severity) {
        // Build notification message
        std::string subtitle;
        switch (severity) {
            case Severity::Critical:
                subtitle = "⚠️ CRITICAL";
                break;
            case Severity::High:
                subtitle = "🔴 HIGH RISK";
                break;
            case Severity::Medium:
                subtitle = "🟠 MEDIUM RISK";
                break;
            case Severity::Low:
                subtitle = "🟡 LOW RISK";
                break;
            default:
                subtitle = "ℹ️ INFO";
                break;
        }
        
        // Escape quotes in strings
        auto escape_quotes = [](const std::string& s) {
            std::string result;
            for (char c : s) {
                if (c == '"') result += "\\\"";
                else if (c == '\\') result += "\\\\";
                else result += c;
            }
            return result;
        };
        
        std::string escaped_title = escape_quotes(title);
        std::string escaped_body = escape_quotes(body);
        std::string escaped_subtitle = escape_quotes(subtitle);
        
        // Build osascript command
        std::ostringstream cmd;
        cmd << "osascript -e 'display notification \"" << escaped_body 
            << "\" with title \"" << escaped_title 
            << "\" subtitle \"" << escaped_subtitle << "\"' &>/dev/null &";
        
        // Execute asynchronously
        system(cmd.str().c_str());
    }
    
private:
    bool initialized_{false};
    bool use_legacy_{false};
};

// -----------------------------------------------------------------------------
// Notification Singleton
// -----------------------------------------------------------------------------

Notification& Notification::instance() {
    static Notification notification;
    return notification;
}

Notification::~Notification() = default;

bool Notification::initialize() {
    if (!impl_) {
        impl_ = std::make_unique<Impl>();
    }
    return impl_->initialize();
}

void Notification::send_alert(const Alert& alert) {
    if (!enabled_) return;
    if (alert.severity < min_severity_) return;
    
    std::ostringstream title;
    title << "Watchdog Alert [Risk: " << static_cast<int>(alert.risk_score) << "]";
    
    send(title.str(), alert.summary, alert.severity);
}

void Notification::send(const std::string& title, const std::string& body, 
                        Severity severity) {
    if (!enabled_) return;
    if (severity < min_severity_) return;
    
    if (!impl_) {
        impl_ = std::make_unique<Impl>();
        impl_->initialize();
    }
    
    impl_->send(title, body, severity);
}

void Notification::set_enabled(bool enabled) {
    enabled_ = enabled;
}

bool Notification::is_enabled() const {
    return enabled_;
}

void Notification::set_min_severity(Severity sev) {
    min_severity_ = sev;
}

Severity Notification::get_min_severity() const {
    return min_severity_;
}

} // namespace watchdog

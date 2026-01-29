/**
 * CYBERSPEC WATCHDOG - CLI & TUI
 */

#include "watchdog/types.hpp"
#include "watchdog/config.hpp"
#include "watchdog/ipc.hpp"
#include "watchdog/utils.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <sstream>
#include <ctime>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <cerrno>

namespace {

// =============================================================================
// ANSI & Terminal
// =============================================================================

namespace ansi {
    const std::string hide_cursor = "\033[?25l";
    const std::string show_cursor = "\033[?25h";
    const std::string home = "\033[H";
    const std::string clear = "\033[2J";
    const std::string clear_line = "\033[2K";
    const std::string reset = "\033[0m";
    const std::string bold = "\033[1m";
    const std::string dim = "\033[2m";
    const std::string reverse = "\033[7m";
    const std::string red = "\033[31m";
    const std::string green = "\033[32m";
    const std::string yellow = "\033[33m";
    const std::string cyan = "\033[36m";
    const std::string gray = "\033[90m";
    const std::string bright_red = "\033[91m";
    const std::string bright_green = "\033[92m";
    const std::string white = "\033[37m";
    const std::string bg_blue = "\033[44m";
    const std::string bg_gray = "\033[100m";
    
    std::string move_to(int row, int col) {
        return "\033[" + std::to_string(row) + ";" + std::to_string(col) + "H";
    }
}

bool g_colors = true;

std::string col(const std::string& color, const std::string& text) {
    return g_colors ? (color + text + ansi::reset) : text;
}

struct TermSize { int rows = 24, cols = 80; };

TermSize get_term_size() {
    TermSize s;
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        s.rows = ws.ws_row;
        s.cols = ws.ws_col;
    }
    return s;
}

std::string severity_str(watchdog::Severity sev) {
    switch (sev) {
        case watchdog::Severity::Critical: return col(ansi::bright_red, "CRIT");
        case watchdog::Severity::High: return col(ansi::red, "HIGH");
        case watchdog::Severity::Medium: return col(ansi::yellow, "MED ");
        case watchdog::Severity::Low: return col(ansi::cyan, "LOW ");
        default: return col(ansi::gray, "INFO");
    }
}

std::string now_time() {
    auto t = std::time(nullptr);
    char buf[16];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", std::localtime(&t));
    return buf;
}

std::string format_time(uint64_t ts) {
    if (ts == 0) return now_time();
    auto t = static_cast<time_t>(ts / 1000);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", std::localtime(&t));
    return buf;
}

std::string format_uptime(uint64_t s) {
    if (s < 60) return std::to_string(s) + "s";
    if (s < 3600) return std::to_string(s/60) + "m " + std::to_string(s%60) + "s";
    return std::to_string(s/3600) + "h " + std::to_string((s%3600)/60) + "m";
}

std::string truncate(const std::string& s, size_t max) {
    return (s.size() <= max) ? s : s.substr(0, max-3) + "...";
}

std::string hline(int w) {
    std::string l;
    for (int i = 0; i < w; i++) l += "─";
    return l;
}

void notify(const std::string& title, const std::string& msg, bool sound = false) {
    std::string script = "display notification \"" + msg + "\" with title \"" + title + "\"";
    if (sound) script += " sound name \"Basso\"";
    std::string cmd = "osascript -e '" + script + "' &>/dev/null &";
    std::system(cmd.c_str());
}

// =============================================================================
// CLI Commands
// =============================================================================

void print_help() {
    std::cout << col(ansi::bold, "CYBERSPEC WATCHDOG") << " - Endpoint Defense Agent\n\n"
              << col(ansi::bold, "Usage:") << " watchdog [command]\n\n"
              << col(ansi::bold, "Commands:\n")
              << "  " << col(ansi::cyan, "tui") << "         Interactive dashboard (default)\n"
              << "  " << col(ansi::cyan, "status") << "      Show daemon status\n"
              << "  " << col(ansi::cyan, "alerts") << "      Show recent alerts\n"
              << "  " << col(ansi::cyan, "start") << "       Start daemon (sudo)\n"
              << "  " << col(ansi::cyan, "stop") << "        Stop daemon (sudo)\n"
              << "  " << col(ansi::cyan, "help") << "        This message\n\n";
}

int cmd_status(const std::string& sock) {
    watchdog::ipc::Client c(sock);
    if (!c.connect()) {
        std::cerr << col(ansi::red, "Error: ") << "Cannot connect to daemon\n";
        return 1;
    }
    auto st = c.get_status();
    std::cout << "\n  " << col(ansi::bold, "WATCHDOG STATUS") << "\n  " << hline(35) << "\n"
              << "  Status:  " << (st && st->running ? col(ansi::bright_green, "● RUNNING") : col(ansi::red, "○ STOPPED")) << "\n"
              << "  Signals: " << (st ? st->total_signals : 0) << "\n"
              << "  Alerts:  " << (st ? st->total_alerts : 0) << "\n\n";
    return 0;
}

int cmd_alerts(const std::string& sock) {
    watchdog::ipc::Client c(sock);
    if (!c.connect()) {
        std::cerr << col(ansi::red, "Error: ") << "Cannot connect\n";
        return 1;
    }
    auto alerts = c.get_alerts(20);
    std::cout << "\n  " << col(ansi::bold, "RECENT ALERTS") << " (" << alerts.size() << ")\n";
    for (const auto& a : alerts) {
        std::cout << "  " << col(ansi::gray, format_time(a.timestamp)) << " "
                  << severity_str(a.severity) << " " << truncate(a.title, 50) << "\n";
    }
    std::cout << "\n";
    return 0;
}

int cmd_start() {
    if (geteuid() != 0) {
        std::cerr << col(ansi::red, "Error: ") << "Requires sudo\n";
        return 1;
    }
    std::cout << "Starting daemon...\n";
    std::system("watchdogd &");
    sleep(2);
    if (access(watchdog::paths::IPC_SOCKET, F_OK) == 0) {
        std::cout << col(ansi::bright_green, "✓ Started\n");
        notify("Watchdog", "Daemon started");
        return 0;
    }
    std::cerr << col(ansi::red, "Failed to start\n");
    return 1;
}

int cmd_stop() {
    if (geteuid() != 0) {
        std::cerr << col(ansi::red, "Error: ") << "Requires sudo\n";
        return 1;
    }
    std::system("pkill -9 -f watchdogd 2>/dev/null");
    unlink(watchdog::paths::IPC_SOCKET);
    std::cout << col(ansi::bright_green, "✓ Stopped\n");
    return 0;
}

// =============================================================================
// TUI
// =============================================================================

class TUI {
public:
    explicit TUI(const std::string& sock) : socket_(sock) {}
    
    int run() {
        // Save terminal state
        if (tcgetattr(STDIN_FILENO, &orig_term_) < 0) {
            std::cerr << "Failed to get terminal attributes\n";
            return 1;
        }
        
        // Set raw mode
        struct termios raw = orig_term_;
        raw.c_lflag &= ~(ECHO | ICANON);  // Keep ISIG enabled for Ctrl+C
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 1;  // 100ms timeout on read
        
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) < 0) {
            std::cerr << "Failed to set terminal\n";
            return 1;
        }
        
        running_ = true;
        
        // Initial setup
        std::cout << ansi::clear << ansi::home << ansi::hide_cursor << std::flush;
        
        refresh_data();
        
        // Main loop
        while (running_) {
            render();
            process_input();
            
            // Auto-refresh every 3s
            auto now = std::time(nullptr);
            if (now - last_refresh_ >= 3) {
                refresh_data();
            }
        }
        
        // Restore terminal
        std::cout << ansi::show_cursor << ansi::clear << ansi::home << std::flush;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig_term_);
        
        return 0;
    }
    
private:
    std::string socket_;
    struct termios orig_term_;
    bool running_ = false;
    int tab_ = 0;  // 0=dashboard, 1=alerts, 2=timeline, 3=help
    int scroll_ = 0;
    
    bool connected_ = false;
    watchdog::DaemonStatus status_;
    std::vector<watchdog::Alert> alerts_;
    std::vector<watchdog::Signal> signals_;
    
    time_t last_refresh_ = 0;
    size_t prev_alert_count_ = 0;
    
    void refresh_data() {
        last_refresh_ = std::time(nullptr);
        
        watchdog::ipc::Client client(socket_);
        if (!client.connect()) {
            connected_ = false;
            return;
        }
        
        connected_ = true;
        
        if (auto s = client.get_status()) {
            status_ = *s;
            status_.running = true;
        }
        
        auto new_alerts = client.get_alerts(50);
        
        // Notify on new high-severity alerts
        if (new_alerts.size() > prev_alert_count_ && prev_alert_count_ > 0) {
            for (size_t i = 0; i < new_alerts.size() - prev_alert_count_; i++) {
                if (new_alerts[i].severity <= watchdog::Severity::High) {
                    notify("⚠️ Security Alert", new_alerts[i].title, true);
                }
            }
        }
        prev_alert_count_ = new_alerts.size();
        alerts_ = std::move(new_alerts);
        
        signals_ = client.get_signals(50);
    }
    
    void process_input() {
        char c = 0;
        ssize_t n = read(STDIN_FILENO, &c, 1);
        
        if (n <= 0) return;  // No input or error
        
        // Handle escape sequences (arrows)
        if (c == '\033') {
            char seq[2] = {0};
            if (read(STDIN_FILENO, &seq[0], 1) == 1 && seq[0] == '[') {
                if (read(STDIN_FILENO, &seq[1], 1) == 1) {
                    switch (seq[1]) {
                        case 'A': scroll_ = std::max(0, scroll_ - 1); return;
                        case 'B': scroll_++; return;
                        case 'C': tab_ = (tab_ + 1) % 4; scroll_ = 0; return;
                        case 'D': tab_ = (tab_ + 3) % 4; scroll_ = 0; return;
                    }
                }
            }
            return;
        }
        
        switch (c) {
            case 'q': case 'Q': case 3:  // 3 = Ctrl+C
                running_ = false;
                break;
            case '1': tab_ = 0; scroll_ = 0; break;
            case '2': tab_ = 1; scroll_ = 0; break;
            case '3': tab_ = 2; scroll_ = 0; break;
            case '?': case 'h': tab_ = 3; break;
            case 'r': case 'R': refresh_data(); break;
            case 'j': scroll_++; break;
            case 'k': scroll_ = std::max(0, scroll_ - 1); break;
            case '\t': tab_ = (tab_ + 1) % 4; scroll_ = 0; break;
            case 'n': notify("Watchdog", "Test notification"); break;
        }
    }
    
    void render() {
        TermSize ts = get_term_size();
        std::ostringstream out;
        
        out << ansi::home;
        
        // === HEADER ===
        out << ansi::bg_blue << ansi::white << ansi::bold << " WATCHDOG " << ansi::reset
            << ansi::bg_blue << ansi::white;
        
        if (connected_) {
            out << ansi::bright_green << "● " << ansi::reset << ansi::bg_blue << ansi::white << "ACTIVE";
        } else {
            out << ansi::red << "○ " << ansi::reset << ansi::bg_blue << ansi::white << "OFFLINE";
        }
        
        std::string timestr = now_time();
        int pad = ts.cols - 18 - (int)timestr.size();
        for (int i = 0; i < pad; i++) out << " ";
        out << timestr << " " << ansi::reset << "\n";
        
        // === TABS ===
        const char* tabs[] = {"1:Dashboard", "2:Alerts", "3:Timeline", "?:Help"};
        out << " ";
        for (int i = 0; i < 4; i++) {
            if (i == tab_) {
                out << ansi::reverse << ansi::bold;
            } else {
                out << ansi::dim;
            }
            out << " " << tabs[i] << " " << ansi::reset << " ";
        }
        if (!alerts_.empty()) {
            out << ansi::bg_blue << ansi::white << " " << alerts_.size() << " alerts " << ansi::reset;
        }
        out << "\n";
        
        // === SEPARATOR ===
        out << ansi::gray;
        for (int i = 0; i < ts.cols; i++) out << "─";
        out << ansi::reset << "\n";
        
        // === CONTENT ===
        std::vector<std::string> lines;
        
        if (!connected_) {
            lines.push_back("");
            lines.push_back("  " + col(ansi::red, "⚠ NOT CONNECTED"));
            lines.push_back("");
            lines.push_back("  Daemon is not running.");
            lines.push_back("");
            lines.push_back("  To start:");
            lines.push_back("    " + col(ansi::cyan, "sudo watchdog start"));
            lines.push_back("");
            lines.push_back("  Press 'r' to retry, 'q' to quit");
        } else {
            switch (tab_) {
                case 0: render_dashboard(lines, ts); break;
                case 1: render_alerts(lines, ts); break;
                case 2: render_timeline(lines, ts); break;
                case 3: render_help(lines); break;
            }
        }
        
        // Output with scroll
        int content_rows = ts.rows - 5;
        scroll_ = std::min(scroll_, std::max(0, (int)lines.size() - content_rows));
        
        for (int i = 0; i < content_rows; i++) {
            out << ansi::clear_line;
            int idx = scroll_ + i;
            if (idx < (int)lines.size()) {
                out << lines[idx];
            }
            out << "\n";
        }
        
        // === FOOTER ===
        out << ansi::move_to(ts.rows, 1) << ansi::bg_gray << ansi::white
            << " q:Quit  r:Refresh  1-3:Tabs  ↑↓/jk:Scroll  n:Test notify ";
        int fpad = ts.cols - 54;
        for (int i = 0; i < fpad; i++) out << " ";
        out << ansi::reset;
        
        std::cout << out.str() << std::flush;
    }
    
    void render_dashboard(std::vector<std::string>& lines, const TermSize&) {
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "STATUS"));
        lines.push_back("  ╭──────────────────────────────────╮");
        lines.push_back("  │ Daemon:  " + (status_.running ? col(ansi::bright_green, "Running") : col(ansi::red, "Stopped")) + "                  │");
        lines.push_back("  │ PID:     " + std::to_string(status_.pid) + std::string(26 - std::to_string(status_.pid).size(), ' ') + "│");
        lines.push_back("  │ Uptime:  " + format_uptime(status_.uptime_seconds) + std::string(26 - format_uptime(status_.uptime_seconds).size(), ' ') + "│");
        lines.push_back("  │ Signals: " + std::to_string(status_.total_signals) + std::string(26 - std::to_string(status_.total_signals).size(), ' ') + "│");
        lines.push_back("  │ Alerts:  " + std::to_string(status_.total_alerts) + std::string(26 - std::to_string(status_.total_alerts).size(), ' ') + "│");
        lines.push_back("  ╰──────────────────────────────────╯");
        
        if (!status_.modules.empty()) {
            lines.push_back("");
            lines.push_back("  " + col(ansi::bold, "MODULES"));
            for (const auto& m : status_.modules) {
                std::string icon = (m.state == watchdog::ModuleState::Running) 
                    ? col(ansi::bright_green, "●") : col(ansi::gray, "○");
                lines.push_back("  " + icon + " " + watchdog::module_name(m.id));
            }
        }
        
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "RECENT ALERTS"));
        if (alerts_.empty()) {
            lines.push_back("  " + col(ansi::dim, "No alerts - system healthy"));
        } else {
            int n = 0;
            for (const auto& a : alerts_) {
                if (n++ >= 5) break;
                lines.push_back("  " + col(ansi::gray, format_time(a.timestamp)) + " " +
                               severity_str(a.severity) + " " + truncate(a.title, 50));
            }
        }
    }
    
    void render_alerts(std::vector<std::string>& lines, const TermSize& ts) {
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "ALERTS") + " (" + std::to_string(alerts_.size()) + ")");
        lines.push_back("");
        
        if (alerts_.empty()) {
            lines.push_back("  " + col(ansi::bright_green, "✓") + " No alerts");
            return;
        }
        
        for (const auto& a : alerts_) {
            lines.push_back("  " + col(ansi::gray, format_time(a.timestamp)) + "  " +
                           severity_str(a.severity) + "  " + truncate(a.title, ts.cols - 25));
        }
    }
    
    void render_timeline(std::vector<std::string>& lines, const TermSize& ts) {
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "TIMELINE") + " (" + std::to_string(signals_.size()) + " events)");
        lines.push_back("");
        
        if (signals_.empty()) {
            lines.push_back("  " + col(ansi::dim, "No events"));
            return;
        }
        
        for (const auto& s : signals_) {
            lines.push_back("  " + col(ansi::gray, format_time(s.timestamp)) + "  " +
                           severity_str(s.severity) + "  " + truncate(s.summary, ts.cols - 25));
        }
    }
    
    void render_help(std::vector<std::string>& lines) {
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "KEYBOARD"));
        lines.push_back("");
        lines.push_back("  " + col(ansi::cyan, "1-3") + "     Switch tabs");
        lines.push_back("  " + col(ansi::cyan, "Tab") + "     Next tab");
        lines.push_back("  " + col(ansi::cyan, "←/→") + "     Prev/Next tab");
        lines.push_back("  " + col(ansi::cyan, "↑/↓") + "     Scroll");
        lines.push_back("  " + col(ansi::cyan, "j/k") + "     Scroll (vim)");
        lines.push_back("  " + col(ansi::cyan, "r") + "       Refresh");
        lines.push_back("  " + col(ansi::cyan, "n") + "       Test notification");
        lines.push_back("  " + col(ansi::cyan, "q") + "       Quit");
        lines.push_back("");
        lines.push_back("  " + col(ansi::bold, "CLI"));
        lines.push_back("");
        lines.push_back("  " + col(ansi::cyan, "sudo watchdog start") + "  Start daemon");
        lines.push_back("  " + col(ansi::cyan, "sudo watchdog stop") + "   Stop daemon");
        lines.push_back("  " + col(ansi::cyan, "watchdog status") + "      Show status");
    }
};

} // namespace

// =============================================================================
// Main
// =============================================================================

int main(int argc, char* argv[]) {
    std::string socket = watchdog::paths::IPC_SOCKET;
    std::string cmd;
    
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--no-color") g_colors = false;
        else if (arg == "-h" || arg == "--help") { print_help(); return 0; }
        else if (cmd.empty()) cmd = arg;
    }
    
    if (cmd == "help") { print_help(); return 0; }
    if (cmd == "start") return cmd_start();
    if (cmd == "stop") return cmd_stop();
    if (cmd == "status") return cmd_status(socket);
    if (cmd == "alerts") return cmd_alerts(socket);
    
    // Default: TUI
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        print_help();
        return 0;
    }
    
    TUI tui(socket);
    return tui.run();
}

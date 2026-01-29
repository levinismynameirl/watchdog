/**
 * CYBERSPEC WATCHDOG - Timeline Storage Implementation
 * 
 * Uses SQLite for durable storage of signals and alerts.
 */

#include "watchdog/timeline.hpp"
#include "watchdog/config.hpp"
#include "watchdog/utils.hpp"
#include <sqlite3.h>
#include <mutex>
#include <sstream>

namespace watchdog {

// -----------------------------------------------------------------------------
// Timeline Implementation
// -----------------------------------------------------------------------------

class Timeline::Impl {
public:
    explicit Impl(const std::string& db_path) : db_path_(db_path) {
        init_database();
    }
    
    ~Impl() {
        if (db_) {
            sqlite3_close(db_);
        }
    }
    
    bool init_database() {
        int rc = sqlite3_open(db_path_.c_str(), &db_);
        if (rc != SQLITE_OK) {
            return false;
        }
        
        // Enable WAL mode for better concurrency
        execute("PRAGMA journal_mode=WAL;");
        execute("PRAGMA synchronous=NORMAL;");
        execute("PRAGMA cache_size=10000;");
        
        // Create signals table
        execute(R"(
            CREATE TABLE IF NOT EXISTS signals (
                id INTEGER PRIMARY KEY,
                type INTEGER NOT NULL,
                type_name TEXT NOT NULL,
                source INTEGER NOT NULL,
                source_name TEXT NOT NULL,
                severity INTEGER NOT NULL,
                confidence REAL NOT NULL,
                timestamp INTEGER NOT NULL,
                summary TEXT NOT NULL,
                details TEXT,
                related_pid INTEGER,
                related_path TEXT,
                related_hash TEXT,
                payload_json TEXT,
                created_at INTEGER DEFAULT (strftime('%s', 'now') * 1000)
            );
        )");
        
        // Create alerts table
        execute(R"(
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_score INTEGER NOT NULL,
                severity INTEGER NOT NULL,
                timestamp INTEGER NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                analyst_notes TEXT,
                signal_ids TEXT,
                acknowledged INTEGER DEFAULT 0,
                acknowledged_at INTEGER,
                created_at INTEGER DEFAULT (strftime('%s', 'now') * 1000)
            );
        )");
        
        // Create first_seen table for tracking new binaries/paths
        execute(R"(
            CREATE TABLE IF NOT EXISTS first_seen (
                hash TEXT PRIMARY KEY,
                path TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            );
        )");
        
        // Create indices
        execute("CREATE INDEX IF NOT EXISTS idx_signals_timestamp ON signals(timestamp);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_type ON signals(type);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_source ON signals(source);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_severity ON signals(severity);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_pid ON signals(related_pid);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_path ON signals(related_path);");
        execute("CREATE INDEX IF NOT EXISTS idx_signals_hash ON signals(related_hash);");
        execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);");
        execute("CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);");
        
        return true;
    }
    
    bool store(const Signal& signal) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        const char* sql = R"(
            INSERT INTO signals (id, type, type_name, source, source_name, severity, 
                                confidence, timestamp, summary, details, related_pid,
                                related_path, related_hash, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        )";
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }
        
        sqlite3_bind_int64(stmt, 1, signal.id);
        sqlite3_bind_int(stmt, 2, static_cast<int>(signal.type));
        sqlite3_bind_text(stmt, 3, signal_type_name(signal.type), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, static_cast<int>(signal.source));
        sqlite3_bind_text(stmt, 5, module_name(signal.source), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 6, static_cast<int>(signal.severity));
        sqlite3_bind_double(stmt, 7, signal.confidence);
        sqlite3_bind_int64(stmt, 8, signal.timestamp);
        sqlite3_bind_text(stmt, 9, signal.summary.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, signal.details.c_str(), -1, SQLITE_TRANSIENT);
        
        if (signal.related_pid > 0) {
            sqlite3_bind_int(stmt, 11, signal.related_pid);
        } else {
            sqlite3_bind_null(stmt, 11);
        }
        
        if (!signal.related_path.empty()) {
            sqlite3_bind_text(stmt, 12, signal.related_path.c_str(), -1, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 12);
        }
        
        if (!signal.related_hash.empty()) {
            sqlite3_bind_text(stmt, 13, signal.related_hash.c_str(), -1, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 13);
        }
        
        // Store full signal JSON as payload
        sqlite3_bind_text(stmt, 14, signal.to_json().c_str(), -1, SQLITE_TRANSIENT);
        
        bool success = sqlite3_step(stmt) == SQLITE_DONE;
        sqlite3_finalize(stmt);
        
        return success;
    }
    
    std::vector<Signal> query(const TimelineQuery& q) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<Signal> results;
        
        std::ostringstream sql;
        sql << "SELECT id, type, source, severity, confidence, timestamp, "
            << "summary, details, related_pid, related_path, related_hash, payload_json "
            << "FROM signals WHERE 1=1";
        
        std::vector<std::pair<int, int64_t>> int_bindings;
        std::vector<std::pair<int, std::string>> str_bindings;
        int bind_idx = 1;
        
        if (q.start_time) {
            sql << " AND timestamp >= ?";
            int_bindings.push_back({bind_idx++, *q.start_time});
        }
        if (q.end_time) {
            sql << " AND timestamp <= ?";
            int_bindings.push_back({bind_idx++, *q.end_time});
        }
        if (q.signal_type) {
            sql << " AND type = ?";
            int_bindings.push_back({bind_idx++, static_cast<int>(*q.signal_type)});
        }
        if (q.module_id) {
            sql << " AND source = ?";
            int_bindings.push_back({bind_idx++, static_cast<int>(*q.module_id)});
        }
        if (q.min_severity) {
            sql << " AND severity >= ?";
            int_bindings.push_back({bind_idx++, static_cast<int>(*q.min_severity)});
        }
        if (q.pid) {
            sql << " AND related_pid = ?";
            int_bindings.push_back({bind_idx++, *q.pid});
        }
        if (q.path_contains) {
            sql << " AND related_path LIKE ?";
            str_bindings.push_back({bind_idx++, "%" + *q.path_contains + "%"});
        }
        if (q.hash) {
            sql << " AND related_hash = ?";
            str_bindings.push_back({bind_idx++, *q.hash});
        }
        
        sql << " ORDER BY timestamp " << (q.descending ? "DESC" : "ASC");
        sql << " LIMIT " << q.limit;
        if (q.offset > 0) {
            sql << " OFFSET " << q.offset;
        }
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql.str().c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            return results;
        }
        
        for (const auto& [idx, val] : int_bindings) {
            sqlite3_bind_int64(stmt, idx, val);
        }
        for (const auto& [idx, val] : str_bindings) {
            sqlite3_bind_text(stmt, idx, val.c_str(), -1, SQLITE_TRANSIENT);
        }
        
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            Signal sig;
            sig.id = sqlite3_column_int64(stmt, 0);
            sig.type = static_cast<SignalType>(sqlite3_column_int(stmt, 1));
            sig.source = static_cast<ModuleId>(sqlite3_column_int(stmt, 2));
            sig.severity = static_cast<Severity>(sqlite3_column_int(stmt, 3));
            sig.confidence = sqlite3_column_double(stmt, 4);
            sig.timestamp = sqlite3_column_int64(stmt, 5);
            sig.summary = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 6));
            
            if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
                sig.details = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 7));
            }
            if (sqlite3_column_type(stmt, 8) != SQLITE_NULL) {
                sig.related_pid = sqlite3_column_int(stmt, 8);
            }
            if (sqlite3_column_type(stmt, 9) != SQLITE_NULL) {
                sig.related_path = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 9));
            }
            if (sqlite3_column_type(stmt, 10) != SQLITE_NULL) {
                sig.related_hash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 10));
            }
            
            results.push_back(sig);
        }
        
        sqlite3_finalize(stmt);
        return results;
    }
    
    bool store_alert(const Alert& alert) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        const char* sql = R"(
            INSERT INTO alerts (risk_score, severity, timestamp, title, summary, 
                               analyst_notes, signal_ids, acknowledged, acknowledged_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        )";
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }
        
        // Convert signal IDs to comma-separated string
        std::ostringstream ids_str;
        for (size_t i = 0; i < alert.signal_ids.size(); ++i) {
            if (i > 0) ids_str << ",";
            ids_str << alert.signal_ids[i];
        }
        
        sqlite3_bind_int(stmt, 1, alert.risk_score);
        sqlite3_bind_int(stmt, 2, static_cast<int>(alert.severity));
        sqlite3_bind_int64(stmt, 3, alert.timestamp);
        sqlite3_bind_text(stmt, 4, alert.title.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, alert.summary.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, alert.analyst_notes.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, ids_str.str().c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 8, alert.acknowledged ? 1 : 0);
        
        if (alert.acknowledged_at > 0) {
            sqlite3_bind_int64(stmt, 9, alert.acknowledged_at);
        } else {
            sqlite3_bind_null(stmt, 9);
        }
        
        bool success = sqlite3_step(stmt) == SQLITE_DONE;
        sqlite3_finalize(stmt);
        
        return success;
    }
    
    std::vector<Alert> get_alerts(uint32_t limit, bool unacknowledged_only) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<Alert> results;
        
        std::ostringstream sql;
        sql << "SELECT id, risk_score, severity, timestamp, title, summary, "
            << "analyst_notes, signal_ids, acknowledged, acknowledged_at "
            << "FROM alerts";
        
        if (unacknowledged_only) {
            sql << " WHERE acknowledged = 0";
        }
        
        sql << " ORDER BY timestamp DESC LIMIT " << limit;
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql.str().c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            return results;
        }
        
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            Alert alert;
            alert.id = sqlite3_column_int64(stmt, 0);
            alert.risk_score = sqlite3_column_int(stmt, 1);
            alert.severity = static_cast<Severity>(sqlite3_column_int(stmt, 2));
            alert.timestamp = sqlite3_column_int64(stmt, 3);
            alert.title = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));
            alert.summary = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 5));
            
            if (sqlite3_column_type(stmt, 6) != SQLITE_NULL) {
                alert.analyst_notes = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 6));
            }
            
            // Parse signal IDs
            if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
                std::string ids_str = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 7));
                auto parts = utils::split(ids_str, ',');
                for (const auto& p : parts) {
                    if (!p.empty()) {
                        alert.signal_ids.push_back(std::stoull(p));
                    }
                }
            }
            
            alert.acknowledged = sqlite3_column_int(stmt, 8) != 0;
            if (sqlite3_column_type(stmt, 9) != SQLITE_NULL) {
                alert.acknowledged_at = sqlite3_column_int64(stmt, 9);
            }
            
            results.push_back(alert);
        }
        
        sqlite3_finalize(stmt);
        return results;
    }
    
    bool acknowledge_alert(uint64_t id) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        const char* sql = "UPDATE alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?;";
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }
        
        sqlite3_bind_int64(stmt, 1, now_timestamp());
        sqlite3_bind_int64(stmt, 2, id);
        
        bool success = sqlite3_step(stmt) == SQLITE_DONE;
        sqlite3_finalize(stmt);
        
        return success;
    }
    
    uint64_t total_signals() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return count_table("signals");
    }
    
    uint64_t total_alerts() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return count_table("alerts");
    }
    
    bool is_first_seen_binary(const HashValue& hash) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        const char* sql = "SELECT 1 FROM first_seen WHERE hash = ? LIMIT 1;";
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return true; // Assume first seen on error
        }
        
        sqlite3_bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
        bool found = sqlite3_step(stmt) == SQLITE_ROW;
        sqlite3_finalize(stmt);
        
        return !found;
    }
    
    void record_first_seen(const HashValue& hash, const std::string& path) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        const char* sql = "INSERT OR IGNORE INTO first_seen (hash, path, timestamp) VALUES (?, ?, ?);";
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return;
        }
        
        sqlite3_bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, path.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, now_timestamp());
        
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    
    bool vacuum() {
        std::lock_guard<std::mutex> lock(mutex_);
        return execute("VACUUM;");
    }
    
    bool prune_older_than(Duration age) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        auto cutoff = now_timestamp() - std::chrono::duration_cast<std::chrono::milliseconds>(age).count();
        
        std::ostringstream sql;
        sql << "DELETE FROM signals WHERE timestamp < " << cutoff << ";";
        
        return execute(sql.str().c_str());
    }
    
private:
    bool execute(const char* sql) {
        char* err_msg = nullptr;
        int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err_msg);
        if (err_msg) {
            sqlite3_free(err_msg);
        }
        return rc == SQLITE_OK;
    }
    
    uint64_t count_table(const char* table) const {
        std::ostringstream sql;
        sql << "SELECT COUNT(*) FROM " << table << ";";
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db_, sql.str().c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            return 0;
        }
        
        uint64_t count = 0;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = sqlite3_column_int64(stmt, 0);
        }
        
        sqlite3_finalize(stmt);
        return count;
    }
    
    std::string db_path_;
    sqlite3* db_{nullptr};
    mutable std::mutex mutex_;
};

// -----------------------------------------------------------------------------
// Timeline Public Interface
// -----------------------------------------------------------------------------

Timeline::Timeline(const std::string& db_path) 
    : impl_(std::make_unique<Impl>(db_path)) {}

Timeline::~Timeline() = default;

Timeline::Timeline(Timeline&&) noexcept = default;
Timeline& Timeline::operator=(Timeline&&) noexcept = default;

bool Timeline::store(const Signal& signal) {
    return impl_->store(signal);
}

std::vector<Signal> Timeline::query(const TimelineQuery& q) {
    return impl_->query(q);
}

bool Timeline::store_alert(const Alert& alert) {
    return impl_->store_alert(alert);
}

std::vector<Alert> Timeline::get_alerts(uint32_t limit, bool unacknowledged_only) {
    return impl_->get_alerts(limit, unacknowledged_only);
}

bool Timeline::acknowledge_alert(uint64_t id) {
    return impl_->acknowledge_alert(id);
}

uint64_t Timeline::total_signals() const {
    return impl_->total_signals();
}

uint64_t Timeline::total_alerts() const {
    return impl_->total_alerts();
}

bool Timeline::is_first_seen_binary(const HashValue& hash) {
    return impl_->is_first_seen_binary(hash);
}

void Timeline::record_first_seen(const HashValue& hash, const std::string& path) {
    impl_->record_first_seen(hash, path);
}

bool Timeline::vacuum() {
    return impl_->vacuum();
}

bool Timeline::prune_older_than(Duration age) {
    return impl_->prune_older_than(age);
}

// -----------------------------------------------------------------------------
// TimelineQuery Factory Methods
// -----------------------------------------------------------------------------

TimelineQuery TimelineQuery::last_n(uint32_t n) {
    TimelineQuery q;
    q.limit = n;
    q.descending = true;
    return q;
}

TimelineQuery TimelineQuery::last_duration(Duration d) {
    TimelineQuery q;
    q.start_time = now_timestamp() - std::chrono::duration_cast<std::chrono::milliseconds>(d).count();
    q.descending = true;
    return q;
}

TimelineQuery TimelineQuery::for_process(ProcessId pid) {
    TimelineQuery q;
    q.pid = pid;
    q.descending = true;
    return q;
}

TimelineQuery TimelineQuery::alerts_only() {
    TimelineQuery q;
    q.min_severity = Severity::Medium;
    q.descending = true;
    return q;
}

// -----------------------------------------------------------------------------
// Global Timeline
// -----------------------------------------------------------------------------

static std::unique_ptr<Timeline> g_timeline;
static std::mutex g_timeline_mutex;

Timeline& get_timeline() {
    std::lock_guard<std::mutex> lock(g_timeline_mutex);
    if (!g_timeline) {
        g_timeline = std::make_unique<Timeline>(paths::TIMELINE_DB);
    }
    return *g_timeline;
}

void init_timeline(const std::string& db_path) {
    std::lock_guard<std::mutex> lock(g_timeline_mutex);
    g_timeline = std::make_unique<Timeline>(db_path);
}

// -----------------------------------------------------------------------------
// Alert JSON Methods
// -----------------------------------------------------------------------------

std::string Alert::to_json() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"id\":" << id << ",";
    oss << "\"risk_score\":" << static_cast<int>(risk_score) << ",";
    oss << "\"severity\":\"" << severity_name(severity) << "\",";
    oss << "\"timestamp\":" << timestamp << ",";
    oss << "\"timestamp_str\":\"" << utils::format_timestamp(timestamp) << "\",";
    oss << "\"title\":\"" << utils::escape_json_string(title) << "\",";
    oss << "\"summary\":\"" << utils::escape_json_string(summary) << "\",";
    oss << "\"analyst_notes\":\"" << utils::escape_json_string(analyst_notes) << "\",";
    oss << "\"signal_ids\":[";
    for (size_t i = 0; i < signal_ids.size(); ++i) {
        if (i > 0) oss << ",";
        oss << signal_ids[i];
    }
    oss << "],";
    oss << "\"acknowledged\":" << (acknowledged ? "true" : "false");
    if (acknowledged_at > 0) {
        oss << ",\"acknowledged_at\":" << acknowledged_at;
    }
    oss << "}";
    return oss.str();
}

} // namespace watchdog

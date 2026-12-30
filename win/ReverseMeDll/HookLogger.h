#pragma once
#include <string>
#include <deque>
#include <mutex>
#include <cstdint>

class HookLogger {
public:
    static constexpr size_t kMaxEntries = 1000;

    // Called from OnCallThunk (any thread)
    void Push(const std::string& entry) {
        std::lock_guard<std::mutex> lk(_mtx);
        if (_buf.size() >= kMaxEntries) {
            _dropped++;
            _buf.pop_front();
        }
        _buf.push_back(entry);
    }

    // Called from GETLOGS handler — drains everything since last call
    std::string Drain() {
        std::lock_guard<std::mutex> lk(_mtx);
        std::string out;

        if (_dropped > 0) {
            out += "[HookLogger] " + std::to_string(_dropped)
                + " entries dropped (buffer full)\n";
            _dropped = 0;
        }

        for (auto& e : _buf)
            out += e;

        _buf.clear();
        return out;
    }

    bool Empty() {
        std::lock_guard<std::mutex> lk(_mtx);
        return _buf.empty() && _dropped == 0;
    }

private:
    std::deque<std::string> _buf;
    std::mutex              _mtx;
    size_t                  _dropped = 0;
};

extern HookLogger g_HookLog;
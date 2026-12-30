#pragma once
//
// dc/Prof.h — per-pass CPU profile of the decompiler (REVERSEME_DC_PROF=<dir>).
//
// Each pass marks its stretch of code; the thread's CPU time is added to the pass's row, exclusive of the passes
// nested inside it (the summary of a callee decompiled in the middle of ResolveCalls is the callee's own rows). Each
// process appends its rows to <dir>/prof.<pid>.tsv when it ends (the decompile-all workers flush at the end of their
// loop); tools/emit/dcprof.py adds the files up. Off (the variable unset) it costs one load per mark.
//
#include <ctime>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <string>
#include <vector>
#include <unistd.h>

namespace dc { namespace prof {

inline const char* Dir() { static const char* d = getenv("REVERSEME_DC_PROF"); return d && *d ? d : nullptr; }
#ifdef _WIN32
inline double Cpu() { return (double)std::clock() / CLOCKS_PER_SEC; }   // the process's CPU time (no per-thread clock without <windows.h>)
#else
inline double Cpu() { timespec ts; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts); return ts.tv_sec + ts.tv_nsec * 1e-9; }
#endif

struct Row { double sec = 0; uint64_t n = 0; };
struct Table {
    std::mutex mu;
    std::map<std::string, Row> rows;
    int owner = (int)getpid();
    void mine() { if (owner != (int)getpid()) { rows.clear(); owner = (int)getpid(); } }   // a forked worker starts from zero, not from its parent's rows
    void add(const char* name, double s) { std::lock_guard<std::mutex> lk(mu); mine(); Row& r = rows[name]; r.sec += s; ++r.n; }
    void flush() {
        const char* d = Dir();
        std::lock_guard<std::mutex> lk(mu);
        mine();
        if (!d || rows.empty()) return;
        char p[1024]; snprintf(p, sizeof p, "%s/prof.%d.tsv", d, (int)getpid());
        if (FILE* f = fopen(p, "w")) { for (auto& [k, r] : rows) fprintf(f, "%s\t%.6f\t%llu\n", k.c_str(), r.sec, (unsigned long long)r.n); fclose(f); }
    }
    ~Table() { flush(); }
};
inline Table& T() { static Table t; return t; }
inline void Flush() { if (Dir()) T().flush(); }

struct Frame { const char* name; double t0; };
inline std::vector<Frame>& Stack() { thread_local std::vector<Frame> s; return s; }
inline void Push(const char* name) {
    if (!Dir()) return;
    auto& s = Stack(); double now = Cpu();
    if (!s.empty()) T().add(s.back().name, now - s.back().t0);   // the enclosing pass stops counting
    s.push_back({ name, now });
}
inline void Pop() {
    if (!Dir()) return;
    auto& s = Stack(); if (s.empty()) return;
    double now = Cpu();
    T().add(s.back().name, now - s.back().t0);
    s.pop_back();
    if (!s.empty()) s.back().t0 = now;
}
// One pass for the life of the object.
struct Scope { bool on; explicit Scope(const char* n) : on(Dir() != nullptr) { if (on) Push(n); } ~Scope() { if (on) Pop(); } };
// A run of consecutive passes: m("lift"); ...; m("ssa"); ... each call ends the previous stretch.
struct Mark {
    bool on = Dir() != nullptr, open = false;
    void operator()(const char* n) { if (!on) return; if (open) Pop(); Push(n); open = true; }
    ~Mark() { if (on && open) Pop(); }
};

} } // namespace dc::prof

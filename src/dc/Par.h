#pragma once
//
// dc/Par.h — a small thread fan-out for the whole-module passes (inline scan, ...).
//
#include "mem/Mem.h"
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <thread>
#include <vector>

namespace dc {

// Worker count: REVERSEME_JOBS if set, else min(cores, 8) (the passes are memory-bound; more threads do not help).
inline size_t ParJobs() {
    if (const char* e = getenv("REVERSEME_JOBS")) { int j = atoi(e); if (j > 0) return (size_t)std::min(j, 32); }
    unsigned hw = std::thread::hardware_concurrency();
    return (size_t)mem::Workers((int)std::min(hw ? hw : 1, 8u), 64ull << 20);
}

// body(i) for i in [0, n), dynamically scheduled; the caller keeps its results in per-index slots so the outcome is
// independent of the schedule.
template <class F> void ParallelFor(size_t n, F body) {
    size_t nt = std::min(ParJobs(), n);
    if (nt <= 1) { for (size_t i = 0; i < n; ++i) body(i); return; }
    std::atomic<size_t> next{0};
    auto run = [&] { for (size_t i; (i = next.fetch_add(1)) < n;) body(i); };
    std::vector<std::thread> th;
    for (size_t k = 1; k < nt; ++k) th.emplace_back(run);
    run();
    for (auto& t : th) t.join();
}

// body(lo, hi) over consecutive blocks of `step` indices.
template <class F> void ParallelChunks(size_t n, size_t step, F body) {
    ParallelFor((n + step - 1) / step, [&](size_t b) { body(b * step, std::min(n, (b + 1) * step)); });
}

} // namespace dc

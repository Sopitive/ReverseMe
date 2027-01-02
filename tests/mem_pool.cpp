// tests/mem_pool.cpp -- the worker pool of mem/ForkPool.h: every piece of work is done exactly once, also when memory is short and workers leave.
//   mem_pool <pieces> <workers> <MB each worker grows by per piece> <MB it grows to> <ms per piece> [inside]      inside: it grows in the middle of each piece and lets go after it
#include "mem/ForkPool.h"
#include <map>
#include <set>
int main(int argc, char** argv) {
    if (argc < 6) return 2;
    const size_t n = (size_t)atoi(argv[1]); const int want = atoi(argv[2]); const size_t step = (size_t)atoi(argv[3]) << 20, top = (size_t)atoi(argv[4]) << 20; const int ms = atoi(argv[5]);
    mem::Pool p;
    if (!mem::ForkPool(n, want, 32ull << 20, [&](const std::function<bool(uint32_t&)>& take, int fd) {
        std::vector<char*> held; std::vector<uint32_t> mine;
        for (uint32_t i; take(i);) {
            if (argc > 6) {
                std::vector<char*> own; for (size_t g = 0; g < top; g += step) { char* b = (char*)malloc(step); memset(b, 1, step); own.push_back(b); std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
                for (char* b : own) free(b);
                mine.push_back(i); continue;
            }
            if (held.size() * step < top && mem::Worker() != 0) { char* b = (char*)malloc(step); memset(b, 1, step); held.push_back(b); }
            std::this_thread::sleep_for(std::chrono::milliseconds(ms)); mine.push_back(i);
        }
        mem::SendAll(fd, mine.data(), mine.size() * 4);
    }, p)) { puts("FAIL  no pool"); return 1; }
    std::map<uint32_t, int> seen;
    for (auto& o : p.out) for (size_t k = 0; k + 4 <= o.size(); k += 4) { uint32_t i; memcpy(&i, &o[k], 4); ++seen[i]; }
    size_t twice = 0; for (auto& s : seen) twice += s.second != 1;
    printf("%zu of %zu pieces, %zu twice, %zu workers started for %d wanted, died %d\n", seen.size(), n, twice, p.started, want, (int)p.died);
    return seen.size() == n && !twice && !p.died ? 0 : 1;
}

#pragma once
// live/PtrScan.h -- pointer paths to an address in a running program (Cheat Engine's pointer scan), platform-neutral
// like live/Scan.h: memory comes through a Reader, nothing is stopped.
//
//   game.exe+3010 -> +8 -> +10      read the pointer at game.exe+3010, add 8, read the pointer there, add 10
//
// scan():   every aligned pointer in readable memory goes into a map sorted by value. From the target backwards, step k
//           holds the pointers that lead there in k reads; one inside a module image is a path. Shorter paths come first
//           and are complete before longer ones are looked for, so a scan that is stopped or hits a limit keeps them.
// rescan(): with the address found again in a later run, keeps the paths that lead there now.
//
// Limits (steps, offset, number of paths, memory, time) are never silent: notes() says which one cut what.
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace liveptr {

using Reader = std::function<size_t(uint64_t addr, void* dst, size_t n)>;   // bytes read from the start; thread-safe
struct Range { uint64_t lo = 0, hi = 0; };
struct Image { std::string name; uint64_t base = 0, end = 0; bool main = false; };   // a module: the fixed places

constexpr int kMaxDepth = 12;
struct Limits {
    int depth = 5;                        // pointers read on the way (1 .. kMaxDepth)
    uint32_t maxOff = 0x1000;             // largest offset added after a read
    uint64_t maxPaths = 500000;
    uint64_t maxBytes = 1ull << 30;       // our own memory: the pointer map and the steps
    double seconds = 120;
    int threads = 4;
};

struct Path { uint64_t off = 0, at = 0, sum = 0; uint32_t image = 0, n = 0; };   // image + off, then n offsets at offs[at]
struct PathSet {
    struct Mod { std::string name; uint64_t size = 0; bool main = false; };
    std::vector<Mod> mods;
    std::vector<Path> paths;              // short first
    std::vector<uint32_t> offs;
};

std::string PathText(const PathSet& s, const Path& p);   // "game.exe+3010 -> +8 -> +10"
std::string PathExpr(const PathSet& s, const Path& p);   // "[[game.exe+3010]+8]+10", what every address field takes
// Where the path leads now; false when its module is not loaded or a pointer on the way cannot be read.
bool Follow(const PathSet& s, const Path& p, const std::vector<Image>& images, const Reader& rd, uint64_t& out);

bool Save(const PathSet& s, const std::string& file, std::string& err);
bool Load(const std::string& file, PathSet& out, std::string& err);   // `out` is untouched on failure

class Scanner {
public:
    std::atomic<bool> cancel{false};
    std::atomic<uint64_t> done{0}, total{0}, found{0};   // bytes read of all; paths so far

    bool scan(const std::vector<Range>& readable, const std::vector<Image>& images, uint64_t target, const Limits& lim, const Reader& rd, std::string& err);
    // No path left: the list stays as it was and err says so.
    bool rescan(const std::vector<Image>& images, uint64_t target, int threads, const Reader& rd, std::string& err);

    struct Stats { uint64_t pointers = 0, bytesRead = 0, memory = 0; double seconds = 0; };
    size_t count() const;
    Stats stats() const;
    std::string phase() const;
    std::vector<std::string> notes() const;
    // A page of the list, copied (the offsets too): paths hold indexes into the copy.
    PathSet page(size_t off, size_t n) const;
    void set(PathSet s);
    void clear() { set({}); }
    bool save(const std::string& file, std::string& err) const;

private:
    mutable std::mutex mu_;
    PathSet set_;
    Stats st_;
    std::string phase_;
    std::vector<std::string> notes_;
    void begin(const char* phase);
    void say(const std::string& phase);
    void note(const std::string& n);
};

} // namespace liveptr

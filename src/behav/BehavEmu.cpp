// behav/BehavEmu.cpp -- runs functions in made-up worlds and writes down what they did (Behav.h).
//
// One emulator per thread runs thousands of functions: the program's pages, the stack and the made-up memory stay mapped, and after
// a run only what it changed is put back. Made-up memory has the same addresses in every program, so a pointer into it can be
// compared as it is; addresses of the program itself and of the stack differ between builds and are replaced by what they point to.
#include "behav/Behav.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#ifdef _WIN32
#include <malloc.h>   // _aligned_malloc
#endif
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace bhv {
namespace {

// ---- the part of the Unicorn 2 C API used here ----
typedef struct uc_struct uc_engine;
typedef size_t uc_hook;
enum { ARCH_X86 = 4, MODE_64 = 8, P_READ = 1, P_WRITE = 2, P_EXEC = 4 };
enum { H_INTR = 1, H_INSN = 2, H_BLOCK = 8, H_MEM_UNMAPPED = 112, H_MEM_PROT = 896, H_MEM_READ = 1024, H_MEM_WRITE = 2048, H_INSN_INVALID = 16384 };
enum { M_FETCH_UNMAPPED = 21, M_FETCH_PROT = 24 };
enum { I_RDTSC = 608, I_RDTSCP = 609 };
enum { R_RAX = 35, R_RBP = 36, R_RBX = 37, R_RCX = 38, R_RDI = 39, R_RDX = 40, R_RIP = 41, R_RSI = 43, R_RSP = 44, R_R8 = 106, R_R9 = 107, R_R10 = 108,
       R_R11 = 109, R_R12 = 110, R_R13 = 111, R_R14 = 112, R_R15 = 113, R_XMM0 = 122, R_FS_BASE = 250, R_GS_BASE = 251 };

struct Uc {
    int (*open)(int, int, uc_engine**);
    int (*close)(uc_engine*);
    int (*mem_map)(uc_engine*, uint64_t, size_t, uint32_t);
    int (*mem_map_ptr)(uc_engine*, uint64_t, size_t, uint32_t, void*);
    int (*mem_unmap)(uc_engine*, uint64_t, size_t);
    int (*mem_write)(uc_engine*, uint64_t, const void*, uint64_t);
    int (*mem_read)(uc_engine*, uint64_t, void*, uint64_t);
    int (*reg_write)(uc_engine*, int, const void*);
    int (*reg_read)(uc_engine*, int, void*);
    int (*hook_add)(uc_engine*, uc_hook*, int, void*, void*, uint64_t, uint64_t, ...);
    int (*context_alloc)(uc_engine*, void**);
    int (*context_save)(uc_engine*, void*);
    int (*context_restore)(uc_engine*, void*);
    int (*context_free)(void*);
    int (*emu_start)(uc_engine*, uint64_t, uint64_t, uint64_t, size_t);
    int (*emu_stop)(uc_engine*);
    bool load(void* h) {
        auto get = [&](auto& f, const char* n) { f = reinterpret_cast<std::decay_t<decltype(f)>>(dlsym(h, n)); return f != nullptr; };
        return get(open, "uc_open") && get(close, "uc_close") && get(mem_map, "uc_mem_map") && get(mem_map_ptr, "uc_mem_map_ptr") && get(mem_unmap, "uc_mem_unmap") &&
               get(mem_write, "uc_mem_write") && get(mem_read, "uc_mem_read") && get(reg_write, "uc_reg_write") && get(reg_read, "uc_reg_read") &&
               get(hook_add, "uc_hook_add") && get(context_alloc, "uc_context_alloc") && get(context_save, "uc_context_save") &&
               get(context_restore, "uc_context_restore") && get(context_free, "uc_context_free") && get(emu_start, "uc_emu_start") && get(emu_stop, "uc_emu_stop");
    }
};

// ---- the made-up world ----
constexpr uint64_t kPage = 0x1000;
constexpr uint64_t kArena = 0x0000234590000000ull;      // what made-up pointers point to. The low half is a negative int: no loop runs that often
constexpr uint64_t kArgObj = 0x10000, kArgObjs = 16;    // argument i points to object i
constexpr uint64_t kObj = 0x1000, kObjs = 256;
constexpr uint64_t kArenaSize = kArgObj * kArgObjs + kObj * kObjs;
constexpr uint64_t kHeap = 0x00002345A0000000ull, kHeapSize = 0x100000;   // malloc's results (zero)
constexpr uint64_t kStack = 0x00007FEF00000000ull, kStackSize = 0x200000, kRsp = kStack + kStackSize - 0x1008;
constexpr uint64_t kTeb = 0x0000300000000000ull, kTebSize = 0x10000;
constexpr uint64_t kImp = 0x00007FF600000000ull;        // import k is at kImp + 16 k; number 0 is where the function returns to
constexpr uint64_t kNowhere = ~0xFull;                  // never reached (0 is: a null function pointer)
constexpr int kMaxWild = 12, kMaxImports = 400, kMaxMem = 60000;

inline uint64_t Mix(uint64_t x) { x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ull; x ^= x >> 27; x *= 0x94d049bb133111ebull; return x ^ (x >> 31); }
inline uint64_t Hash(uint64_t a, uint64_t b) { return Mix(a * 0x9E3779B97F4A7C15ull + Mix(b + 0x632BE59BD9B4E019ull)); }
inline uint64_t HashStr(const char* s, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; ++i) h = (h ^ (uint8_t)s[i]) * 1099511628211ull; return Mix(h); }

enum MemKind { mMixed, mPointers, mSmall, mText };
// ptrArgs: bit i = argument i is a pointer, else a number. stub: calls inside the program are not followed but return like an import;
// what such a world shows depends on inlining, so it only decides between functions that do the same in the others.
struct World { MemKind mem; uint8_t ptrArgs; int64_t scale; bool globalsSet, stub; };
const World kWorld[kWorlds] = {
    { mMixed, 0xFF, 1, false, false }, { mPointers, 0xFF, 1, true, false }, { mSmall, 0xFF, 1, false, false }, { mMixed, 0x01, 1, true, false },
    { mSmall, 0x03, 2, false, false }, { mPointers, 0x00, 1, false, false }, { mText, 0x03, 3, true, false }, { mText, 0x05, -1, false, false },
    { mPointers, 0xFF, 1, false, true }, { mSmall, 0x03, 1, true, true }, { mMixed, 0x0F, 2, false, true }, { mSmall, 0x01, 1, false, true },
};
inline uint64_t ObjPtr(uint64_t h) { return kArena + kArgObj * kArgObjs + kObj * (h % kObjs); }
// The 8 bytes nobody wrote yet at an aligned made-up address.
uint64_t Cell(int w, uint64_t a) {
    uint64_t h = Hash(a, 77 + w);
    switch (kWorld[w].mem) {
    case mPointers: return ObjPtr(h);
    case mSmall: { static const uint8_t v[8] = { 0, 1, 1, 2, 3, 5, 8, 17 }; return (uint64_t)v[h & 7] | (uint64_t)v[h >> 3 & 7] << 32; }
    case mText: {
        static const char t[] = "a1 b=\"x\"<c>/d.0,-e(5)\n%s{7}:f;g+2[h]*_Z&";
        uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= (uint64_t)(uint8_t)t[(h >> (i * 7)) % (sizeof t - 1)] << (8 * i);
        if ((h >> 60) < 5) v &= ~(0xFFull << (8 * (h >> 57 & 7)));   // an end of string
        return v;
    }
    default: break;
    }
    switch (h >> 61) {
    case 0: case 1: case 2: case 3: return ObjPtr(h);
    case 4: case 5: return (h & 15) | (h >> 8 & 15) << 32;
    case 6: return 0;
    default: return h & 0x7F00FF0000FFull;
    }
}

// Names a compiler or a C library spells differently.
std::string ImportKey(std::string n) {
    if (n.compare(0, 6, "__imp_") == 0) n = n.substr(6);
    while (n.size() > 1 && n[0] == '_') n.erase(0, 1);
    return n;
}
enum Lib : uint8_t { lNone, lMemcpy, lMemset, lMemcmp, lStrlen, lStrcpy, lStrcat, lStrcmp, lStrncmp, lStrncpy, lStrchr, lStrrchr, lMemchr, lMalloc, lCalloc, lRealloc, lFree, lExit, lSetjmp, lMath1, lMath2 };
struct Import { std::string name; uint64_t h = 0; Lib lib = lNone; double (*m1)(double) = nullptr; double (*m2)(double, double) = nullptr; bool flt = false; };
void Classify(Import& i) {
    static const std::unordered_map<std::string, Lib> k = {
        { "memcpy", lMemcpy }, { "memmove", lMemcpy }, { "RtlMoveMemory", lMemcpy }, { "RtlCopyMemory", lMemcpy }, { "memset", lMemset }, { "memcmp", lMemcmp }, { "strlen", lStrlen },
        { "strcpy", lStrcpy }, { "strcat", lStrcat }, { "strcmp", lStrcmp }, { "strcoll", lStrcmp }, { "strncmp", lStrncmp }, { "strncpy", lStrncpy }, { "strchr", lStrchr }, { "strrchr", lStrrchr },
        { "memchr", lMemchr }, { "malloc", lMalloc }, { "Znwm", lMalloc }, { "Znwy", lMalloc }, { "Znam", lMalloc }, { "Znay", lMalloc }, { "calloc", lCalloc }, { "realloc", lRealloc }, { "free", lFree },
        { "abort", lExit }, { "exit", lExit }, { "ExitProcess", lExit }, { "longjmp", lExit }, { "CxxThrowException", lExit }, { "RaiseException", lExit }, { "terminate", lExit }, { "purecall", lExit },
        { "invalid_parameter_noinfo_noreturn", lExit }, { "assert", lExit }, { "wassert", lExit }, { "setjmp", lSetjmp }, { "setjmpex", lSetjmp }, { "intrinsic_setjmp", lSetjmp }, { "intrinsic_setjmpex", lSetjmp } };
    static const std::unordered_map<std::string, double (*)(double)> m1 = {
        { "sqrt", sqrt }, { "sin", sin }, { "cos", cos }, { "tan", tan }, { "asin", asin }, { "acos", acos }, { "atan", atan }, { "exp", exp }, { "log", log }, { "log10", log10 }, { "log2", log2 },
        { "floor", floor }, { "ceil", ceil }, { "fabs", fabs }, { "trunc", trunc }, { "round", round } };
    static const std::unordered_map<std::string, double (*)(double, double)> m2 = { { "pow", pow }, { "fmod", fmod }, { "atan2", atan2 } };
    std::string n = ImportKey(i.name); i.h = HashStr(n.data(), n.size());
    if (auto it = k.find(n); it != k.end()) { i.lib = it->second; return; }
    for (int f = 0; f < 2; ++f) {
        if (auto it = m1.find(n); it != m1.end()) { i.lib = lMath1; i.m1 = it->second; i.flt = f; return; }
        if (auto it = m2.find(n); it != m2.end()) { i.lib = lMath2; i.m2 = it->second; i.flt = f; return; }
        if (n.size() < 2 || n.back() != 'f') break;
        n.pop_back();
    }
}

struct AlignedFree { void operator()(uint8_t* p) const {
#ifdef _WIN32
    _aligned_free(p);
#else
    free(p);
#endif
} };
using Pages = std::unique_ptr<uint8_t, AlignedFree>;
Pages NewPages(size_t n) {
#ifdef _WIN32
    uint8_t* p = (uint8_t*)_aligned_malloc(n, kPage);
#else
    uint8_t* p = nullptr; if (posix_memalign((void**)&p, kPage, n) != 0) p = nullptr;
#endif
    if (p) memset(p, 0, n);
    return Pages(p);
}
inline uint64_t Up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }

// What all threads share: the program as the loader would leave it, with the import slots filled.
struct Shared {
    const dc::Image& im; Abi abi; Uc uc; Options o;
    Pages img; uint64_t size = 0;
    std::vector<Import> imports;             // [0] is the return address
    Pages impCode; uint64_t impSize = 0;
    struct Range { uint32_t lo, hi; uint8_t prot; };
    std::vector<Range> ranges;               // page runs of one protection
    std::vector<uint8_t> world[kWorlds];     // the arena's first contents
    explicit Shared(const dc::Image& i, Abi a, const Options& op) : im(i), abi(a), o(op) {}
    std::vector<uint8_t> start;              // by rva: 1 a function whose calls a stub world skips
    // Small functions without calls are run even there (one compiler puts them in line, another does not), and so is the stack
    // probe a big frame starts with: it takes and keeps rax.
    void starts(const Program& p) {
        start.assign(size, 0);
        for (size_t i = 0; i < p.fns.size(); ++i) {
            const Fn& f = p.fns[i]; uint32_t n = f.end - f.begin;
            if (f.begin >= size || (n <= 48 && p.prints[i].calls.empty())) continue;
            if (n < 200 && probes(f.begin, n)) continue;
            start[f.begin] = 1;
        }
    }
    bool probes(uint32_t at, uint32_t n) const {
        static const uint8_t ms[] = { 0x65, 0x4C, 0x8B, 0x1C, 0x25, 0x10, 0, 0, 0 }, gnu[] = { 0x48, 0x3D, 0, 0x10, 0, 0 };
        if ((uint64_t)at + n > size) return false;
        const uint8_t *b = img.get() + at, *e = b + n;
        return std::search(b, e, ms, ms + sizeof ms) != e || std::search(b, e, gnu, gnu + sizeof gnu) != e;
    }
    bool prepare(std::string& err) {
        size = Up(im.img.size());
        if (!size || size > (1ull << 30)) { err = "the program's image is empty or larger than 1 GB"; return false; }
        if (im.base % kPage || im.base > 0x00007FF000000000ull) { err = "the program's base address cannot be used"; return false; }
        if (im.base < kImp + 0x10000000 && im.base + size > kStack) { err = "the program's base address is one the emulator uses itself"; return false; }
        img = NewPages(size);
        if (!img) { err = "not enough memory"; return false; }
        memcpy(img.get(), im.img.data(), im.img.size());
        imports.push_back({});
        std::vector<std::pair<uint32_t, std::string>> slots(im.iat.begin(), im.iat.end()); std::sort(slots.begin(), slots.end());
        for (auto& s : slots) {
            if ((uint64_t)s.first + 8 > size || imports.size() > 200000) continue;
            uint64_t va = kImp + 16 * imports.size();
            Import i; i.name = s.second; Classify(i); imports.push_back(i);
            memcpy(img.get() + s.first, &va, 8);
        }
        impSize = Up(16 * imports.size()); impCode = NewPages(impSize);
        if (!impCode) { err = "not enough memory"; return false; }
        memset(impCode.get(), 0xC3, impSize);
        std::vector<uint8_t> prot(size / kPage, 0); prot[0] = P_READ;
        for (auto& s : im.secs) {
            uint64_t lo = s.va / kPage, hi = Up((uint64_t)s.va + std::max(s.vsize, s.rawsize)) / kPage;
            for (uint64_t p = lo; p < hi && p < prot.size(); ++p) prot[p] |= (uint8_t)(P_READ | (s.write() ? P_WRITE : 0) | (s.exec() ? P_EXEC : 0));
        }
        for (size_t p = 0; p < prot.size();) { size_t q = p; while (q < prot.size() && prot[q] == prot[p]) ++q; if (prot[p]) ranges.push_back({ (uint32_t)(p * kPage), (uint32_t)(q * kPage), prot[p] }); p = q; }
        if (ranges.size() > 200) { err = "too many sections"; return false; }
        for (int w = 0; w < kWorlds; ++w) { world[w].resize(kArenaSize); for (uint64_t a = 0; a < kArenaSize; a += 8) { uint64_t c = Cell(w, kArena + a); memcpy(&world[w][a], &c, 8); } }
        return true;
    }
};

// Is there text at p (at most n bytes)? Its hash, or 0.
uint64_t TextHash(const uint8_t* p, size_t n) {
    size_t k = 0; n = std::min<size_t>(n, 512);
    auto ok = [](uint8_t c) { return (c >= 32 && c < 127) || c == '\n' || c == '\t' || c == '\r'; };
    while (k < n && ok(p[k])) ++k;
    if (k >= 2 && k < n && p[k] == 0) return HashStr((const char*)p, k);
    size_t w = 0; while (w + 1 < n && ok(p[w]) && p[w + 1] == 0) w += 2;
    if (w >= 6 && w + 1 < n && p[w] == 0 && p[w + 1] == 0) return HashStr((const char*)p, w);
    return 0;
}

class Runner {
public:
    explicit Runner(const Shared& sh) : S(sh), U(sh.uc) {}
    ~Runner() { close(); }
    bool open() {
        close();
        if (!arena) { arena = NewPages(kArenaSize); heap = NewPages(kHeapSize); stack = NewPages(kStackSize); teb = NewPages(kTebSize); own = NewPages(ownSize()); }
        if (!arena || !heap || !stack || !teb || !own) return false;
        if (U.open(ARCH_X86, MODE_64, &uc) != 0) { uc = nullptr; return false; }
        bool ok = map(kArena, arena.get(), kArenaSize) && map(kHeap, heap.get(), kHeapSize) && map(kStack, stack.get(), kStackSize) && map(kTeb, teb.get(), kTebSize) &&
                  U.mem_map_ptr(uc, kImp, S.impSize, P_READ | P_EXEC, S.impCode.get()) == 0;
        uint64_t at = 0; owned.clear();
        for (auto& r : S.ranges) {
            uint8_t* host = S.img.get() + r.lo;
            if (r.prot & P_WRITE) { host = own.get() + at; memcpy(host, S.img.get() + r.lo, r.hi - r.lo); owned.push_back({ r.lo, r.hi, host }); at += r.hi - r.lo; }
            ok = ok && U.mem_map_ptr(uc, S.im.base + r.lo, r.hi - r.lo, r.prot, host) == 0;
        }
        uc_hook h;
        ok = ok && U.hook_add(uc, &h, H_BLOCK, (void*)&OnBlock, this, 1, 0) == 0 && U.hook_add(uc, &h, H_MEM_READ, (void*)&OnRead, this, 1, 0) == 0 &&
             U.hook_add(uc, &h, H_MEM_WRITE, (void*)&OnWrite, this, 1, 0) == 0 && U.hook_add(uc, &h, H_MEM_UNMAPPED | H_MEM_PROT, (void*)&OnBadMem, this, 1, 0) == 0 &&
             U.hook_add(uc, &h, H_INTR, (void*)&OnIntr, this, 1, 0) == 0 && U.hook_add(uc, &h, H_INSN_INVALID, (void*)&OnInvalid, this, 1, 0) == 0;
        if (ok) { U.hook_add(uc, &h, H_INSN, (void*)&OnClock, this, 1, 0, (int)I_RDTSC); U.hook_add(uc, &h, H_INSN, (void*)&OnClock, this, 1, 0, (int)I_RDTSCP); }
        ok = ok && U.context_alloc(uc, &fresh) == 0 && U.context_save(uc, fresh) == 0;
        setWorld(-1); dirty.clear(); sinceOpen = 0;
        return ok;
    }
    // All functions [lo, hi) in every world. Worlds are the outer loop: changing the world rewrites the whole arena.
    bool batch(const std::vector<Fn>& fns, std::vector<Print>& out, size_t lo, size_t hi) {
        if (!uc || sinceOpen > 3000) if (!open()) return false;   // (translated code is never given back: start anew now and then)
        sinceOpen += hi - lo;
        for (int w = 0; w < kWorlds; ++w) { setWorld(w); for (size_t i = lo; i < hi; ++i) one(fns[i].begin, out[i]); }
        for (size_t i = lo; i < hi; ++i) { auto& f = out[i].f; std::sort(f.begin(), f.end()); f.erase(std::unique(f.begin(), f.end()), f.end()); }
        return true;
    }
    uint64_t runs = 0, blocksAll = 0;

private:
    const Shared& S; const Uc& U;
    uc_engine* uc = nullptr; void* fresh = nullptr;
    Pages arena, heap, stack, teb, own;
    struct Own { uint32_t lo, hi; uint8_t* host; }; std::vector<Own> owned;
    int w = -1; size_t sinceOpen = 0;

    // one run
    enum class End : uint8_t { None, Return, NoReturn, Trap, Fault, Slow, Bad } end = End::None;
    std::unordered_set<uint64_t> dirty;       // pages to put back
    uint64_t lastDirty = 0;
    std::vector<uint64_t> wild;               // pages mapped for this run only
    std::vector<uint64_t> wrote, readCells;   // aligned addresses (8 bytes), in order, with repeats
    std::vector<std::pair<uint64_t, uint64_t>> firstWrites;
    uint64_t lastWrote = 0, lastRead = 0;
    uint64_t bytes = 0; uint32_t memOps = 0, nImports = 0, clock = 0;
    uint64_t heapAt = 0, prevImport = 0, skipped = 0; bool atEntry = false; int nSkipped = 0;
    std::vector<uint64_t>* F = nullptr;

    uint64_t ownSize() const { uint64_t n = kPage; for (auto& r : S.ranges) if (r.prot & P_WRITE) n += r.hi - r.lo; return n; }
    bool map(uint64_t a, void* p, size_t n) { return U.mem_map_ptr(uc, a, n, P_READ | P_WRITE, p) == 0; }
    void close() { if (fresh) U.context_free(fresh); if (uc) U.close(uc); fresh = nullptr; uc = nullptr; }
    uint64_t rr(int r) { uint64_t v = 0; U.reg_read(uc, r, &v); return v; }
    void rw(int r, uint64_t v) { U.reg_write(uc, r, &v); }
    void stop(End e) { if (end == End::None) end = e; U.emu_stop(uc); }

    // the host memory behind [a, a + n), or null
    uint8_t* host(uint64_t a, uint64_t n) {
        auto in = [&](uint64_t lo, uint64_t size) { return a >= lo && a - lo < size && n <= size - (a - lo); };
        if (in(kArena, kArenaSize)) return arena.get() + (a - kArena);
        if (in(kStack, kStackSize)) return stack.get() + (a - kStack);
        if (in(kHeap, kHeapSize)) return heap.get() + (a - kHeap);
        if (in(S.im.base, S.size)) {
            uint32_t r = (uint32_t)(a - S.im.base);
            for (auto& o : owned) if (r >= o.lo && r < o.hi) return r + n <= o.hi ? o.host + (r - o.lo) : nullptr;
            return S.img.get() + r;
        }
        return nullptr;
    }
    bool isImage(uint64_t a) const { return a >= S.im.base && a - S.im.base < S.size; }
    static bool isStack(uint64_t a) { return a >= kStack && a < kStack + kStackSize; }
    static bool made(uint64_t a) { return !isStack(a) && !(a >= kTeb && a < kTeb + kTebSize); }

    // memory for functions modelled here
    static bool canonical(uint64_t a, uint64_t n) { return a < 0x0000800000000000ull && n <= 0x100000; }
    bool get(uint64_t a, void* p, uint64_t n) { if (!canonical(a, n)) return false; if (uint8_t* h = host(a, n)) { memcpy(p, h, n); return true; } return touch(a, n) && U.mem_read(uc, a, p, n) == 0; }
    bool put(uint64_t a, const void* p, uint64_t n) {
        if (!n) return true;
        if (!canonical(a, n)) return false;
        if (isImage(a) && !writable(a, n)) return false;
        noteWrite(a, n, 0, false);
        if (uint8_t* h = host(a, n)) { memcpy(h, p, n); return true; }
        return touch(a, n) && U.mem_write(uc, a, p, n) == 0;
    }
    bool writable(uint64_t a, uint64_t n) const { uint64_t r = a - S.im.base; for (auto& o : owned) if (r >= o.lo && r + n <= o.hi) return true; return false; }
    bool touch(uint64_t a, uint64_t n) { for (uint64_t p = a & ~(kPage - 1); p < a + n; p += kPage) if (!host(p, 1) && std::find(wild.begin(), wild.end(), p) == wild.end() && !mapWild(p)) return false; return true; }
    bool mapWild(uint64_t a) {
        uint64_t p = a & ~(kPage - 1);
        if ((int)wild.size() >= kMaxWild || p >= 0x0000800000000000ull || isImage(p) || (p >= kImp && p < kImp + S.impSize) || (p >= kTeb && p < kTeb + kTebSize)) return false;
        if (U.mem_map(uc, p, kPage, P_READ | P_WRITE) != 0) return false;
        uint64_t b[kPage / 8]; for (uint64_t i = 0; i < kPage / 8; ++i) b[i] = Cell(w, p + 8 * i);
        U.mem_write(uc, p, b, kPage); wild.push_back(p);
        return true;
    }

    void setWorld(int nw) {
        w = nw; if (w < 0) return;
        memcpy(arena.get(), S.world[w].data(), kArenaSize);
        memset(heap.get(), 0, kHeapSize); memset(stack.get(), 0, kStackSize); fillTeb();
        for (auto& o : owned) fillOwned(o, o.lo, o.hi);
        dirty.clear();
    }
    void fillTeb() {
        uint64_t* t = (uint64_t*)teb.get();
        for (uint64_t i = 0; i < kTebSize / 8; ++i) t[i] = ObjPtr(i);
        t[1] = kStack + kStackSize; t[2] = kStack; t[6] = kTeb; t[0x28 / 8] = 0x5AA5C33C0FF01234ull;   // stack bounds, self, and Linux's stack cookie
    }
    // The program's own writable data: the file's bytes, and what the file leaves zero either zero or a pointer to an object, so that
    // functions that first look at a global do more than find it empty. The same value everywhere: a global's address says nothing.
    void fillOwned(const Own& o, uint32_t lo, uint32_t hi) {
        memcpy(o.host + (lo - o.lo), S.img.get() + lo, hi - lo);
        if (!kWorld[w].globalsSet) return;
        const uint64_t v = ObjPtr(5);
        for (auto& s : S.im.secs) {
            if (!s.write()) continue;
            uint64_t from = ((uint64_t)s.va + std::min(s.rawsize, std::max(s.vsize, s.rawsize)) + 7) & ~7ull, to = (uint64_t)s.va + s.vsize;
            if (s.vsize <= s.rawsize) continue;
            for (uint64_t a = std::max<uint64_t>(from, lo); a + 8 <= std::min<uint64_t>(to, hi); a += 8) memcpy(o.host + (a - o.lo), &v, 8);
        }
    }
    void restore() {
        for (uint64_t p : dirty) {
            if (p >= kArena && p < kArena + kArenaSize) memcpy(arena.get() + (p - kArena), S.world[w].data() + (p - kArena), kPage);
            else if (p >= kStack && p < kStack + kStackSize) memset(stack.get() + (p - kStack), 0, kPage);
            else if (p >= kHeap && p < kHeap + kHeapSize) memset(heap.get() + (p - kHeap), 0, kPage);
            else if (p >= kTeb && p < kTeb + kTebSize) fillTeb();
            else if (isImage(p)) { uint32_t r = (uint32_t)(p - S.im.base); for (auto& o : owned) if (r >= o.lo && r < o.hi) fillOwned(o, r, r + (uint32_t)kPage); }
        }
        dirty.clear(); lastDirty = 0;
        for (uint64_t p : wild) U.mem_unmap(uc, p, kPage);
        wild.clear();
    }

    // ---- what is written down ----
    void feat(Cls c, uint64_t a, uint64_t b = 0) { F->push_back((Hash(Hash(a, b), 1000 + c * 16 + w) & kFeatMask & ~31ull) | (kWorld[w].stub ? 16 : 0) | c); }
    // a value without what differs between builds
    uint64_t canon(uint64_t v) {
        if (isImage(v)) {
            uint32_t r = (uint32_t)(v - S.im.base);
            if (S.im.isExec(r)) return 0xC0DE000000000001ull;
            if (uint64_t t = TextHash(S.img.get() + r, S.size - r)) return t;
            return 0xC0DE000000000002ull;
        }
        if (isStack(v)) return 0xC0DE000000000003ull;
        if (v >= kImp && v < kImp + S.impSize) return Hash(S.imports[std::min<size_t>((v - kImp) / 16, S.imports.size() - 1)].h, 9);
        return v;
    }
    void noteWrite(uint64_t a, uint64_t n, uint64_t v, bool single = true) {
        if (!canonical(a, n)) return;
        for (uint64_t p = a & ~(kPage - 1); p < a + n; p += kPage) if (p != lastDirty) { dirty.insert(p); lastDirty = p; }
        if (!made(a)) return;
        for (uint64_t c = a & ~7ull; c < a + n; c += 8) if (c != lastWrote) { wrote.push_back(c); lastWrote = c; }
        if (single && firstWrites.size() < 16 && n <= 8 && !isImage(a)) firstWrites.push_back({ a, canon(v) });
    }

    static void OnBlock(uc_engine*, uint64_t a, uint32_t size, void* u) {
        Runner* r = (Runner*)u; ++r->blocksAll;
        if (a >= kImp && a < kImp + r->S.impSize) { r->onImport((size_t)((a - kImp) / 16)); return; }
        if (kWorld[r->w].stub && r->isImage(a) && r->S.start[a - r->S.im.base] && !r->atEntry) { r->skipped = a; r->U.emu_stop(r->uc); return; }
        r->atEntry = false;
        if ((r->bytes += size + 4) > (uint64_t)r->S.o.steps * 5) r->stop(End::Slow);
    }
    static void OnRead(uc_engine*, int, uint64_t a, int, int64_t, void* u) {
        Runner* r = (Runner*)u;
        if (++r->memOps > (uint32_t)kMaxMem) { r->stop(End::Slow); return; }
        uint64_t c = a & ~7ull;
        if (c == r->lastRead || !made(a) || r->isImage(a) || r->readCells.size() >= 64) return;
        r->lastRead = c; r->readCells.push_back(c);
    }
    static void OnWrite(uc_engine*, int, uint64_t a, int n, int64_t v, void* u) {
        Runner* r = (Runner*)u;
        if (++r->memOps > (uint32_t)kMaxMem) { r->stop(End::Slow); return; }
        uint64_t x = (uint64_t)v; if (n < 8) x &= (1ull << (8 * n)) - 1;
        r->noteWrite(a, (uint64_t)n, x);
    }
    static bool OnBadMem(uc_engine*, int type, uint64_t a, int n, int64_t, void* u) {
        Runner* r = (Runner*)u;
        if (type == M_FETCH_UNMAPPED || type == M_FETCH_PROT) return false;   // a call through a made-up pointer: see run()
        if (type > M_FETCH_UNMAPPED) { if (r->end == End::None) r->end = End::Fault; return false; }   // wrote to read-only memory
        bool ok = canonical(a, (uint64_t)n) && r->touch(a, (uint64_t)n);
        if (!ok && r->end == End::None) r->end = End::Fault;
        return ok;
    }
    static void OnIntr(uc_engine*, uint32_t, void* u) { ((Runner*)u)->stop(End::Trap); }
    static bool OnInvalid(uc_engine*, void* u) {
        Runner* r = (Runner*)u; uint8_t op[2] = {};
        if (r->end == End::None) r->end = r->get(r->rr(R_RIP), op, 2) && op[0] == 0x0F && op[1] == 0x0B ? End::Trap : End::Bad;   // (ud2: the program gives up on purpose)
        return false;
    }
    static int OnClock(uc_engine*, void* u) { Runner* r = (Runner*)u; r->rw(R_RAX, 0x1000 * ++r->clock); r->rw(R_RDX, 0); return 1; }

    uint64_t arg(int i) { static const int win[4] = { R_RCX, R_RDX, R_R8, R_R9 }, sysv[4] = { R_RDI, R_RSI, R_RDX, R_RCX }; return rr((S.abi == Abi::Win64 ? win : sysv)[i]); }
    uint64_t alloc(uint64_t n) { n = std::min<uint64_t>(n, 0x8000); if (heapAt + n + 32 > kHeapSize) return 0; uint64_t a = kHeap + heapAt; heapAt += (n + 47) & ~15ull; return a; }
    // the length of the string at a, at most `max`; false when it cannot be read
    bool str(uint64_t a, std::string& s, uint64_t max = 4096) { s.clear(); char c; while (s.size() < max) { if (!get(a + s.size(), &c, 1)) return false; if (!c) return true; s += c; } return true; }

    void onImport(size_t k) {
        if (k == 0) { stop(End::Return); return; }
        if (k >= S.imports.size()) { stop(End::Fault); return; }
        if (++nImports > (uint32_t)kMaxImports) { stop(End::Slow); return; }
        const Import& i = S.imports[k];
        const uint64_t a = arg(0), b = arg(1), c = arg(2);
        std::string s, t; std::vector<uint8_t> buf;
        auto sign = [](int v) { return (uint64_t)(int64_t)(v < 0 ? -1 : v > 0); };
        bool ok = true;
        // memory and string functions are what compilers put in line: their effect counts, not the call
        switch (i.lib) {
        case lMemcpy: case lMemset:
            if (c > 0x20000) { ok = false; break; }
            buf.assign(c, (uint8_t)b); ok = (i.lib == lMemset || !c || get(b, buf.data(), c)) && put(a, buf.data(), c); rw(R_RAX, a); break;
        case lMemcmp: case lStrncmp: case lStrcmp: {
            if (i.lib == lMemcmp) { uint64_t n = std::min<uint64_t>(c, 0x10000); s.resize(n); t.resize(n); ok = get(a, s.data(), n) && get(b, t.data(), n); }
            else { uint64_t n = i.lib == lStrncmp ? std::min<uint64_t>(c, 4096) : 4096; ok = str(a, s, n) && str(b, t, n); }
            rw(R_RAX, sign(s.compare(t))); break;
        }
        case lStrlen: ok = str(a, s); rw(R_RAX, s.size()); break;
        case lStrcpy: ok = str(b, s) && put(a, s.c_str(), s.size() + 1); rw(R_RAX, a); break;
        case lStrcat: ok = str(a, t) && str(b, s) && put(a + t.size(), s.c_str(), s.size() + 1); rw(R_RAX, a); break;
        case lStrncpy: { uint64_t n = std::min<uint64_t>(c, 4096); ok = str(b, s, n); s.resize(n); ok = ok && put(a, s.data(), n); rw(R_RAX, a); break; }
        case lStrchr: case lStrrchr: { ok = str(a, s); s.push_back(0); size_t p = i.lib == lStrchr ? s.find((char)b) : s.rfind((char)b); rw(R_RAX, p == std::string::npos ? 0 : a + p); break; }
        case lMemchr: { uint64_t n = std::min<uint64_t>(c, 0x1000); s.resize(n); ok = get(a, s.data(), n); size_t p = s.find((char)b); rw(R_RAX, p == std::string::npos ? 0 : a + p); break; }
        case lMath1: case lMath2: {
            uint64_t x[2] = {}, y[2] = {}; U.reg_read(uc, R_XMM0, x); U.reg_read(uc, R_XMM0 + 1, y);
            auto d = [&](uint64_t v) { if (i.flt) { float f; uint32_t q = (uint32_t)v; memcpy(&f, &q, 4); return (double)f; } double f; memcpy(&f, &v, 8); return f; };
            double r = i.lib == lMath1 ? i.m1(d(x[0])) : i.m2(d(x[0]), d(y[0]));
            if (i.flt) { float f = (float)r; uint32_t q; memcpy(&q, &f, 4); x[0] = q; } else memcpy(&x[0], &r, 8);
            U.reg_write(uc, R_XMM0, x); feat(cImpArg, i.h); break;
        }
        default: {
            uint64_t ev = Hash(i.h, nImports);
            feat(cImport, ev, prevImport); feat(cImport, i.h); prevImport = i.h;
            if (i.lib == lExit) { stop(End::NoReturn); return; }
            feat(cImpArg, Hash(i.h, canon(a)), 0); if (i.lib == lNone || i.lib == lCalloc || i.lib == lRealloc) feat(cImpArg, Hash(i.h, canon(b)), 1);
            uint64_t ret = 0;
            switch (i.lib) {
            case lMalloc: ret = alloc(a); break;
            case lCalloc: ret = a < 0x10000 && b < 0x10000 ? alloc(a * b) : 0; break;
            case lRealloc: { ret = alloc(b); uint64_t n = std::min<uint64_t>(b, 256); if (ret && a) { buf.resize(n); ok = get(a, buf.data(), n) && put(ret, buf.data(), n); } break; }
            case lFree: case lSetjmp: break;
            default: ret = w % 2 == 0 ? ObjPtr(ev) : Hash(ev, w) % 3;
            }
            rw(R_RAX, ret);
        }
        }
        if (!ok) stop(End::Fault);
    }

    void one(uint32_t rva, Print& out) {
        F = &out.f; end = End::None; ++runs;
        wrote.clear(); readCells.clear(); firstWrites.clear(); lastWrote = lastRead = ~0ull; bytes = 0; memOps = nImports = clock = 0; heapAt = prevImport = 0;
        const World& W = kWorld[w];
        U.context_restore(uc, fresh);
        static const int kNumbers[12] = { 3, 6, 2, 9, 5, 1, 4, 7, 8, 10, 11, 12 };
        auto val = [&](int i) -> uint64_t { return (W.ptrArgs >> std::min(i, 7) & 1) ? kArena + kArgObj * i : (uint64_t)(int64_t)(kNumbers[i] * W.scale); };
        static const int win[4] = { R_RCX, R_RDX, R_R8, R_R9 }, sysv[6] = { R_RDI, R_RSI, R_RDX, R_RCX, R_R8, R_R9 };
        const int nreg = S.abi == Abi::Win64 ? 4 : 6;
        for (int r : { R_RBX, R_RBP, R_RSI, R_RDI, R_R10, R_R11, R_R12, R_R13, R_R14, R_R15 }) rw(r, 0);
        for (int i = 0; i < nreg; ++i) rw((S.abi == Abi::Win64 ? win : sysv)[i], val(i));
        for (int i = 0; i < 8; ++i) { double d = (1.5 + 0.75 * i) * (double)W.scale; float f = (float)d; uint64_t x[2] = {}; if (w & 1) { uint32_t q; memcpy(&q, &f, 4); x[0] = q; } else memcpy(x, &d, 8); U.reg_write(uc, R_XMM0 + i, x); }
        uint64_t* sp = (uint64_t*)(stack.get() + (kRsp - kStack));
        sp[0] = kImp; const int home = S.abi == Abi::Win64 ? 4 : 0;
        for (int i = nreg; i < 12; ++i) sp[1 + home + i - nreg] = val(i);
        dirty.insert(kRsp & ~(kPage - 1));
        rw(R_RSP, kRsp); rw(R_GS_BASE, kTeb); rw(R_FS_BASE, kTeb);

        uint64_t pc = S.im.base + rva;
        atEntry = true; skipped = 0; nSkipped = 0;
        for (int guard = 0;; ++guard) {
            int err = U.emu_start(uc, pc, kNowhere, 0, 0);
            if (end != End::None) break;
            if (skipped) {
                uint64_t rsp = rr(R_RSP), back = 0; skipped = 0;
                if (!isStack(rsp) || !get(rsp, &back, 8) || guard > 300) { end = End::Fault; break; }
                ++nSkipped; for (int i = 0; i < 4; ++i) feat(cCall, canon(arg(i)), i);
                uint64_t x[2] = { Hash(nSkipped, w) % 5, 0 }; double d = 0.5 + (double)x[0]; memcpy(x, &d, 8); U.reg_write(uc, R_XMM0, x);
                rw(R_RAX, w % 2 == 0 ? ObjPtr(nSkipped) : Hash(nSkipped, w) % 3); rw(R_RSP, rsp + 8); pc = back;
                if (back == kImp) { end = End::Return; break; }
                continue;
            }
            if (err == 0) { end = End::Bad; break; }
            // a call or jump to somewhere that is not code: a function pointer out of made-up memory. It returns like an import.
            uint64_t rip = rr(R_RIP), rsp = rr(R_RSP), back = 0;
            bool code = isImage(rip) && S.im.isExec((uint32_t)(rip - S.im.base));
            if (code || (err != 8 && err != 14) || guard > 64 || !isStack(rsp) || !get(rsp, &back, 8) || !(back == kImp || (isImage(back) && S.im.isExec((uint32_t)(back - S.im.base))))) { end = code ? End::Bad : End::Fault; break; }
            feat(cICall, Hash(canon(rip), guard)); feat(cICall, Hash(canon(rip), canon(arg(0))), 1); feat(cICall, Hash(canon(rip), canon(arg(1))), 2);
            rw(R_RAX, w % 2 == 0 ? ObjPtr(rip) : Hash(rip, w) % 3); rw(R_RSP, rsp + 8); pc = back;
            if (back == kImp) { end = End::Return; break; }
        }
        finish(out);
        restore();
    }

    void finish(Print& out) {
        if (end == End::Bad) { ++out.bad; return; }
        feat(cEnd, (uint64_t)end);
        for (uint64_t c : readCells) feat(cRead, c);
        if (end == End::Slow) {
            // where it was stopped depends on the build; what it did first does not
            ++out.slow;
            for (auto& x : firstWrites) feat(cSlow, x.first, x.second);
            return;
        }
        ++out.done;
        std::sort(wrote.begin(), wrote.end()); wrote.erase(std::unique(wrote.begin(), wrote.end()), wrote.end());
        auto value = [&](uint64_t a) { uint64_t v = 0; get(a, &v, 8); return canon(v); };
        int globals = 0, kept = 0;
        for (size_t i = 0; i < wrote.size();) {
            size_t j = i + 1; while (j < wrote.size() && wrote[j] == wrote[j - 1] + 8) ++j;
            if (isImage(wrote[i])) { for (; i < j; ++i) if (globals++ < 32) feat(cGlobal, value(wrote[i])); continue; }
            uint64_t h = j - i;
            for (size_t k = i; k < j; ++k) { uint64_t v = value(wrote[k]); h = Hash(h, v); if ((k - i < 6 || j - k <= 2) && kept < 48) { feat(cMem, wrote[k], v); ++kept; } }
            if (j - i > 2) feat(cMemRun, wrote[i], h);
            i = j;
        }
        if (end == End::Return) {
            uint64_t rax = rr(R_RAX), x[2] = {}; U.reg_read(uc, R_XMM0, x);
            uint64_t c = canon(rax);
            if (rax >> 32) feat(cRet, c);
            if (c == rax) { feat(cRet32, (uint32_t)rax); if ((uint32_t)rax > 1) feat(cRet8, (uint8_t)rax); }
            feat(cRetF, x[0]);
        }
    }
};

// direct calls and jumps to other functions, from the bytes: a rel32 that lands exactly on a function's start
void Edges(const dc::Image& im, Program& p) {
    std::unordered_map<uint32_t, uint32_t> at; for (size_t i = 0; i < p.fns.size(); ++i) at[p.fns[i].begin] = (uint32_t)i;
    for (size_t i = 0; i < p.fns.size(); ++i) {
        const Fn& f = p.fns[i]; auto& c = p.prints[i].calls;
        // the code's hash skips every 4 bytes that look like a displacement: a call's, and those near the program's size
        uint64_t h = f.end - f.begin;
        for (uint64_t r = f.begin; r < f.end && r < im.img.size(); ++r) {
            int32_t d = 0; if (r + 4 <= im.img.size()) memcpy(&d, &im.img[r], 4);
            if (r > f.begin && (std::abs((int64_t)d) > 0x200 && (uint64_t)(r + d) < im.img.size())) { r += 3; continue; }
            h = (h ^ im.img[r]) * 1099511628211ull;
        }
        p.prints[i].code = h;
        for (uint64_t r = f.begin; r + 5 <= f.end && r + 5 <= im.img.size(); ++r) {
            if (im.img[r] != 0xE8 && im.img[r] != 0xE9) continue;
            int32_t d; memcpy(&d, &im.img[r + 1], 4);
            uint32_t to = (uint32_t)(r + 5 + d);
            for (int k = 0; k < 3 && !at.count(to) && (uint64_t)to + 5 <= im.img.size() && im.img[to] == 0xE9; ++k) { memcpy(&d, &im.img[to + 1], 4); to += 5 + (uint32_t)d; }   // through a linker's jump
            auto it = at.find(to); if (it != at.end() && it->second != i) c.push_back(it->second);
        }
        std::sort(c.begin(), c.end()); c.erase(std::unique(c.begin(), c.end()), c.end());
    }
}
}  // namespace

bool SaneFile(const std::string& path, std::string& err) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { err = "cannot open " + path; return false; }
    uint64_t size = (uint64_t)f.tellg(); uint8_t h[0x40] = {}, p[0x58] = {}; uint32_t e = 0, image = 0; uint16_t nsec = 0, opt = 0;
    f.seekg(0); f.read((char*)h, sizeof h); memcpy(&e, h + 0x3C, 4);
    if (!f || h[0] != 'M' || h[1] != 'Z' || (uint64_t)e + 0x108 > size) { err = path + " is not a Windows program"; return false; }
    f.seekg(e); f.read((char*)p, sizeof p); memcpy(&nsec, p + 6, 2); memcpy(&opt, p + 20, 2); memcpy(&image, p + 24 + 56, 4);
    if (!f || memcmp(p, "PE\0\0", 4) || p[24] != 0x0B || p[25] != 2) { err = path + " is not a 64-bit Windows program"; return false; }
    if ((uint64_t)e + 24 + opt + 40ull * nsec > size) { err = path + " is damaged: its section table is cut off"; return false; }
    if (image > (1u << 30)) { err = path + " says it needs more than 1 GB of memory"; return false; }
    uint16_t machine = 0; memcpy(&machine, p + 4, 2);
    if (machine != 0x8664) { err = path + " is not an x86-64 program"; return false; }
    return true;
}

bool RunAll(const dc::Image& im, Abi abi, void* unicorn, const Options& o, Program& p, Stats& st, std::string& err) {
    Shared S(im, abi, o);
    if (!unicorn || !S.uc.load(unicorn)) { err = "libunicorn is missing functions"; return false; }
    if (!S.prepare(err)) return false;
    auto t0 = std::chrono::steady_clock::now();
    p.prints.assign(p.fns.size(), {});
    for (size_t i = 0; i < p.fns.size(); ++i) { p.prints[i].rva = p.fns[i].begin; p.prints[i].size = p.fns[i].end - p.fns[i].begin; }
    Edges(im, p); S.starts(p);
    constexpr size_t kBatch = 128;
    std::atomic<size_t> next{ 0 }, done{ 0 }; std::mutex mu;
    auto work = [&] {
        Runner r(S);
        for (size_t lo; (lo = next.fetch_add(kBatch)) < p.fns.size();) {
            size_t hi = std::min(lo + kBatch, p.fns.size());
            if (!r.batch(p.fns, p.prints, lo, hi)) break;
            size_t d = done += hi - lo;
            if (o.progress) { std::lock_guard<std::mutex> g(mu); o.progress(d, p.fns.size()); }
        }
        std::lock_guard<std::mutex> g(mu); st.runs += r.runs; st.blocks += r.blocksAll;
    };
    std::vector<std::thread> th; for (int i = 1; i < std::max(1, o.jobs); ++i) th.emplace_back(work);
    work(); for (auto& t : th) t.join();
    st.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (done < p.fns.size()) { err = "the emulator could not be started"; return false; }
    return true;
}

}  // namespace bhv

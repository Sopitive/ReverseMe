#include "Payload.h"
#include "Util.h"
#include "CallCache.h"
#include "MemPeek.h"
#include "JsonLite.h"

#include <windows.h>
#include <MinHook.h>
#include <sstream>
#include <map>
#include <vector>

// ============================================================
// Helpers
// ============================================================

static uint64_t QpcNow() {
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    return (uint64_t)q.QuadPart;
}

// ============================================================
// Global hook state (v1: single hook)
// ============================================================

struct HookState {
    void* target = nullptr;
    void* orig = nullptr;
    std::string expr;
    CallCache cache;
};

static HookState g_Hook;
static uint32_t g_MaxFiles = 128;
static thread_local bool g_Replaying = false;

// Pointer deref config
static DerefConfig g_Deref = {
    true,   // enabled
    64,     // bytesPerPtr
    512     // maxTotalBytes per call
};

using Fn4 = uint64_t(__fastcall*)(uint64_t, uint64_t, uint64_t, uint64_t);

// ============================================================
// Detour
// ============================================================

static uint64_t __fastcall Detour(
    uint64_t rcx,
    uint64_t rdx,
    uint64_t r8,
    uint64_t r9
) {
    auto orig = (Fn4)g_Hook.orig;
    if (!orig)
        return 0;

    // Avoid recursion during replay / callnow / calljson
    if (g_Replaying)
        return orig(rcx, rdx, r8, r9);

    CallRecordV1 rec{};
    rec.seq = ++g_Hook.cache.seq;
    rec.slot = (rec.seq - 1) % g_Hook.cache.maxFiles;

    rec.rcx = rcx;
    rec.rdx = rdx;
    rec.r8 = r8;
    rec.r9 = r9;
    rec.qpc = QpcNow();

    // --------------------------------------------------------
    // Call original
    // --------------------------------------------------------
    rec.rax = orig(rcx, rdx, r8, r9);

    // --------------------------------------------------------
    // Store record
    // --------------------------------------------------------
    g_Hook.cache.Write(rec);

    // --------------------------------------------------------
    // Auto-deref pointer args
    // --------------------------------------------------------
    if (g_Deref.enabled) {
        uint32_t budget = g_Deref.maxTotalBytes;

        auto DumpPtr = [&](const char* tag, uint64_t v) {
            if (budget == 0) return;
            if (!IsProbablyUserPtr(v)) return;

            uint32_t want = g_Deref.bytesPerPtr;
            if (want > budget) want = budget;

            std::vector<uint8_t> bytes;
            if (ReadRemoteLikeMemory_Safe((void*)v, want, bytes)) {
                g_Hook.cache.WriteBlob(rec.slot, tag, bytes.data(), bytes.size());

                std::string txt = std::string(tag);
                txt += " = ";
                txt += Util::Hex64(v);
                txt += "\n";
                txt += Util::HexDump(bytes.data(), bytes.size());

                g_Hook.cache.WriteText(rec.slot, tag, txt);
                budget -= (uint32_t)bytes.size();
            }
            };

        DumpPtr("rcx", rcx);
        DumpPtr("rdx", rdx);
        DumpPtr("r8", r8);
        DumpPtr("r9", r9);
    }

    return rec.rax;
}

// ============================================================
// Public API
// ============================================================

bool SetMaxFiles(uint32_t n, std::string& out) {
    if (n < 1) n = 1;
    if (n > 100000) n = 100000;

    g_MaxFiles = n;
    if (g_Hook.target) {
        g_Hook.cache.SetMax(n);
    }

    out = "OK\n";
    return true;
}

bool HookExpr(const std::string& expr, std::string& out) {
    if (g_Hook.target) {
        out = "ERR already hooked\n";
        return false;
    }

    void* target = nullptr;
    if (!Util::TryParseAddressExpr(expr, target)) {
        out = "ERR bad address\n";
        return false;
    }

    MH_Initialize();

    g_Hook.expr = expr;
    g_Hook.target = target;
    g_Hook.cache.InitForExpr(expr);
    g_Hook.cache.SetMax(g_MaxFiles);

    if (MH_CreateHook(target, &Detour, &g_Hook.orig) != MH_OK) {
        out = "ERR MH_CreateHook\n";
        g_Hook = {};
        return false;
    }

    if (MH_EnableHook(target) != MH_OK) {
        MH_RemoveHook(target);
        out = "ERR MH_EnableHook\n";
        g_Hook = {};
        return false;
    }

    out = "OK\n";
    return true;
}

bool UnhookExpr(const std::string& expr, std::string& out) {
    if (!g_Hook.target) {
        out = "ERR not hooked\n";
        return false;
    }

    if (_stricmp(expr.c_str(), g_Hook.expr.c_str()) != 0) {
        out = "ERR different hook active\n";
        return false;
    }

    MH_DisableHook(g_Hook.target);
    MH_RemoveHook(g_Hook.target);
    g_Hook = {};

    out = "OK\n";
    return true;
}

bool CallNow_NoArgs(const std::string& expr, std::string& out) {
    void* target = nullptr;
    if (!Util::TryParseAddressExpr(expr, target)) {
        out = "ERR bad address\n";
        return false;
    }

    using Fn0 = uint64_t(__fastcall*)();

    g_Replaying = true;
    uint64_t ret = ((Fn0)target)();
    g_Replaying = false;

    out = "OK RET=" + Util::Hex64(ret) + "\n";
    return true;
}

bool CallFromSlot(const std::string& expr, uint64_t slot, std::string& out) {
    if (!g_Hook.target) {
        out = "ERR not hooked\n";
        return false;
    }

    CallRecordV1 rec{};
    if (!g_Hook.cache.ReadSlot(slot, rec)) {
        out = "ERR slot not found\n";
        return false;
    }

    auto fn = (Fn4)g_Hook.target;

    g_Replaying = true;
    uint64_t ret = fn(rec.rcx, rec.rdx, rec.r8, rec.r9);
    g_Replaying = false;

    out = "OK RET=" + Util::Hex64(ret) + "\n";
    return true;
}

extern "C" uint64_t InvokeOriginal(void* fn, uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9, int numArgs, uint64_t* stackArgs);

bool CallFromJson(const std::string& expr, const std::string& jsonPath, std::string& out) {
    JsonCallSpec spec{};
    std::string err;
    if (!ParseCallSpecFile_LiteJson(jsonPath, spec, err)) {
        out = err;
        return false;
    }

    std::string finalExpr = !spec.target.empty() ? spec.target : expr;
    void* target = nullptr;
    if (!Util::TryParseAddressExpr(finalExpr, target)) {
        out = "ERR bad address\n";
        return false;
    }

    // Prepare arguments
    std::vector<uint64_t> vals;
    std::map<int, void*> allocs;

    for (size_t i = 0; i < spec.args.size(); i++) {
        auto& arg = spec.args[i];
        if (arg.type == ArgType::Buffer) {
            void* p = VirtualAlloc(nullptr, arg.buffer.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (p) {
                memcpy(p, arg.buffer.data(), arg.buffer.size());
                allocs[(int)i] = p;
                vals.push_back((uint64_t)p);
            } else {
                vals.push_back(0);
            }
        } else {
            vals.push_back(arg.value);
        }
    }

    // Map to InvokeOriginal parameters
    uint64_t rcx = vals.size() > 0 ? vals[0] : 0;
    uint64_t rdx = vals.size() > 1 ? vals[1] : 0;
    uint64_t r8  = vals.size() > 2 ? vals[2] : 0;
    uint64_t r9  = vals.size() > 3 ? vals[3] : 0;
    
    std::vector<uint64_t> stack;
    if (vals.size() > 4) {
        for (size_t i = 4; i < vals.size(); i++) {
            stack.push_back(vals[i]);
        }
    }

    g_Replaying = true;
    int numTotal = (int)vals.size();
    uint64_t ret = InvokeOriginal(target, rcx, rdx, r8, r9, numTotal, stack.empty() ? nullptr : stack.data());

    if (spec.signature == "void") {
        out = "OK\n";
    } else {
        out = "OK RET=" + Util::Hex64(ret) + "\n";
    }
    g_Replaying = false;

    // Cleanup
    for (auto& pair : allocs) {
        // [FIX] Do not free the buffer. 
        // The game's network thread likely queues this pointer asynchronously. 
        // Freeing it immediately causes a use-after-free crash later.
        // It's a tiny leak (e.g., 20 bytes), which is fine for testing.
        // VirtualFree(pair.second, 0, MEM_RELEASE);
    }

    return true;
}

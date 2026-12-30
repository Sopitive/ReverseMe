// HookManager.cpp

#include "HookManager.h"
#include "Util.h"
#include "MemPeek.h"

#include <MinHook.h>

#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
#include <windows.h>

#include <sstream>
#include <iomanip>
#include <string>
#include <unordered_map>
#include <vector>
#include <mutex>
#include <cstdint>

HookManager g_HookMgr;

// ============================================================
// Thunk declarations (HookThunks.asm)
// ============================================================

extern "C" {
    void HookThunk_0();  void HookThunk_1();  void HookThunk_2();  void HookThunk_3();
    void HookThunk_4();  void HookThunk_5();  void HookThunk_6();  void HookThunk_7();
    void HookThunk_8();  void HookThunk_9();  void HookThunk_10(); void HookThunk_11();
    void HookThunk_12(); void HookThunk_13(); void HookThunk_14(); void HookThunk_15();
}

static void* g_Thunks[16] = {
    HookThunk_0,  HookThunk_1,  HookThunk_2,  HookThunk_3,
    HookThunk_4,  HookThunk_5,  HookThunk_6,  HookThunk_7,
    HookThunk_8,  HookThunk_9,  HookThunk_10, HookThunk_11,
    HookThunk_12, HookThunk_13, HookThunk_14, HookThunk_15,
};

// ============================================================
// Slot table
// ============================================================

static constexpr int MAX_HOOKS = 16;

struct SlotEntry {
    bool        used = false;
    std::string hookName;
    void* original = nullptr;
};

static SlotEntry  g_Slots[MAX_HOOKS];
static std::mutex g_SlotsMtx;

// ============================================================
// Per-hook runtime (dedup + counters)
// ============================================================

struct CallerState {
    uint64_t count = 0;
    uint64_t lastFlushed = 0;
};

struct HookRuntime {
    std::string name;
    int         numArgs = 4;
    void* original = nullptr;

    std::unordered_map<uint64_t, CallerState> callerMap;
    std::mutex  mtx;

    void FlushAll(const LogSink& sink) {
        std::lock_guard<std::mutex> lk(mtx);
        for (auto& [addr, st] : callerMap) {
            uint64_t pending = st.count - st.lastFlushed;
            if (pending && sink)
                sink("[" + name + "] " + Util::Hex64(addr) + " (" + ResolveAddr(addr)
                    + ") x" + std::to_string(pending) + " more calls (suppressed)\n");
            st.lastFlushed = st.count;
        }
    }

    static std::string ResolveAddr(uint64_t va) {
        std::string mod; uint64_t off = 0;
        if (Util::RuntimeVaToImageOffset(va, mod, off)) {
            return mod + "+" + Util::Hex64(off);
        }
        return "???";
    }
};

static std::unordered_map<std::string, HookRuntime*> g_Runtimes;
static std::mutex g_RuntimesMtx;

extern "C" uint64_t InvokeOriginal(void* fn, uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9, int numArgs, uint64_t* stackArgs);

// ============================================================
// OnCallThunk — entry point from every asm thunk
// ============================================================

extern "C" uint64_t OnCallThunk(
    int      slot,
    uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
    uint64_t retAddr,
    uint64_t* stackArgs)
{
    void* original = nullptr;
    HookRuntime* rt = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_SlotsMtx);
        if (slot >= 0 && slot < MAX_HOOKS && g_Slots[slot].used) {
            original = g_Slots[slot].original;
            std::lock_guard<std::mutex> lk2(g_RuntimesMtx);
            auto it = g_Runtimes.find(g_Slots[slot].hookName);
            if (it != g_Runtimes.end()) rt = it->second;
        }
    }

    // Fast path: call original and return if no runtime found
    if (!rt) {
        if (!original) return 0;
        return InvokeOriginal(original, rcx, rdx, r8, r9, 8, stackArgs);
    }

    // Dedup by direct caller
    bool     isNew = false;
    uint64_t flushCount = 0;
    {
        std::lock_guard<std::mutex> lk(rt->mtx);
        auto& st = rt->callerMap[retAddr];
        st.count++;
        isNew = (st.count == 1);
        if (!isNew && (st.count - st.lastFlushed) >= 500) {
            flushCount = st.count - st.lastFlushed;
            st.lastFlushed = st.count;
        }
    }

    auto& sink = g_HookMgr.GetSink();
    if (flushCount && sink) {
        sink("[" + rt->name + "] " + HookRuntime::ResolveAddr(retAddr)
            + " x" + std::to_string(flushCount) + " more calls (suppressed)\n");
    }

    // Capture return value from original
    uint64_t rax = InvokeOriginal(original, rcx, rdx, r8, r9, rt->numArgs, stackArgs);

    if (!isNew || !sink) return rax;

    // --------------------------------------------------------
    // New caller — emit full entry
    // --------------------------------------------------------
    std::ostringstream oss;
    oss << "━━━━ [" << rt->name << "] new caller ━━━━━━━━━━━━━━━━━━━━━━\n";
    oss << "  caller : " << Util::Hex64(retAddr) << " (" << HookRuntime::ResolveAddr(retAddr) << ")\n";
    oss << "  RCX    : " << Util::Hex64(rcx) << "\n";
    oss << "  RDX    : " << Util::Hex64(rdx) << "\n";
    oss << "  R8     : " << Util::Hex64(r8) << "\n";
    oss << "  R9     : " << Util::Hex64(r9) << "\n";

    for (int i = 4; i < rt->numArgs && stackArgs; i++) {
        oss << "  arg" << std::setw(2) << (i + 1) << "  : " << Util::Hex64(stackArgs[i - 4]) << "\n";
    }
    oss << "  RAX    : " << Util::Hex64(rax) << "\n";

    // Stack Trace
    void* stack[16];
    USHORT frames = CaptureStackBackTrace(1, 16, stack, nullptr);
    if (frames > 1) {
        oss << "  Stack trace:\n";
        for (USHORT i = 0; i < frames; i++) {
            uint64_t addr = (uint64_t)stack[i];
            oss << "    [" << std::dec << i << "] " << Util::Hex64(addr) 
                << " (" << HookRuntime::ResolveAddr(addr) << ")\n";
        }
    }

    // Pointer dumps
    auto TryDump = [&](const char* label, uint64_t v) {
        if (!IsProbablyUserPtr(v)) return;
        std::vector<uint8_t> bytes;
        if (!ReadRemoteLikeMemory_Safe((void*)(uintptr_t)v, 64, bytes) || bytes.empty()) return;
        oss << "  " << label << " -> " << Util::Hex64(v) << "\n";
        oss << Util::HexDump(bytes.data(), bytes.size(), 16);
    };

    TryDump("*RCX", rcx);
    TryDump("*RDX", rdx);
    TryDump("*R8", r8);
    TryDump("*R9", r9);

    sink(oss.str());
    return rax;
}

// ============================================================
// Signature parser
// ============================================================

int HookManager::ParseArgCount(const std::string& sig) {
    if (sig.empty()) return 4;
    auto open = sig.find('(');
    auto close = sig.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open) return 4;

    std::string params = sig.substr(open + 1, close - open - 1);
    while (!params.empty() && std::isspace(params.front())) params.erase(params.begin());
    while (!params.empty() && std::isspace(params.back()))  params.pop_back();
    if (params.empty() || params == "void") return 0;

    int depth = 0, count = 1;
    for (char c : params) {
        if (c == '(' || c == '<') depth++;
        else if (c == ')' || c == '>') depth--;
        else if (c == ',' && depth == 0) count++;
    }
    return count;
}

// ============================================================
// Public API
// ============================================================

bool HookManager::Init() { return MH_Initialize() == MH_OK; }
void HookManager::Shutdown() { UnhookAll(); MH_Uninitialize(); }

bool HookManager::HookAddress(const std::string& name, void* target,
    const std::string& ghidraSignature)
{
    if (_hooks.contains(name)) return false;

    int slot = -1;
    {
        std::lock_guard<std::mutex> lk(g_SlotsMtx);
        for (int i = 0; i < MAX_HOOKS; i++)
            if (!g_Slots[i].used) { slot = i; break; }
    }
    if (slot < 0) return false;

    void* original = nullptr;
    if (MH_CreateHook(target, g_Thunks[slot], &original) != MH_OK) return false;
    if (MH_EnableHook(target) != MH_OK) { MH_RemoveHook(target); return false; }

    {
        std::lock_guard<std::mutex> lk(g_SlotsMtx);
        if (g_Slots[slot].used) {
            MH_DisableHook(target); MH_RemoveHook(target); return false;
        }
        g_Slots[slot] = { true, name, original };
    }

    int numArgs = ParseArgCount(ghidraSignature);
    auto* rt = new HookRuntime{ name, numArgs, original };
    {
        std::lock_guard<std::mutex> lk(g_RuntimesMtx);
        g_Runtimes[name] = rt;
    }

    _hooks[name] = { target, g_Thunks[slot], original, numArgs };
    return true;
}

bool HookManager::UnhookAddress(const std::string& name) {
    auto it = _hooks.find(name);
    if (it == _hooks.end()) return false;

    MH_DisableHook(it->second.target);
    Sleep(100);
    MH_RemoveHook(it->second.target);

    {
        std::lock_guard<std::mutex> lk(g_RuntimesMtx);
        auto rit = g_Runtimes.find(name);
        if (rit != g_Runtimes.end()) {
            rit->second->FlushAll(_sink);
            delete rit->second;
            g_Runtimes.erase(rit);
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_SlotsMtx);
        for (int i = 0; i < MAX_HOOKS; i++)
            if (g_Slots[i].used && g_Slots[i].hookName == name)
                g_Slots[i] = {};
    }

    _hooks.erase(it);
    return true;
}

void HookManager::UnhookAll() {
    std::vector<std::string> names;
    for (auto& [n, _] : _hooks) names.push_back(n);
    for (auto& n : names) UnhookAddress(n);
}

#pragma once
#include <string>
#include <unordered_map>
#include <functional>
#include <cstdint>

using LogSink = std::function<void(const std::string&)>;

struct HookEntry {
    void* target = nullptr;
    void* detour = nullptr;
    void* original = nullptr;
    int   numArgs = 4;
};

class HookManager {
public:
    bool Init();
    void Shutdown();

    void     SetLogSink(LogSink sink) { _sink = sink; }
    LogSink& GetSink() { return _sink; }

    bool HookAddress(const std::string& name, void* target,
        const std::string& ghidraSignature = "");
    bool UnhookAddress(const std::string& name);
    void UnhookAll();

    bool IsHooked(const std::string& name) const { return _hooks.contains(name); }

    static int ParseArgCount(const std::string& sig);

private:
    std::unordered_map<std::string, HookEntry> _hooks;
    LogSink _sink;
};

extern HookManager g_HookMgr;

// Called from HookThunks.asm — do not rename
extern "C" uint64_t OnCallThunk(int slot,
    uint64_t rcx, uint64_t rdx,
    uint64_t r8, uint64_t r9,
    uint64_t retAddr, uint64_t* stackArgs);
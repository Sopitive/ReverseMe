#include "Util.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <algorithm>
#include <sstream>
#include <iomanip>

// Internal debug print to DebugView
static void Dbg(const char* s) {
    OutputDebugStringA(s);
    OutputDebugStringA("\n");
}

struct ModuleInfo {
    std::string name;
    uint64_t base;
    uint64_t size;
};

static std::vector<ModuleInfo> g_ModuleCache;
static std::mutex g_ModuleCacheMtx;
static bool g_CacheInitialized = false;

static std::string WideToUtf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string out(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), len, nullptr, nullptr);
    return out;
}

namespace Util {

    static void EnsureCache() {
        if (g_CacheInitialized) return;
        
        Dbg("[ReverseMeDll] Initializing Module Cache...");
        g_ModuleCache.clear();
        
        // Use SNAPPROCESS instead of SNAPMODULE if loader lock is a concern, 
        // but we'll try SNAPMODULE now that we are definitely out of DllMain.
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
        if (snap == INVALID_HANDLE_VALUE) {
            Dbg("[ReverseMeDll] CreateToolhelp32Snapshot failed");
            return;
        }

        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                g_ModuleCache.push_back({
                    WideToUtf8(me.szModule),
                    (uint64_t)me.modBaseAddr,
                    (uint64_t)me.modBaseSize
                });
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);

        std::sort(g_ModuleCache.begin(), g_ModuleCache.end(), [](const ModuleInfo& a, const ModuleInfo& b) {
            return a.base < b.base;
        });
        g_CacheInitialized = true;
        Dbg(("[ReverseMeDll] Cache initialized with " + std::to_string(g_ModuleCache.size()) + " modules").c_str());
    }

    void InitModuleCache() {
        // No-op here to avoid doing it during DllMain thread
    }

    void ShutdownModuleCache() {
        std::lock_guard<std::mutex> lk(g_ModuleCacheMtx);
        g_ModuleCache.clear();
        g_CacheInitialized = false;
    }

    static uint64_t ParseOffset(const std::string& s) {
        const char* p = s.c_str();
        while (*p == ' ' || *p == '\t') p++;
        return strtoull(p, nullptr, 16);
    }

    bool TryParseAddressExpr(const std::string& expr, void*& outAddr) {
        auto plus = expr.find('+');
        if (plus == std::string::npos) {
            char* endp = nullptr;
            uint64_t va = strtoull(expr.c_str(), &endp, 16);
            if (endp && *endp == '\0') {
                outAddr = (void*)va;
                return true;
            }
            return false;
        }

        const std::string mod = expr.substr(0, plus);
        const std::string off = expr.substr(plus + 1);
        uint64_t offset = ParseOffset(off);

        std::lock_guard<std::mutex> lk(g_ModuleCacheMtx);
        EnsureCache();
        for (const auto& info : g_ModuleCache) {
            if (_stricmp(info.name.c_str(), mod.c_str()) == 0) {
                outAddr = (void*)(info.base + offset);
                return true;
            }
        }
        return false;
    }

    bool RuntimeVaToImageOffset(uint64_t va, std::string& outModule, uint64_t& outOff) {
        std::lock_guard<std::mutex> lk(g_ModuleCacheMtx);
        EnsureCache();
        for (const auto& info : g_ModuleCache) {
            if (va >= info.base && va < (info.base + info.size)) {
                outModule = info.name;
                outOff = va - info.base;
                return true;
            }
        }
        return false;
    }

    std::string HexDump(const uint8_t* data, size_t n, size_t bytesPerLine) {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (size_t i = 0; i < n; i += bytesPerLine) {
            oss << std::setw(6) << i << "  ";
            for (size_t j = 0; j < bytesPerLine; j++) {
                if (i + j < n) oss << std::setw(2) << (int)data[i + j] << " ";
                else           oss << "   ";
            }
            oss << " ";
            for (size_t j = 0; j < bytesPerLine && (i + j) < n; j++) {
                uint8_t c = data[i + j];
                oss << ((c >= 32 && c <= 126) ? (char)c : '.');
            }
            oss << "\n";
        }
        return oss.str();
    }

    std::string Hex64(uint64_t v) {
        char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
        return b;
    }

} // namespace Util

#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>

// ------------------------------------------------------------
// Call record format (V1)
// ------------------------------------------------------------

struct CallRecordV1 {
    uint64_t seq = 0;
    uint64_t slot = 0;

    uint64_t rcx = 0;
    uint64_t rdx = 0;
    uint64_t r8 = 0;
    uint64_t r9 = 0;
    uint64_t rax = 0;

    uint64_t qpc = 0;
};

// ------------------------------------------------------------
// Call cache manager
// ------------------------------------------------------------

class CallCache {
public:
    uint64_t seq = 0;
    uint32_t maxFiles = 128;

    CallCache() = default;

    void InitForExpr(const std::string& expr);
    void SetMax(uint32_t n);

    bool Write(const CallRecordV1& rec);
    bool ReadSlot(uint64_t slot, CallRecordV1& out) const;

    void WriteBlob(uint64_t slot,
        const char* tag,
        const void* data,
        size_t size);

    void WriteText(uint64_t slot,
        const char* tag,
        const std::string& text);

private:
    std::string baseDir;

    std::string SlotDir(uint64_t slot) const;
    std::string MetaPath(uint64_t slot) const;
};

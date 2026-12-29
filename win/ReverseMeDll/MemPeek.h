#pragma once
#include <cstdint>
#include <vector>
#include <string>

struct DerefConfig {
    bool enabled = true;
    uint32_t bytesPerPtr = 64;
    uint32_t maxTotalBytes = 512;
};

bool IsProbablyUserPtr(uint64_t v);
bool ReadRemoteLikeMemory_Safe(void* p, uint32_t maxBytes, std::vector<uint8_t>& out);

bool MemPeek_Read(const std::string& addrExpr, uint32_t size, std::string& out);
bool MemPeek_Write(const std::string& addrExpr, const std::string& hex, std::string& out);

bool MemPeek_Deref(const std::string& expr, uint32_t size, std::string& out);
bool MemPeek_Chain(const std::string& expr, const std::string& chainCsv, uint32_t size, std::string& out);
bool MemPeek_VTable(const std::string& expr, uint32_t numEntries, std::string& out);

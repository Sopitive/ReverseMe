// MemPeek.cpp
#include "MemPeek.h"
#include "Util.h"

#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
#include <windows.h>

#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <cstdint>

bool IsProbablyUserPtr(uint64_t v) {
#ifdef _WIN64
    if (v < 0x10000ULL) return false;
    if (v >= 0x0000800000000000ULL) return false; 
    return true;
#else
    if (v < 0x10000U) return false;
    return true;
#endif
}

// Helper to perform memcpy under SEH in a separate function to avoid object unwinding issues
static bool CopyMemory_Safe(void* dest, const void* src, size_t size) {
    __try {
        memcpy(dest, src, size);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ReadRemoteLikeMemory_Safe(void* p, uint32_t maxBytes, std::vector<uint8_t>& out) {
    out.clear();
    if (!p || !maxBytes) return false;

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & PAGE_GUARD)    return false;
    if (mbi.Protect & PAGE_NOACCESS) return false;

    DWORD prot = mbi.Protect & 0xFF;
    switch (prot) {
    case PAGE_READONLY: case PAGE_READWRITE: case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY:
        break;
    default: return false;
    }

    uint64_t regionEnd = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    uint64_t addr = (uint64_t)(uintptr_t)p;
    uint32_t avail = (addr < regionEnd) ? (uint32_t)(regionEnd - addr) : 0;
    if (!avail) return false;

    uint32_t toRead = (avail < maxBytes) ? avail : maxBytes;
    out.resize(toRead);

    if (!CopyMemory_Safe(out.data(), p, toRead)) {
        out.clear(); return false;
    }
    return true;
}

static bool IsReadable(DWORD protect) {
    DWORD p = protect & 0xFF;
    switch (p) {
    case PAGE_READONLY: case PAGE_READWRITE: case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY:
        return true;
    default: return false;
    }
}

static bool SafeRead(uint64_t addr, uint32_t maxBytes, std::vector<uint8_t>& out, std::string& err) {
    out.clear();
    if (!addr || !maxBytes) { err = "ERR zero address or size\n"; return false; }

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
        err = "ERR VirtualQuery failed\n"; return false;
    }
    if (mbi.State != MEM_COMMIT) { err = "ERR memory not committed\n"; return false; }
    if (mbi.Protect & PAGE_GUARD) { err = "ERR guard page\n"; return false; }
    if (mbi.Protect & PAGE_NOACCESS) { err = "ERR no-access page\n"; return false; }
    if (!IsReadable(mbi.Protect)) { err = "ERR page not readable\n"; return false; }

    uint64_t regionEnd = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    uint32_t avail = (addr < regionEnd) ? (uint32_t)(regionEnd - addr) : 0;
    if (!avail) { err = "ERR no bytes available\n"; return false; }

    uint32_t toRead = (avail < maxBytes) ? avail : maxBytes;
    out.resize(toRead);

    if (!CopyMemory_Safe(out.data(), (const void*)(uintptr_t)addr, toRead)) {
        out.clear();
        err = "ERR access violation during read\n";
        return false;
    }
    return true;
}

static std::vector<uint8_t> HexToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        if (isspace((unsigned char)hex[i])) { i--; continue; }
        std::string byteString = hex.substr(i, 2);
        uint8_t b = (uint8_t)strtol(byteString.c_str(), nullptr, 16);
        bytes.push_back(b);
    }
    return bytes;
}

bool MemPeek_Write(const std::string& expr, const std::string& hex, std::string& out) {
    void* addr = nullptr;
    if (!Util::TryParseAddressExpr(expr, addr)) {
        out = "ERR bad address: " + expr + "\n"; return false;
    }
    std::vector<uint8_t> bytes = HexToBytes(hex);
    if (bytes.empty()) {
        out = "ERR empty/invalid hex\n"; return false;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(addr, bytes.size(), PAGE_EXECUTE_READWRITE, &oldProt)) {
        out = "ERR VirtualProtect failed\n"; return false;
    }

    bool success = CopyMemory_Safe(addr, bytes.data(), bytes.size());

    VirtualProtect(addr, bytes.size(), oldProt, &oldProt);

    if (success) {
        out = "OK wrote " + std::to_string(bytes.size()) + " bytes\n";
        return true;
    } else {
        out = "ERR access violation during write\n";
        return false;
    }
}

bool MemPeek_Read(const std::string& expr, uint32_t size, std::string& out) {
    void* addr = nullptr;
    if (!Util::TryParseAddressExpr(expr, addr)) {
        out = "ERR bad address: " + expr + "\n"; return false;
    }
    std::string err;
    std::vector<uint8_t> bytes;
    if (!SafeRead((uint64_t)(uintptr_t)addr, size, bytes, err)) {
        out = err; return false;
    }
    std::ostringstream oss;
    oss << "ADDR=" << Util::Hex64((uint64_t)(uintptr_t)addr) << "\n";
    oss << "SIZE=0x" << std::hex << bytes.size() << "\n";
    oss << Util::HexDump(bytes.data(), bytes.size());
    out = oss.str();
    return true;
}

bool MemPeek_Deref(const std::string& expr, uint32_t size, std::string& out) {
    void* addr = nullptr;
    if (!Util::TryParseAddressExpr(expr, addr)) {
        out = "ERR bad address: " + expr + "\n"; return false;
    }
    std::string err;
    std::vector<uint8_t> tmp;
    if (!SafeRead((uint64_t)(uintptr_t)addr, sizeof(uint64_t), tmp, err) || tmp.size() < sizeof(uint64_t)) {
        out = "ERR deref read failed at " + Util::Hex64((uint64_t)(uintptr_t)addr) + ": " + err;
        return false;
    }
    uint64_t ptr = 0;
    memcpy(&ptr, tmp.data(), sizeof(ptr));
    std::vector<uint8_t> bytes;
    if (!SafeRead(ptr, size, bytes, err)) {
        out = "ERR read at dereferenced ptr " + Util::Hex64(ptr) + " failed: " + err;
        return false;
    }
    std::ostringstream oss;
    oss << "BASE=" << Util::Hex64((uint64_t)(uintptr_t)addr) << "\n";
    oss << "PTR =" << Util::Hex64(ptr) << "\n";
    oss << "SIZE=0x" << std::hex << bytes.size() << "\n";
    oss << Util::HexDump(bytes.data(), bytes.size());
    out = oss.str();
    return true;
}

bool MemPeek_Chain(const std::string& expr, const std::string& chainCsv, uint32_t size, std::string& out) {
    void* addr = nullptr;
    if (!Util::TryParseAddressExpr(expr, addr)) {
        out = "ERR bad address: " + expr + "\n"; return false;
    }
    uint64_t cur = (uint64_t)(uintptr_t)addr;
    std::ostringstream oss;
    oss << "CHAIN start=" << Util::Hex64(cur) << "\n";
    std::string err;
    int step = 0;
    std::istringstream iss(chainCsv);
    std::string tok;
    while (std::getline(iss, tok, ',')) {
        if (tok.empty()) continue;
        uint64_t off = strtoull(tok.c_str(), nullptr, 0);
        uint64_t readAt = cur + off;
        std::vector<uint8_t> tmp;
        if (!SafeRead(readAt, sizeof(uint64_t), tmp, err) || tmp.size() < sizeof(uint64_t)) {
            out = "ERR chain step " + std::to_string(step) + " at " + Util::Hex64(readAt) + " failed: " + err;
            return false;
        }
        uint64_t ptr = 0;
        memcpy(&ptr, tmp.data(), sizeof(ptr));
        oss << "  [" << std::dec << step << "] +" << std::hex << off << "  " << Util::Hex64(readAt) << " -> " << Util::Hex64(ptr) << "\n";
        cur = ptr;
        step++;
    }
    std::vector<uint8_t> bytes;
    if (!SafeRead(cur, size, bytes, err)) {
        out = "ERR final read at " + Util::Hex64(cur) + " failed: " + err;
        return false;
    }
    oss << "FINAL=" << Util::Hex64(cur) << "\n";
    oss << "SIZE =0x" << std::hex << bytes.size() << "\n";
    oss << Util::HexDump(bytes.data(), bytes.size());
    out = oss.str();
    return true;
}

bool MemPeek_VTable(const std::string& expr, uint32_t numEntries, std::string& out) {
    void* addr = nullptr;
    if (!Util::TryParseAddressExpr(expr, addr)) {
        out = "ERR bad address: " + expr + "\n"; return false;
    }
    // Object likely starts with vtable pointer
    uint64_t vtablePtr = 0;
    std::string err;
    std::vector<uint8_t> tmp;
    if (!SafeRead((uint64_t)(uintptr_t)addr, 8, tmp, err) || tmp.size() < 8) {
        out = "ERR failed to read vtable ptr at " + Util::Hex64((uint64_t)(uintptr_t)addr) + ": " + err;
        return false;
    }
    memcpy(&vtablePtr, tmp.data(), 8);

    std::ostringstream oss;
    oss << "â”â”â”â” VTable Explorer â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”\n";
    oss << "Object : " << expr << " (" << Util::Hex64((uint64_t)(uintptr_t)addr) << ")\n";
    oss << "VTable : " << Util::Hex64(vtablePtr) << "\n\n";

    for (uint32_t i = 0; i < numEntries; i++) {
        uint64_t entryAddr = vtablePtr + (i * 8);
        uint64_t funcAddr = 0;
        if (!SafeRead(entryAddr, 8, tmp, err) || tmp.size() < 8) {
            oss << "  [" << std::setw(2) << std::dec << i << "] +" << std::hex << (i * 8) << " : " << Util::Hex64(entryAddr) << " -> [READ FAILED]\n";
            break;
        }
        memcpy(&funcAddr, tmp.data(), 8);
        
        std::string mod; uint64_t off = 0;
        if (Util::RuntimeVaToImageOffset(funcAddr, mod, off)) {
            oss << "  [" << std::setw(2) << std::dec << i << "] +" << std::hex << (i * 8) << " : " << Util::Hex64(funcAddr) << "  (" << mod << "+" << Util::Hex64(off) << ")\n";
        } else {
            oss << "  [" << std::setw(2) << std::dec << i << "] +" << std::hex << (i * 8) << " : " << Util::Hex64(funcAddr) << "\n";
        }
    }
    out = oss.str();
    return true;
}

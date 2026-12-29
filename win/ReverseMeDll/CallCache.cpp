#include "CallCache.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <shlwapi.h>
#include <shlobj.h>


#pragma comment(lib, "Shlwapi.lib")

// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------

static std::string Sanitize(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (isalnum((unsigned char)c))
            out.push_back(c);
        else
            out.push_back('_');
    }
    return out;
}

static void EnsureDir(const std::string& p) {
    SHCreateDirectoryExA(nullptr, p.c_str(), nullptr);
}

// ------------------------------------------------------------
// CallCache impl
// ------------------------------------------------------------

void CallCache::InitForExpr(const std::string& expr) {
    char exe[MAX_PATH]{};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);

    std::string dir = exe;
    dir = dir.substr(0, dir.find_last_of("\\/"));

    baseDir = dir + "\\calls_" + Sanitize(expr);
    EnsureDir(baseDir);

    seq = 0;
}

void CallCache::SetMax(uint32_t n) {
    if (n < 1) n = 1;
    maxFiles = n;
}

std::string CallCache::SlotDir(uint64_t slot) const {
    std::ostringstream oss;
    oss << baseDir << "\\slot_" << std::setw(5) << std::setfill('0') << slot;
    return oss.str();
}

std::string CallCache::MetaPath(uint64_t slot) const {
    return SlotDir(slot) + "\\meta.txt";
}

bool CallCache::Write(const CallRecordV1& rec) {
    const std::string dir = SlotDir(rec.slot);
    EnsureDir(dir);

    std::ofstream f(MetaPath(rec.slot), std::ios::trunc);
    if (!f) return false;

    f << "seq=" << rec.seq << "\n";
    f << "slot=" << rec.slot << "\n";
    f << "qpc=" << rec.qpc << "\n";
    f << "rcx=0x" << std::hex << rec.rcx << "\n";
    f << "rdx=0x" << std::hex << rec.rdx << "\n";
    f << "r8 =0x" << std::hex << rec.r8 << "\n";
    f << "r9 =0x" << std::hex << rec.r9 << "\n";
    f << "rax=0x" << std::hex << rec.rax << "\n";

    return true;
}

bool CallCache::ReadSlot(uint64_t slot, CallRecordV1& out) const {
    std::ifstream f(MetaPath(slot));
    if (!f) return false;

    std::string line;
    while (std::getline(f, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);

        uint64_t val = 0;
        std::stringstream ss;
        ss << std::hex << v;
        ss >> val;

        if (k == "seq")  out.seq = val;
        if (k == "slot") out.slot = val;
        if (k == "qpc")  out.qpc = val;
        if (k == "rcx")  out.rcx = val;
        if (k == "rdx")  out.rdx = val;
        if (k == "r8")   out.r8 = val;
        if (k == "r9")   out.r9 = val;
        if (k == "rax")  out.rax = val;
    }

    return true;
}

void CallCache::WriteBlob(uint64_t slot,
    const char* tag,
    const void* data,
    size_t size) {
    if (!data || size == 0) return;

    const std::string path =
        SlotDir(slot) + "\\" + std::string(tag) + ".bin";

    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return;

    f.write((const char*)data, size);
}

void CallCache::WriteText(uint64_t slot,
    const char* tag,
    const std::string& text) {
    const std::string path =
        SlotDir(slot) + "\\" + std::string(tag) + ".txt";

    std::ofstream f(path, std::ios::trunc);
    if (!f) return;

    f << text;
}

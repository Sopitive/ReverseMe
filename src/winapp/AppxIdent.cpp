// winapp/AppxIdent.cpp -- file helper and package family / full name.
#include "winapp/AppxRead.h"
#include <fstream>

namespace wa {

bool ReadFile(const std::string& path, std::string& out, std::string& err, size_t maxBytes) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { err = "cannot open " + path; return false; }
    std::streamoff n = f.tellg(); if (n < 0 || (uint64_t)n > maxBytes) { err = path + ": too large"; return false; }
    out.resize((size_t)n); f.seekg(0); f.read(&out[0], n);
    if (f.gcount() != n) { err = "short read: " + path; return false; }
    return true;
}

void FinishIdentity(AppxPackage& p) {
    if (p.name.empty() || p.publisher.empty()) return;
    std::string pid = PublisherId(p.publisher);
    p.familyName = p.name + "_" + pid;
    p.fullName = p.name + "_" + p.version + "_" + (p.arch.empty() ? "neutral" : p.arch) + "_" + p.resourceId + "_" + pid;
}

} // namespace wa

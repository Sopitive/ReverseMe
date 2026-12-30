// instr/Target.cpp — modules, symbolizing, backtraces, exports, scans and static lookups on
// top of a live::Session (Target.h). Everything here runs on the single session thread.
#include "instr/Target.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace instr {

std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llx", (unsigned long long)v); return b; }
std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

std::vector<Module>& Target::modules(bool refresh) {
    if (!modsRead_ || refresh) {
        mods_.clear();
        for (auto& m : s.modules()) { Module x; x.name = m.name; x.path = m.path; x.base = m.base; x.end = m.end; mods_.push_back(x); }
        for (auto& m : mods_) {                    // the maps may show only the header page: SizeOfImage is the extent
            uint8_t dos[0x40]; uint32_t nt, soi = 0;
            if (read(m.base, dos, sizeof dos) && dos[0] == 'M' && (memcpy(&nt, dos + 0x3C, 4), nt < 0x1000) && read(m.base + nt + 24 + 56, &soi, 4) && soi)
                m.end = std::max<uint64_t>(m.end, m.base + soi);
        }
        std::sort(mods_.begin(), mods_.end(), [](const Module& a, const Module& b) { return a.base < b.base; });
        modsRead_ = true;
    }
    return mods_;
}

Module* Target::moduleAt(uint64_t addr) {
    for (auto& m : modules()) if (addr >= m.base && addr < m.end) return &m;
    return nullptr;
}

Module* Target::moduleByName(const std::string& name) {
    if (name.empty()) return mainModule();
    std::string n = Lower(name);
    for (auto& m : modules()) if (Lower(m.name) == n) return &m;
    for (auto& m : modules()) {                         // "ntdll" for "ntdll.dll"
        std::string l = Lower(m.name); size_t d = l.rfind('.');
        if (d != std::string::npos && l.substr(0, d) == n) return &m;
    }
    return nullptr;
}

Module* Target::mainModule() {
    for (auto& m : modules()) { std::string l = Lower(m.name); if (l.size() > 4 && l.compare(l.size() - 4, 4, ".exe") == 0) return &m; }
    return modules().empty() ? nullptr : &modules()[0];
}

void Target::readSections(Module& m) {
    m.secsRead = true;
    uint8_t dos[0x40]; if (!read(m.base, dos, sizeof dos) || dos[0] != 'M' || dos[1] != 'Z') return;
    uint32_t nt; memcpy(&nt, dos + 0x3C, 4);
    uint8_t h[24]; if (nt > 0x1000 || !read(m.base + nt, h, sizeof h) || memcmp(h, "PE\0\0", 4)) return;
    uint16_t nsec, optSize; memcpy(&nsec, h + 6, 2); memcpy(&optSize, h + 20, 2);
    if (nsec > 96) return;
    std::vector<uint8_t> sh((size_t)nsec * 40);
    if (!read(m.base + nt + 24 + optSize, sh.data(), sh.size())) return;
    for (uint16_t i = 0; i < nsec; ++i) {
        const uint8_t* p = sh.data() + (size_t)i * 40;
        uint32_t vs, va, ch; memcpy(&vs, p + 8, 4); memcpy(&va, p + 12, 4); memcpy(&ch, p + 36, 4);
        if (ch & 0x20000000u) m.exec.push_back({ va, va + vs });
    }
}

bool Target::isCode(uint64_t addr) {
    Module* m = moduleAt(addr); if (!m) return false;
    if (!m->secsRead) readSections(*m);
    uint32_t r = (uint32_t)(addr - m->base);
    for (auto& e : m->exec) if (r >= e.first && r < e.second) return true;
    return false;
}

Target::Sym Target::symbol(uint64_t addr) {
    Sym o; Module* m = moduleAt(addr); if (!m) return o;
    o.module = m->name; uint32_t rva = (uint32_t)(addr - m->base);
    uint32_t st = 0, en = 0;
    if (host.functionAt && host.functionAt(m->name, m->path, rva, true, st, en) && rva >= st && rva < en) {
        std::string n = host.nameAt ? host.nameAt(m->name, m->path, st) : std::string();
        o.name = n.empty() ? "sub_" + Hex(m->base + st).substr(2) : n; o.offset = rva - st; o.named = !n.empty();
        return o;
    }
    std::string n; uint32_t at = 0;
    if (host.nameBelow && host.nameBelow(m->name, m->path, rva, n, at) && rva - at < 0x400) { o.name = n; o.offset = rva - at; o.named = true; }
    else o.offset = rva;
    return o;
}

std::string Target::symbolize(uint64_t addr) {
    Sym y = symbol(addr);
    if (y.module.empty()) return Hex(addr);
    if (y.name.empty()) return y.module + "+" + Hex(y.offset);
    return y.module + "!" + y.name + (y.offset ? "+" + Hex(y.offset) : std::string());
}

} // namespace instr

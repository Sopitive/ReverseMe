// instr/Target3.cpp — Target: name resolution and the static side (names, decompile, types).
#include "instr/Target.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>

namespace instr {

static bool HexTok(const std::string& s, uint64_t& v) {
    if (s.size() < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X')) return false;
    for (size_t i = 2; i < s.size(); ++i) if (!isxdigit((unsigned char)s[i])) return false;
    v = strtoull(s.c_str(), nullptr, 16); return true;
}

bool Target::resolve(const std::string& tokIn, uint64_t& addr, std::string& err) {
    std::string tok = tokIn;
    while (!tok.empty() && isspace((unsigned char)tok.back())) tok.pop_back();
    while (!tok.empty() && isspace((unsigned char)tok.front())) tok.erase(tok.begin());
    if (HexTok(tok, addr)) return true;
    // module!name and module+0xOFF
    size_t bang = tok.find('!');
    if (bang != std::string::npos) {
        Module* m = moduleByName(tok.substr(0, bang));
        if (!m) { err = "no module '" + tok.substr(0, bang) + "' in the target"; return false; }
        std::string nm = tok.substr(bang + 1);
        uint32_t rva = 0; std::string e;
        int r = host.resolve ? host.resolve(m->name, m->path, nm, rva, e) : 0;
        if (r == 1) { addr = m->base + rva; return true; }
        if (r < 0) { err = e; return false; }
        for (auto& x : exports(*m)) if (x.name == nm) { addr = x.address; return true; }
        err = "'" + nm + "' is not a known name or export of " + m->name; return false;
    }
    size_t plus = tok.find("+0x");
    if (plus != std::string::npos) {
        Module* m = moduleByName(tok.substr(0, plus));
        uint64_t off = 0;
        if (m && HexTok(tok.substr(plus + 1), off)) { addr = m->base + off; return true; }
    }
    // a bare name: the main module first, then every other module (found in two: refused)
    Module* mm = mainModule();
    uint32_t rva = 0; std::string e;
    if (mm && host.resolve) {
        int r = host.resolve(mm->name, mm->path, tok, rva, e);
        if (r == 1) { addr = mm->base + rva; return true; }
        if (r < 0) { err = e; return false; }
    }
    std::vector<uint64_t> found; std::string where;
    for (auto& m : modules()) {
        if (&m == mm) continue;
        if (host.resolve) { int r = host.resolve(m.name, m.path, tok, rva, e); if (r == 1) { found.push_back(m.base + rva); where += " " + m.name; continue; } }
        for (auto& x : exports(m)) if (x.name == tok) { found.push_back(x.address); where += " " + m.name; break; }
    }
    if (found.size() == 1) { addr = found[0]; return true; }
    if (found.size() > 1) { err = "the name '" + tok + "' is in several modules (" + where.substr(1) + "): write module!name"; return false; }
    err = "'" + tok + "' is not a known name"; return false;
}

std::string Target::nameAt(uint64_t addr) {
    Module* m = moduleAt(addr); if (!m || !host.nameAt) return "";
    return host.nameAt(m->name, m->path, (uint32_t)(addr - m->base));
}

bool Target::setName(uint64_t addr, const std::string& name, std::string& err) {
    Module* m = moduleAt(addr);
    if (!m || !host.setName) { err = "no module at " + Hex(addr); return false; }
    return host.setName(m->name, m->path, (uint32_t)(addr - m->base), name, err);
}

bool Target::functionStart(uint64_t addr, uint64_t& start, bool cheap) {
    Module* m = moduleAt(addr); uint32_t st = 0, en = 0;
    if (!m || !host.functionAt || !host.functionAt(m->name, m->path, (uint32_t)(addr - m->base), cheap, st, en)) return false;
    start = m->base + st; return true;
}

bool Target::decompile(uint64_t addr, std::string& out, std::string& err) {
    Module* m = moduleAt(addr);
    if (!m || !host.decompile) { err = "no static module at " + Hex(addr); return false; }
    return host.decompile(m->name, m->path, (uint32_t)(addr - m->base), out, err);
}

const Proto& Target::proto(uint64_t fnAddr) {
    auto it = protos_.find(fnAddr); if (it != protos_.end()) return it->second;
    Proto p; std::string dec, err;
    if (decompile(fnAddr, dec, err)) p = ParseProto(SignatureOf(dec));
    return protos_.emplace(fnAddr, std::move(p)).first->second;
}

bool Target::structInfo(const std::string& type, const Module* m, StructInfo& out, std::string& err) {
    if (!m) m = mainModule();
    if (!m || !host.structInfo) { err = "no user types"; return false; }
    std::string key = m->name + "|" + type;
    auto it = structs_.find(key); if (it != structs_.end()) { out = it->second; return out.size != 0; }
    StructInfo si; bool ok = host.structInfo(m->name, m->path, type, si, err);
    structs_[key] = ok ? si : StructInfo();
    if (ok) out = si;
    return ok;
}

} // namespace instr

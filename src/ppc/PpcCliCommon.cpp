#include "PpcCliCommon.h"
#include "../Names.h"

namespace ppc {
namespace cli {

static const char* kValueOpts[] = {"--dll", "--max", "--min", "--depth", "--bytes", "--from", "--to", "--around", "--ctx", "--engine",
                                   "--map", "--addr", "--seeds", "--fuzz", "--count", "--jobs", "--kind", "--src", "--out", "--limit", "--sample", "--top", "--seed", "--words", nullptr};

Args ParseArgs(int argc, char** argv) {
    Args a;
    if (argc > 1) a.cmd = argv[1];
    for (int i = 2; i < argc; i++) {
        std::string t = argv[i];
        bool isOpt = t.size() > 2 && t[0] == '-' && t[1] == '-';
        if (!isOpt) { a.pos.push_back(t); continue; }
        bool val = false;
        for (const char** v = kValueOpts; *v; v++) if (t == *v) val = true;
        if (val && i + 1 < argc) { std::string v = argv[++i]; if (t == "--dll") a.dll = v; else a.opts[t] = v; }
        else a.flags.insert(t);
    }
    return a;
}

std::string HexStr(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%08X", v); return b; }

std::string JsonEscape(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}

bool ParseNum(const std::string& s, uint64_t& v) {
    if (s.empty()) return false;
    char* e = nullptr; v = strtoull(s.c_str(), &e, 0);
    if (e && *e == 0) return true;
    v = strtoull(s.c_str(), &e, 16);
    return e && *e == 0;
}

bool Ctx::open(const std::string& p, std::string& err, const std::string& dispName) {
    path = p;
    A = GetAnalysis(p, err);
    if (!A) return false;
    if (!dispName.empty()) { mod = dispName; }
    else { size_t s = p.find_last_of("/\\"); mod = s == std::string::npos ? p : p.substr(s + 1); }
    std::string m = mod, pp = path; uint64_t b = A->img->base;
    A->nameHook = [m, pp, b](uint32_t rva) { return rmnames::For(m, pp, b).nameOf(rva); };
    return true;
}

std::string Ctx::name(uint32_t rva) const {
    return A->nameOf(rva);
}

std::string Ctx::modOff(uint32_t rva) const { char b[24]; snprintf(b, sizeof b, "+0x%X", rva); return mod + b; }

bool Ctx::resolve(const std::string& tokRaw, uint32_t& rva) const {
    std::string tok = tokRaw;
    size_t plus = tok.find('+');
    if (plus != std::string::npos && plus > 0 && tok.compare(0, 2, "0x") != 0) {   // module+0xRVA (or name+off via the resolver)
        std::string m = tok.substr(0, plus), off = tok.substr(plus + 1);
        uint64_t o;
        if (ParseNum(off, o) && (m == mod || m == mod + ".dll" || mod.find(m) == 0)) { rva = (uint32_t)o; return true; }
    }
    uint64_t v;
    bool hex = tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X');
    if (hex && ParseNum(tok, v)) {
        rva = v >= A->img->base ? (uint32_t)(v - A->img->base) : (uint32_t)v;
        return true;
    }
    uint32_t r;
    if (tok.rfind("sub_", 0) == 0 && ParseNum("0x" + tok.substr(4), v)) { rva = v >= A->img->base ? (uint32_t)(v - A->img->base) : (uint32_t)v; return true; }
    std::string err;
    if (rmnames::Resolve(rmnames::For(mod, path, A->img->base), tok, r, err)) { rva = r; return true; }
    if (ParseNum(tok, v)) { rva = v >= A->img->base ? (uint32_t)(v - A->img->base) : (uint32_t)v; return true; }
    std::cerr << "[ERROR] " << err << "\n";
    return false;
}

}  // namespace cli
}  // namespace ppc

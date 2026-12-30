// hermes/HbcDis.cpp -- instruction text.
#include "hermes/HbcDis.h"
#include "hermes/HbcCfgInt.h"
#include <cstdio>
#include <cstring>
namespace hbc {

std::string EscShort(const std::string& s, size_t max) {
    std::string o = "\""; size_t n = 0;
    for (unsigned char c : s) {
        if (max && n++ >= max) { o += "\"..."; return o; }
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20 || c == 0x7f) { char b[8]; snprintf(b, sizeof b, "\\x%02x", c); o += b; } else o += (char)c;
    }
    return o + "\"";
}

std::string InsnText(const Bundle& b, const Func&, const Insn& in) {
    const OpInfo& oi = in.Info(); if (in.bad) return "<bad opcode " + std::to_string(in.op) + ">";
    std::string o = oi.name; char buf[48];
    for (int i = 0; i < in.NumOps(); ++i) {
        char t = oi.types[i], k = oi.kinds[i]; o += i ? ", " : " ";
        if (t == 'R' || t == 'r') { o += "r" + std::to_string(in.v[i]); }
        else if (t == 'a' || t == 'A') { snprintf(buf, sizeof buf, "->%d", in.Target()); o += buf; }
        else if (t == 'i') o += std::to_string(in.Signed(i));
        else if (t == 'd') { snprintf(buf, sizeof buf, "%.17g", in.dbl); o += buf; }
        else if (k == 'S') o += EscShort(b.Str(in.v[i]));
        else if (k == 'F') { o += "fn" + std::to_string(in.v[i]); }
        else o += std::to_string(in.v[i]);
    }
    return o;
}

std::string InsnComment(const Bundle& b, const Func& f, const Insn& in) {
    const OpInfo& oi = in.Info(); std::string c;
    for (int i = 0; i < in.NumOps(); ++i) {
        if (oi.kinds[i] == 'F' && in.v[i] < b.funcs.size()) { const std::string& n = b.Str(b.funcs[in.v[i]].nameId); c += "fn" + std::to_string(in.v[i]) + (n.empty() ? "" : " '" + n + "'") + " "; }
        if (oi.kinds[i] == 'X') c += "/" + b.Str(in.v[1]) + "/" + b.Str(in.v[2]) + " ";   // pattern and flags (the regexp table holds compiled code)
    }
    std::string n = oi.name;
    if (n.compare(0, 13, "NewArrayWithB") == 0) { std::string t = "["; bool first = true; for (auto& l : b.ArrayLit(in.v[3], in.v[2])) { t += (first ? "" : ", ") + b.LitText(l); first = false; } c += t + "]"; }
    if (n.compare(0, 14, "NewObjectWithB") == 0) { std::string t = "{"; bool first = true; for (auto& kv : b.ObjLit(in.v[3], in.v[4], in.v[2])) { t += (first ? "" : ", ") + b.LitText(kv.first) + ": " + b.LitText(kv.second); first = false; } c += t + "}"; }
    if (n == "SwitchImm") { int32_t mn, def; auto t = SwitchTargets(b, f, in, &mn, &def); c += "cases " + std::to_string(mn) + ".."; for (int32_t x : t) c += " ->" + std::to_string(x); c += " default ->" + std::to_string(def); }
    if (!c.empty() && c.back() == ' ') c.pop_back();
    return c;
}

std::string FuncDesc(const Bundle& b, const Index* ix, uint32_t id) {
    if (id >= b.funcs.size()) return "fn" + std::to_string(id);
    std::string n = b.Str(b.funcs[id].nameId), s = "fn" + std::to_string(id) + (n.empty() ? "" : " '" + n + "'");
    if (ix && id < ix->modOf.size() && ix->modOf[id] >= 0) s += " [module #" + std::to_string(ix->mods[ix->modOf[id]].id) + "]";
    return s;
}

bool ResolveFn(const Bundle& b, const std::string& tok, uint32_t& id, std::string& err) {
    std::string t = tok; if (t.compare(0, 2, "fn") == 0 && t.size() > 2 && isdigit((unsigned char)t[2])) t = t.substr(2);
    char* end = nullptr; unsigned long v = strtoul(t.c_str(), &end, 0);
    if (!t.empty() && end && !*end) { if (v >= b.funcs.size()) { err = "function id out of range (0.." + std::to_string(b.funcs.size() - 1) + ")"; return false; } id = (uint32_t)v; return true; }
    std::vector<uint32_t> hit; for (const Func& f : b.funcs) if (b.Str(f.nameId) == tok) hit.push_back(f.id);
    if (hit.size() == 1) { id = hit[0]; return true; }
    if (hit.empty()) { err = "no function named '" + tok + "' (try: hermes <bundle> funcs --match " + tok + ")"; return false; }
    err = "'" + tok + "' names " + std::to_string(hit.size()) + " functions (ids"; for (size_t i = 0; i < hit.size() && i < 12; ++i) err += " " + std::to_string(hit[i]); err += hit.size() > 12 ? " ...)" : ")"; return false;
}

} // namespace hbc

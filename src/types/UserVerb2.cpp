// types/UserVerb2.cpp — set-arg / set-ret / set-global / set-local / set-tls-block / applied.
#include "types/UserVerb.h"
#include <cstdio>

namespace types {

static std::string Hex(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%X", v); return b; }

// One applied type. kind: arg (which = a1..), ret, global (fn = the global), local (which = vN), tls (fn = index cell)
bool ApplyOne(const Inputs& in, UserStore& s, const std::string& kind, const std::string& fn, const std::string& which0,
              const std::string& type, std::string& err) {
    std::string which = which0;
    UTy ty;
    if (!s.t.parseType(type, ty, err)) return false;
    std::string t = s.t.spell(ty);
    uint32_t rva = 0;
    if (kind == "global" || kind == "tls") {
        if (!ParseGlobal(in, fn, rva)) { err = "can't resolve global '" + fn + "'"; return false; }
        if (kind == "tls") {
            if (!ty.isPtr() || ty.sid < 0 || ty.ptr != 1) { err = "the TLS block type must be a pointer to a user struct (\"struct s_tls *\")"; return false; }
            s.a.tlsIndex = rva; s.a.tlsType = t; return true;
        }
        if (ty.sid >= 0 && !ty.isPtr() && !s.t.structs[ty.sid].defined) { err = "struct " + ty.base + " is only forward-declared"; return false; }
        s.a.globals[rva] = t; return true;
    }
    if (!in.resolve || !in.resolve(fn, rva)) { err = "can't resolve function '" + fn + "'"; return false; }
    if (ty.isStructVal()) { err = "a struct by value; apply a pointer (\"" + t + " *\")"; return false; }
    // a variable the user renamed (`localname`): func prints that name, so it is the one people type -- back to its key
    if (kind == "arg" || kind == "local")
        for (auto& [k, nm] : s.a.localNames) if (k.first == rva && nm == which) { which = k.second; break; }
    if (kind == "arg") {
        int idx = 0; if (!ParseArgIndex(which, idx)) { err = "bad argument '" + which + "' (a1, a2, ... or 1, 2, ...)"; return false; }
        s.a.args[{ rva, idx }] = t;
        { auto pr = s.a.protos.find(rva); if (pr != s.a.protos.end() && idx < (int)pr->second.ptext.size()) { pr->second.ptext[idx].clear(); if (idx < (int)pr->second.pctext.size()) pr->second.pctext[idx].clear(); } }   // the typed one wins over the imported spelling
        return true;
    }
    if (kind == "ret") { s.a.rets[rva] = t; { auto pr = s.a.protos.find(rva); if (pr != s.a.protos.end()) { pr->second.ret.clear(); pr->second.retC.clear(); } } return true; }
    if (kind == "local") {
        if (which.size() < 2 || which[0] != 'v' || which.find_first_not_of("0123456789", 1) != std::string::npos) { err = "bad local '" + which + "' (v1, v2, ... as func prints them)"; return false; }
        s.a.locals[{ rva, which }] = t; return true;
    }
    err = "unknown kind " + kind; return false;
}

std::string AppliedText(const Inputs& in, const UserStore& s) {
    std::string o; char b[512];
    auto fnm = [&](uint32_t r) { std::string n = in.fnName ? in.fnName(r) : ""; return n.empty() ? "sub_" + Hex(r).substr(2) : n; };
    snprintf(b, sizeof b, "// types %s applied (build %s): %zu arg(s), %zu return(s), %zu global(s), %zu local(s), %zu prototype(s), tls %s\n", in.module.c_str(),
             in.sha256.substr(0, 16).c_str(), s.a.args.size(), s.a.rets.size(), s.a.globals.size(), s.a.locals.size(), s.a.protos.size(), s.a.tlsIndex ? "yes" : "no");
    o += b;
    for (auto& [k, t] : s.a.args) { snprintf(b, sizeof b, "arg     %-8s %-40s a%-3d %s\n", Hex(k.first).c_str(), fnm(k.first).c_str(), k.second + 1, t.c_str()); o += b; }
    for (auto& [k, t] : s.a.rets) { snprintf(b, sizeof b, "ret     %-8s %-40s      %s\n", Hex(k).c_str(), fnm(k).c_str(), t.c_str()); o += b; }
    for (auto& [k, p] : s.a.protos) {   // the declared signature as the database spells it (names, const, void, calling convention)
        std::string sg = (p.ret.empty() ? "?" : p.ret) + " " + (p.cc.empty() ? "" : p.cc + " ") + fnm(k) + "(";
        for (size_t i = 0; i < p.ptext.size(); ++i) sg += (i ? ", " : "") + (p.ptext[i].empty() ? "?" : p.ptext[i]) + (i < p.pname.size() && !p.pname[i].empty() ? " " + p.pname[i] : "");
        sg += p.variadic ? ", ...)" : ")";
        snprintf(b, sizeof b, "proto   %-8s %s\n", Hex(k).c_str(), sg.c_str()); o += b; }
    for (auto& [k, t] : s.a.locals) { snprintf(b, sizeof b, "local   %-8s %-40s %-4s %s\n", Hex(k.first).c_str(), fnm(k.first).c_str(), k.second.c_str(), t.c_str()); o += b; }
    for (auto& [k, t] : s.a.globals) {
        std::string n = in.dataName ? in.dataName(k) : "";
        snprintf(b, sizeof b, "global  %-8s %-40s      %s\n", Hex(k).c_str(), n.c_str(), t.c_str()); o += b; }
    if (s.a.tlsIndex) { snprintf(b, sizeof b, "tls     %-8s %-40s      %s\n", Hex(s.a.tlsIndex).c_str(), "(index cell; gs:[0x58][index])", s.a.tlsType.c_str()); o += b; }
    return o;
}

// unset <fn> [aN|ret|vN|all] | unset global <g> | unset tls | unset all
bool UnsetUser(const Inputs& in, UserStore& s, const std::vector<std::string>& pos, std::string& err) {
    size_t before = s.a.size();
    if (pos[0] == "all") s.a = UApplied{};
    else if (pos[0] == "tls") { s.a.tlsIndex = 0; s.a.tlsType.clear(); }
    else if (pos[0] == "global") {
        uint32_t g = 0;
        if (pos.size() < 2 || !ParseGlobal(in, pos[1], g)) { err = "unset global <rva|name>"; return false; }
        s.a.globals.erase(g);
    } else {
        uint32_t rva = 0;
        if (!in.resolve || !in.resolve(pos[0], rva)) { err = "can't resolve function '" + pos[0] + "'"; return false; }
        std::string w = pos.size() > 1 ? pos[1] : "all";
        int idx = 0;
        if (w == "all") {
            for (auto it = s.a.args.begin(); it != s.a.args.end();) it = it->first.first == rva ? s.a.args.erase(it) : std::next(it);
            for (auto it = s.a.locals.begin(); it != s.a.locals.end();) it = it->first.first == rva ? s.a.locals.erase(it) : std::next(it);
            s.a.rets.erase(rva); s.a.protos.erase(rva);
        } else if (w == "ret") s.a.rets.erase(rva);
        else if (w[0] == 'v') s.a.locals.erase({ rva, w });
        else if (ParseArgIndex(w, idx)) s.a.args.erase({ rva, idx });
        else { err = "unset <fn> <aN|ret|vN|all>"; return false; }
    }
    if (s.a.size() == before) { err = "nothing applied matches"; return false; }
    return true;
}

} // namespace types

// types/UserStore.cpp — user types on disk, per build: <dir>/<sha16>.types.json + .applied.json.
#include <unistd.h>   // getpid: two processes may write at once
#include "types/User.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"
#include <cstdio>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace types {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static std::string Hex(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%X", v); return b; }
static uint32_t Rva(const Value& v) { return v.isNum() ? (uint32_t)v.num() : (uint32_t)strtoul(v.str().c_str(), nullptr, 16); }

std::string UserAppliedJson(const UApplied& a) {
    Object r; r["format"] = "reverseme-userapplied-1";
    Array args, rets, globs, locs;
    for (auto& [k, t] : a.args) { Object o; o["fn"] = Hex(k.first); o["arg"] = "a" + std::to_string(k.second + 1); o["type"] = t; args.push_back(o); }
    for (auto& [k, t] : a.rets) { Object o; o["fn"] = Hex(k); o["type"] = t; rets.push_back(o); }
    for (auto& [k, t] : a.globals) { Object o; o["rva"] = Hex(k); o["type"] = t; globs.push_back(o); }
    for (auto& [k, t] : a.locals) { Object o; o["fn"] = Hex(k.first); o["var"] = k.second; o["type"] = t; locs.push_back(o); }
    Array lnames;
    for (auto& [k, n] : a.localNames) { Object o; o["fn"] = Hex(k.first); o["var"] = k.second; o["name"] = n; lnames.push_back(o); }
    r["args"] = args; r["rets"] = rets; r["globals"] = globs; r["locals"] = locs; r["localnames"] = lnames;
    if (!a.protos.empty()) {
        Array ps;
        for (auto& [k, p] : a.protos) {
            Object o; o["fn"] = Hex(k);
            if (!p.name.empty()) o["name"] = p.name;
            if (!p.cc.empty()) o["cc"] = p.cc;
            if (!p.ret.empty()) { o["ret"] = p.ret; o["retc"] = p.retC; }
            if (p.variadic) o["variadic"] = true;
            if (p.noret) o["noret"] = true;
            Array pa;
            for (size_t i = 0; i < p.ptext.size(); ++i) {
                Object q; q["name"] = i < p.pname.size() ? p.pname[i] : std::string(); q["type"] = p.ptext[i];
                q["ctype"] = i < p.pctext.size() ? p.pctext[i] : std::string(); pa.push_back(q);
            }
            o["params"] = pa; ps.push_back(o);
        }
        r["protos"] = ps;
    }
    if (a.tlsIndex) { Object o; o["index"] = Hex(a.tlsIndex); o["type"] = a.tlsType; r["tls"] = o; }
    return rmjson::Dump(Value(r)) + "\n";
}

bool ParseUserAppliedJson(const std::string& text, UApplied& a, std::string& err) {
    Value r;
    if (!rmjson::Parse(text, r, err)) return false;
    for (auto& o : r["args"].a) {
        std::string s = o["arg"].str(); int i = s.size() > 1 && s[0] == 'a' ? atoi(s.c_str() + 1) - 1 : (int)o["arg"].num();
        a.args[{ Rva(o["fn"]), i }] = o["type"].str();
    }
    for (auto& o : r["rets"].a) a.rets[Rva(o["fn"])] = o["type"].str();
    for (auto& o : r["globals"].a) a.globals[Rva(o["rva"])] = o["type"].str();
    for (auto& o : r["locals"].a) a.locals[{ Rva(o["fn"]), o["var"].str() }] = o["type"].str();
    for (auto& o : r["localnames"].a) a.localNames[{ Rva(o["fn"]), o["var"].str() }] = o["name"].str();
    for (auto& o : r["protos"].a) {
        UProto p; p.name = o["name"].str(); p.cc = o["cc"].str(); p.ret = o["ret"].str(); p.retC = o["retc"].str();
        p.variadic = o["variadic"].boolean(); p.noret = o["noret"].boolean();
        for (auto& q : o["params"].a) { p.pname.push_back(q["name"].str()); p.ptext.push_back(q["type"].str()); p.pctext.push_back(q["ctype"].str()); }
        a.protos[Rva(o["fn"])] = p;
    }
    if (r["tls"].isObj()) { a.tlsIndex = Rva(r["tls"]["index"]); a.tlsType = r["tls"]["type"].str(); }
    return true;
}

static bool ReadAll(const std::string& p, std::string& out) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return true;
}
static bool WriteAll(const std::string& dir, const std::string& p, const std::string& text, std::string& err) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::string tmp = p + "." + std::to_string((long)::getpid()) + ".tmp";
    { std::ofstream f(tmp, std::ios::binary); f << text; if (!f) { err = "can't write " + tmp; return false; } }
    (std::filesystem::rename)(tmp, p, ec);   // replaces an existing file on Linux and Windows
    if (ec) { err = "can't replace " + p + ": " + ec.message(); return false; }
    return true;
}
static std::string Stamp(const UserStore& s) { return "{\"module\":" + rmjson::Dump(Value(s.module)) + ",\"sha256\":\"" + s.sha256 + "\","; }

bool SaveUserTypes(const std::string& dir, const UserStore& s, std::string& err) {
    std::string j = UserTypesJson(s.t);
    return WriteAll(dir, dir + "/" + s.sha256.substr(0, 16) + ".types.json", Stamp(s) + j.substr(1), err);
}
bool SaveUserApplied(const std::string& dir, const UserStore& s, std::string& err) {
    std::string j = UserAppliedJson(s.a);
    return WriteAll(dir, dir + "/" + s.sha256.substr(0, 16) + ".applied.json", Stamp(s) + j.substr(1), err);
}

// Missing files are an empty set (true); a file of another build is refused.
bool LoadUserStore(const std::string& dir, const std::string& sha, UserStore& out, std::string& err) {
    out = UserStore{}; out.sha256 = sha;
    if (sha.size() < 16) { err = "no sha256 for the binary"; return false; }
    std::string text; std::vector<std::string> diags;
    for (int pass = 0; pass < 2; ++pass) {
        std::string p = dir + "/" + sha.substr(0, 16) + (pass ? ".applied.json" : ".types.json");
        if (!ReadAll(p, text)) continue;
        Value r; if (!rmjson::Parse(text, r, err)) { err = p + ": " + err; return false; }
        if (r["sha256"].str() != sha) { err = p + " belongs to build " + r["sha256"].str() + ", not " + sha; return false; }
        out.module = r["module"].str();
        if (pass == 0 && !ParseUserTypesJson(text, out.t, diags, err)) { err = p + ": " + err; return false; }
        if (pass == 1 && !ParseUserAppliedJson(text, out.a, err)) { err = p + ": " + err; return false; }
    }
    return true;
}

} // namespace types

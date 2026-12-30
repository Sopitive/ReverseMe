// import/DocParse.cpp -- rm-import-v1 JSON -> Doc (names, functions, header). Types etc.: DocParse2.cpp.
#include "import/DocParse.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"

namespace rmimport {

using rmjson::Value;

// a number, or a "0x.." / decimal / "-0x.." string
int64_t I64(const Value& v, int64_t d) {
    if (v.isNum()) return (int64_t)v.num();
    if (!v.isStr() || v.s.empty()) return d;
    const char* p = v.s.c_str(); bool neg = *p == '-'; if (neg) ++p;
    unsigned long long x = strtoull(p, nullptr, 0);
    return neg ? -(int64_t)x : (int64_t)x;
}
uint64_t U64(const Value& v, uint64_t d) {
    if (v.isNum()) return v.num() < 0 ? (uint64_t)(int64_t)v.num() : (uint64_t)v.num();
    if (!v.isStr() || v.s.empty()) return d;
    if (v.s[0] == '-') return (uint64_t)-(int64_t)strtoull(v.s.c_str() + 1, nullptr, 0);
    return strtoull(v.s.c_str(), nullptr, 0);
}
uint32_t Rva32(const Value& v) { return (uint32_t)U64(v, 0); }

static void ParseLoc(const Value& v, Loc& l) {
    if (!v.isObj()) return;
    l.kind = v["kind"].str(); l.reg = v["reg"].str();
    if (v.has("offset")) { l.off = I64(v["offset"], 0); l.hasOff = true; }
}

static void ParseParams(const Value& a, std::vector<Param>& out) {
    for (auto& p : a.a) { Param q; q.name = p["name"].str(); q.type = p["type"].str(); ParseLoc(p["location"], q.loc); out.push_back(q); }
}

static void ParseFunc(const Value& f, FuncRec& r) {
    r.start = Rva32(f["start"]); r.end = Rva32(f["end"]);
    r.hasName = f.has("name"); r.name = f["name"].str(); r.userName = f["user_name"].boolean();
    r.cc = f["cc"].str(); r.prototype = f["prototype"].str(); r.ret = f["ret"].str();
    r.hasProto = f.has("prototype") || f.has("ret") || f.has("params");
    r.userProto = f["user_proto"].boolean(); r.variadic = f["variadic"].boolean(); r.noreturn = f["noreturn"].boolean();
    r.usercall = f["usercall"].boolean(); r.library = f["library"].boolean(); r.thunk = f["thunk"].boolean();
    r.comment = f["comment"].str();
    ParseParams(f["params"], r.params);
    for (auto& l : f["locals"].a) {
        Local x; x.name = l["name"].str(); x.type = l["type"].str(); x.comment = l["comment"].str(); x.source = l["source"].str();
        ParseLoc(l["location"], x.loc); r.locals.push_back(x);
    }
    for (auto& l : f["frame"].a) {
        FrameVar x; x.name = l["name"].str(); x.type = l["type"].str(); x.comment = l["comment"].str();
        x.off = I64(l["offset"], 0); x.frameOff = I64(l["frame_offset"], 0); x.size = I64(l["size"], 0); r.frame.push_back(x);
    }
}

bool ParseDoc(const std::string& text, Doc& d, std::string& err) {
    Value r;
    if (!rmjson::Parse(text, r, err)) return false;
    if (!r.isObj()) { err = "not an rm-import-v1 document (expected a JSON object)"; return false; }
    d.format = r["format"].str();
    if (d.format != "rm-import-v1") { err = "format is '" + d.format + "', expected rm-import-v1 (see `reverseme docs import`)"; return false; }
    d.tool = r["tool"].str(); d.toolVersion = r["tool_version"].str(); d.module = r["module"].str();
    d.database = r["database"].str(); d.inputFile = r["input_file"].str();
    d.sha = r["input_sha256"].str(); d.md5 = r["input_md5"].str();
    for (auto& c : d.sha) c = (char)tolower((unsigned char)c);
    if (r.has("image_base")) { d.imageBase = U64(r["image_base"], 0); d.haveBase = true; }
    for (auto& p : r["parts"].a) d.parts.insert(p.str());
    for (auto& n : r["notes"].a) d.notes.push_back(n.str());
    for (auto& n : r["names"].a) {
        NameRec x; x.rva = Rva32(n["rva"]); x.name = n["name"].str(); x.kind = n["kind"].str();
        x.user = !n.has("user") || n["user"].boolean(); x.library = n["library"].boolean();
        d.names.push_back(std::move(x));
    }
    d.funcs.reserve(r["functions"].size());
    for (auto& f : r["functions"].a) { FuncRec x; ParseFunc(f, x); d.funcs.push_back(std::move(x)); }
    return ParseDocRest(r, d, err);
}

} // namespace rmimport

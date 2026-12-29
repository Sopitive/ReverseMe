// import/DocParse2.cpp -- rm-import-v1 JSON -> Doc: types, globals, comments, bookmarks, segments.
#include "import/DocParse.h"

namespace rmimport {

using rmjson::Value;

static void Dims(const Value& v, std::vector<uint32_t>& out) { for (auto& x : v.a) out.push_back((uint32_t)I64(x, 0)); }

static void ParseStruct(const Value& s, StructRec& r) {
    r.name = s["name"].str(); r.comment = s["comment"].str(); r.isUnion = s["union"].boolean(); r.size = I64(s["size"], 0);
    for (auto& m : s["members"].a) {
        Member x; x.name = m["name"].str(); x.type = m["type"].str(); x.comment = m["comment"].str();
        x.off = I64(m["offset"], 0); x.size = I64(m["size"], 0); Dims(m["dims"], x.dims);
        x.baseclass = m["baseclass"].boolean();
        if (m["bitfield"].isObj()) { x.bitfield = true; x.bitOff = (int)I64(m["bitfield"]["bit_offset"], 0); x.bitSize = (int)I64(m["bitfield"]["bit_size"], 0); }
        r.members.push_back(std::move(x));
    }
}

bool ParseDocRest(const Value& r, Doc& d, std::string& err) {
    const Value& t = r["types"];
    for (auto& s : t["structs"].a) { StructRec x; ParseStruct(s, x); if (!x.name.empty()) d.structs.push_back(std::move(x)); }
    for (auto& s : t["typedefs"].a) {
        TypedefRec x; x.name = s["name"].str(); x.type = s["type"].str(); x.comment = s["comment"].str();
        x.funcptr = s["funcptr"].boolean(); x.size = I64(s["size"], 0); if (!x.name.empty()) d.typedefs.push_back(std::move(x));
    }
    for (auto& s : t["enums"].a) {
        EnumRec x; x.name = s["name"].str(); x.comment = s["comment"].str(); x.width = I64(s["width"], 4); x.bitfield = s["bitfield"].boolean();
        for (auto& v : s["members"].a) { EnumVal e; e.name = v["name"].str(); e.value = U64(v["value"], 0); x.values.push_back(e); }
        if (!x.name.empty()) d.enums.push_back(std::move(x));
    }
    for (auto& s : t["funcptrs"].a) {
        FuncPtrRec x; x.name = s["name"].str(); x.type = s["type"].str(); x.ret = s["ret"].str();
        for (auto& p : s["params"].a) { Param q; q.name = p["name"].str(); q.type = p["type"].str(); x.params.push_back(q); }
        if (!x.name.empty()) d.funcptrs.push_back(std::move(x));
    }
    for (auto& s : t["forward"].a) d.forward.push_back(s.isStr() ? s.str() : s["name"].str());
    for (auto& g : r["globals"].a) {
        GlobalRec x; x.rva = Rva32(g["rva"]); x.name = g["name"].str(); x.type = g["type"].str(); x.size = I64(g["size"], 0); Dims(g["dims"], x.dims);
        d.globals.push_back(std::move(x));
    }
    d.comments.reserve(r["comments"].size());
    for (auto& c : r["comments"].a) {
        CommentRec x; x.rva = Rva32(c["rva"]); x.text = c["text"].str(); x.kind = c["kind"].str(); x.fn = Rva32(c["function"]);
        if (x.kind.empty()) x.kind = "regular";
        d.comments.push_back(std::move(x));
    }
    for (auto& b : r["bookmarks"].a) {
        BookmarkRec x; x.rva = Rva32(b["rva"]); x.description = b["description"].str(); x.category = b["category"].str();
        d.bookmarks.push_back(std::move(x));
    }
    for (auto& s : r["segments"].a) {
        SegmentRec x; x.name = s["name"].str(); x.cls = s["class"].str(); x.perm = s["perm"].str(); x.start = Rva32(s["start"]); x.end = Rva32(s["end"]);
        d.segments.push_back(std::move(x));
    }
    (void)err; return true;
}

} // namespace rmimport

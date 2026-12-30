// import/TypeStruct.cpp -- one database struct / union -> its user-types JSON object.
#include "import/TypeInt.h"
#include <algorithm>

namespace rmimport {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static std::string Hex(int64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

static Value Field(const std::string& name, int64_t off, const std::string& type, const std::vector<uint32_t>& dims) {
    Object f; f["name"] = name; f["off"] = (long long)off; f["type"] = type;
    if (!dims.empty()) { Array a; for (auto x : dims) a.push_back((long long)x); f["dims"] = a; }
    return f;
}

Value StructJson(const StructRec& s, const std::string& cname, Mapper& mp, const std::set<int>& bad, const std::set<std::string>& defined,
                 TypeReport* rep) {
    Array fields; std::set<std::string> used;
    auto uniq = [&](std::string n, int64_t off) {
        if (n.empty()) n = "field_" + Hex(off);
        std::string c = CName(n); if (c != n) n = c;
        std::string u = n; for (int k = 2; used.count(u); ++k) u = n + "_" + std::to_string(k);
        used.insert(u); return u;
    };
    auto note = [&](const char* r, const std::string& what) { if (rep) rep->why(r, s.name + "." + what); };
    std::map<int64_t, std::vector<size_t>> units;      // bitfield storage unit -> member indexes
    std::map<int64_t, int64_t> unitSize;
    std::vector<size_t> order(s.members.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return s.members[a].off < s.members[b].off; });
    for (size_t i : order) {
        const Member& m = s.members[i];
        if (m.bitfield) {
            int64_t sz = m.size > 0 && m.size <= 8 ? m.size : 4;
            int64_t u = m.off - (m.off % sz);
            units[u].push_back(i); unitSize[u] = std::max(unitSize[u], sz); continue;
        }
        Mapped t = mp.map(m.type);
        std::vector<uint32_t> dims = m.dims.empty() ? t.dims : m.dims;
        uint32_t cnt = 1; for (auto d : dims) cnt *= d ? d : 1;
        bool zeroDim = false; for (auto d : dims) zeroDim |= d == 0;
        bool ok = t.ok && !t.isVoid && !bad.count((int)i) && !zeroDim;
        if (ok && t.structRef && t.ptr == 0 && !defined.count(t.structName)) { ok = false; }
        if (ok) { fields.push_back(Field(uniq(m.name, m.off), m.off, t.spelling, dims)); continue; }
        if (!t.ok) note("member type not mappable (kept as bytes)", m.name + " : " + m.type + " (" + t.why + ")");
        else if (zeroDim) note("flexible / zero-length array (dropped)", m.name + " : " + m.type);
        else note("member type unavailable, recursive or of another size (kept as bytes)", m.name + " : " + m.type);
        if (zeroDim || m.size <= 0) continue;
        fields.push_back(Field(uniq(m.name, m.off), m.off, "uint8_t", { (uint32_t)m.size }));
    }
    for (auto& [u, idx] : units) {
        std::string bits; for (size_t i : idx) { const Member& m = s.members[i]; bits += (bits.empty() ? "" : ", ") + m.name + ":" + std::to_string(m.bitSize); }
        int64_t sz = unitSize[u];
        const char* ty = sz == 1 ? "uint8_t" : sz == 2 ? "uint16_t" : sz == 8 ? "uint64_t" : "uint32_t";
        if (rep) { rep->why("bitfield members kept as a storage integer", s.name + " +0x" + Hex(u) + " {" + bits + "}"); rep->reasons["bitfield members kept as a storage integer"] += idx.size() - 1; }
        fields.push_back(Field(uniq("_bits_" + Hex(u), u), u, ty, {}));
    }
    std::stable_sort(fields.begin(), fields.end(), [](const Value& a, const Value& b) { return a["off"].num() < b["off"].num(); });
    Object o; o["name"] = cname; o["union"] = s.isUnion; o["size"] = (long long)s.size; o["defined"] = true; o["fields"] = fields;
    if (s.name != cname) o["orig"] = s.name;   // readable output keeps the database's spelling (`Outer::Inner`)
    return o;
}

} // namespace rmimport

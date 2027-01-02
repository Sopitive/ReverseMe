// il2cpp/Il2cpp.cpp -- reads global-metadata.dat (formats 24 to 31, 35, 38, 39 and 104 to 108) and finds its tables in
// the program. Record layouts as described by Cpp2IL (MIT, https://github.com/SamboyCoding/Cpp2IL).
#include "Il2cpp.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace il2cpp {

namespace fs = std::filesystem;

static bool ReadFile(const std::string& p, std::vector<uint8_t>& b) {
    std::ifstream f(fs::path(p), std::ios::binary); if (!f) return false;
    b.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); return true;
}

bool Image::load(const std::string& path, std::string& err) {
    if (!ReadFile(path, b)) { err = "cannot read " + path; return false; }
    auto R = [&](uint64_t o, int n) { return o + n <= b.size() ? rd(&b[o], n) : 0; };
    if (b.size() > 4 && !memcmp(b.data(), "\x7f" "ELF", 4)) { err = path + " is an Android / Linux library: only Windows builds (GameAssembly.dll) are read so far"; return false; }
    uint64_t pe = R(0x3c, 4); if (R(0, 2) != 0x5a4d || R(pe, 4) != 0x4550) { err = path + " is not a Windows program"; return false; }
    machine = (uint16_t)R(pe + 4, 2); int n = (int)R(pe + 6, 2); uint64_t opt = pe + 24; P = R(opt, 2) == 0x20b ? 8 : 4;
    base = P == 8 ? R(opt + 24, 8) : R(opt + 28, 4);
    for (uint64_t s = opt + R(pe + 20, 2); n-- > 0 && s + 40 <= b.size(); s += 40) {
        Section x; x.va = base + R(s + 12, 4); x.size = std::max(R(s + 8, 4), R(s + 16, 4)); x.raw = R(s + 20, 4); x.rawSize = R(s + 8, 4) ? std::min(R(s + 16, 4), R(s + 8, 4)) : R(s + 16, 4);
        if (x.raw >= b.size()) x.rawSize = 0; else x.rawSize = std::min<uint64_t>(x.rawSize, b.size() - x.raw);
        uint32_t c = (uint32_t)R(s + 36, 4); x.exec = c & 0x20000000; x.write = c & 0x80000000; secs.push_back(x);
    }
    return true;
}
const Section* Image::sec(uint64_t va) const { for (auto& s : secs) if (va >= s.va && va - s.va < s.size) return &s; return nullptr; }
const uint8_t* Image::at(uint64_t va, uint64_t n) const {
    auto s = sec(va); if (!s) return nullptr; uint64_t o = va - s->va; return o < s->rawSize && n <= s->rawSize - o ? &b[s->raw + o] : nullptr;
}
std::string Image::str(uint64_t va, size_t max) const { std::string s; for (const uint8_t* p; s.size() < max && (p = at(va + s.size(), 1)) && *p;) s += (char)*p; return s; }

// ---- the metadata file

namespace {
enum Part { TextRecs, TextData, Strings, Methods, FieldValues, Constants, Params, Fields, GenericParams, Generics, Interfaces, Classes, Images, UsagePairs, FieldRefs,
            ClassSpecs, MethodSpecs, BothSpecs, GenericFns, GenericFnsAdj, Other, NPart };
enum Index { iType, iClass, iGeneric, iParam, iInterface, iEvent, iProperty, iNested, iMethod, iGenericParam, iField, iConstant, NIndex };   // variable-width from format 38 on
struct Range { uint64_t off = 0, size = 0, count = 0; };
struct Cursor {
    const std::vector<uint8_t>& b; uint64_t p; const int* w; bool ok = true;
    uint64_t get(int n) { if (p > b.size() || b.size() - p < (uint64_t)n) { ok = false; return 0; } uint64_t v = Image::rd(&b[p], n); p += n; return v; }
    uint32_t u32() { return (uint32_t)get(4); } int32_t i32() { return (int32_t)get(4); } uint16_t u16() { return (uint16_t)get(2); }
    int32_t idx(Index i) { int n = w[i]; uint64_t v = get(n); return n < 4 && v == (1ull << (8 * n)) - 1 ? -1 : (int32_t)v; }
};
const char* Editors(int v) {
    switch (v) { case 24: return "2017.1 to 2020.1"; case 27: return "2020.2 to 2021.1"; case 29: return "2021.2 to 2022.3"; case 31: return "2021.3.40, 2022.3.33 and later, 6000.0";
                 case 35: case 38: case 39: return "6000.3"; case 104: case 105: case 106: return "6000.5"; case 107: return "6000.5 or 6000.6"; case 108: return "6000.6"; default: return ""; }
}
}

struct Loader {
    Program& p; std::string& err; std::vector<uint8_t>& m; Range part[NPart]; int w[NIndex]; int V = 0; bool oldTokens = false, attrIndex = false; int maxIndex = -1;
    Loader(Program& q, std::string& e) : p(q), err(e), m(q.m) { for (int& x : w) x = 4; }
    bool fail(const std::string& s) { err = s; return false; }

    bool header() {
        Cursor c{ m, 0, w }; if (m.size() < 16 || c.u32() != 0xFAB11BAFu) {
            size_t zero = 0; for (size_t i = 0; i < m.size() && i < 65536; ++i) zero += !m[i];
            return fail(p.metadataPath + " does not start like IL2CPP metadata" + (m.size() > 65536 && zero < 1024 ? ": the game keeps it encrypted, so it cannot be read here" : " (encrypted, or another kind of file)")); }
        V = p.version = c.i32(); p.unity = Editors(V);
        static const int known[] = { 24, 27, 29, 31, 35, 38, 39, 104, 105, 106, 107, 108 };
        if (std::find(std::begin(known), std::end(known), V) == std::end(known)) return fail("metadata format " + std::to_string(V) + " is not supported (24 to 39 and 104 to 108 are: Unity 2017.1 and later)");
        const uint64_t first = Image::rd(&m[8], 4); const int es = V >= 38 ? 12 : 8;
        oldTokens = V == 24 && first == 8 + 33 * 8;                       // up to 2018.4: the program has one table of all methods
        std::vector<Part> l = { TextRecs, TextData, Strings, Other, Other, Methods, Other, FieldValues, Constants, Other, Params, Fields, GenericParams, Other, Generics, Other, Interfaces, Other, Other, Classes };
        if (V >= 104) l.push_back(Other);
        if (oldTokens) l.push_back(Other);
        l.insert(l.end(), { Images, Other }); if (V < 27) l.insert(l.end(), { Other, UsagePairs });
        l.insert(l.end(), { FieldRefs, Other, Other, Other, Other, Other, Other }); if (V >= 27) l.push_back(Other);
        l.push_back(Other); if (V >= 108) l.insert(l.end(), { ClassSpecs, MethodSpecs, BothSpecs, GenericFns, GenericFnsAdj, Other, Other, Other, Other });
        // interface offsets sit right before the classes; their record is a type index and an int, which gives the width of a type index
        if (first != 8 + l.size() * es) return fail("the metadata header is not the one of format " + std::to_string(V) + ": changed by the game, or damaged");
        Range offsets; std::vector<Range> all;
        for (size_t i = 0; i < l.size(); ++i) {
            Range r; r.off = c.u32(); r.size = c.u32(); if (es == 12) r.count = c.u32();
            if (r.off > m.size() || r.size > m.size() - r.off) return fail("the metadata header points outside the file: changed by the game, or damaged");
            if (l[i] != Other) part[l[i]] = r; all.push_back(r);
        }
        offsets = all[18];
        if (V >= 38) {
            auto wd = [](uint64_t n) { return n <= 0xff ? 1 : n <= 0xffff ? 2 : 4; };
            if (offsets.count) w[iType] = (int)(offsets.size / offsets.count) - 4;
            if (w[iType] != 1 && w[iType] != 2 && w[iType] != 4) return fail("cannot tell how wide the metadata's type numbers are");
            w[iClass] = wd(part[Classes].count); w[iGeneric] = wd(part[Generics].count);
            if (V >= 39) w[iParam] = wd(part[Params].count);
            if (V >= 104) { w[iInterface] = wd(offsets.count); w[iEvent] = wd(all[3].count); w[iProperty] = wd(all[4].count); w[iNested] = wd(all[15].count); }
            if (V >= 105) w[iMethod] = wd(part[Methods].count);
            if (V >= 106) { w[iGenericParam] = wd(part[GenericParams].count); w[iField] = wd(part[Fields].count); w[iConstant] = wd(part[Constants].count); }
        }
        return true;
    }

    std::string name(int32_t o) const {
        const Range& s = part[Strings]; if (o < 0 || (uint64_t)o >= s.size) return ""; const char* a = (const char*)&m[s.off + o]; return std::string(a, strnlen(a, s.size - o));
    }
    // every record of a part, in order
    template <class F> bool each(Part k, const char* what, F f) {
        const Range& r = part[k]; Cursor c{ m, r.off, w }; const uint64_t end = r.off + r.size; uint64_t n = 0;
        while (c.p < end) { uint64_t at = c.p; f(c); if (!c.ok || c.p > end || c.p == at) return fail(std::string("the metadata's list of ") + what + " does not fit its format: changed by the game, or damaged"); ++n; }
        if (r.count && n != r.count) return fail(std::string("the metadata's list of ") + what + " has another length than its header says"); return true;
    }

    bool images() {
        for (int size : { 40, 32 }) {
            if (V >= 38) size = 0;
            if (size && (part[Images].size % size || (size == 32 && V != 24))) continue;
            p.modules.clear(); uint64_t sum = 0; bool ok = each(Images, "assemblies", [&](Cursor& c) {
                Module x; x.name = name(c.i32()); c.i32(); x.firstClass = c.idx(iClass); x.classes = c.i32(); c.idx(iClass); c.u32(); c.idx(iMethod); c.u32(); if (size != 32) { c.u32(); c.u32(); }
                if (V >= 108) { c.u32(); c.u32(); c.u32(); c.idx(iClass); c.u32(); }
                if ((uint64_t)(uint32_t)x.firstClass == sum) sum += (uint32_t)x.classes; else sum = ~0ull >> 1; p.modules.push_back(x); });
            const uint64_t have = p.classes.size();
            if (ok && sum == have) return true; if (!size) break;
        }
        return fail("the metadata's list of assemblies does not add up: changed by the game, or damaged");
    }

    bool metadata() {
        if (!header()) return false;
        auto klass = [&](Cursor& c, Class_& k) {
            k.name = name(c.i32()); k.ns = name(c.i32()); if (attrIndex) c.u32(); k.type = c.idx(iType); if (V < 27) c.u32();
            k.outer = c.idx(iType); k.parent = c.idx(iType); if (V < 35) k.element = c.i32(); if (oldTokens) { c.u32(); c.u32(); }
            k.generic = c.idx(iGeneric); k.flags = c.u32(); k.fields = c.idx(iField); k.methods = c.idx(iMethod); c.idx(iEvent); c.idx(iProperty); c.idx(iNested); c.idx(iInterface); c.i32(); c.idx(iInterface);
            k.nmethods = c.u16(); c.u16(); k.nfields = c.u16(); c.u16(); c.u16(); c.u16(); c.u16(); c.u16(); k.bits = c.u32(); c.u32();
        };
        for (int pass = 0; ; ++pass) {                                   // 2017.1 to 2018.2 have one more field, under the same format number
            attrIndex = pass; p.classes.clear(); err.clear();
            bool ok = each(Classes, "classes", [&](Cursor& c) { Class_ k; klass(c, k); p.classes.push_back(std::move(k)); }) && !p.classes.empty() && images();
            if (ok) { uint64_t nm = 0; for (auto& k : p.classes) nm += k.nmethods; for (size_t i = 0; ok && i < p.classes.size(); i += 1 + p.classes.size() / 64) ok = !p.classes[i].name.empty() && p.classes[i].nmethods <= part[Methods].size / 8; if (nm > part[Methods].size / 8) ok = false; }
            if (ok) break; if (pass || !oldTokens) return err.empty() ? fail("the metadata's list of classes does not fit its format: changed by the game, or damaged") : false;
        }
        if (!each(Methods, "methods", [&](Cursor& c) {
            Method x; x.name = name(c.i32()); x.cls = c.idx(iClass); x.ret = c.idx(iType); if (V >= 31) c.u32(); x.params = c.idx(iParam); if (attrIndex) c.u32(); x.generic = c.idx(iGeneric);
            if (oldTokens) { x.index = c.i32(); maxIndex = std::max(maxIndex, x.index); c.u32(); c.u32(); c.u32(); c.u32(); }
            x.token = c.u32(); x.flags = c.u16(); c.u16(); x.slot = c.u16(); x.nparams = c.u16(); p.methods.push_back(std::move(x)); })) return false;
        if (!each(Fields, "fields", [&](Cursor& c) { Field f; f.name = name(c.i32()); f.type = c.idx(iType); if (attrIndex) c.u32(); c.u32(); p.fields.push_back(std::move(f)); })) return false;
        if (!each(Params, "parameters", [&](Cursor& c) { Param f; f.name = name(c.i32()); c.u32(); if (attrIndex) c.u32(); f.type = c.idx(iType); p.params.push_back(std::move(f)); })) return false;
        if (!each(FieldValues, "constants", [&](Cursor& c) { int32_t f = c.idx(iField), t = c.idx(iType), d = c.idx(iConstant); if (f >= 0 && (size_t)f < p.fields.size()) { p.fields[f].valueType = t; p.fields[f].value = d; } })) return false;
        if (!each(Generics, "generic declarations", [&](Cursor& c) { Generic g; g.owner = c.i32(); if (V >= 106) { g.count = c.u16(); g.method = c.get(1); } else { g.count = c.i32(); g.method = c.i32() != 0; } g.start = c.idx(iGenericParam); p.generics.push_back(g); })) return false;
        if (!each(GenericParams, "generic parameters", [&](Cursor& c) { c.idx(iGeneric); p.genericParams.push_back(name(c.i32())); c.u32(); c.u32(); })) return false;
        if (!each(FieldRefs, "field references", [&](Cursor& c) { int32_t t = c.idx(iType); p.fieldRefs.push_back({ t, c.idx(iField) }); })) return false;
        // every range a class, method or declaration names is used as it is from here on
        auto range = [](int32_t at, int64_t n, size_t have) { return !n || (at >= 0 && n > 0 && (uint64_t)at + (uint64_t)n <= have); };
        bool good = true;
        for (auto& k : p.classes) good = good && range(k.fields, k.nfields, p.fields.size()) && range(k.methods, k.nmethods, p.methods.size());
        for (auto& x : p.methods) good = good && x.cls >= 0 && (size_t)x.cls < p.classes.size();
        for (auto& g : p.generics) good = good && range(g.start, g.count, p.genericParams.size());
        if (!good) return fail("a class or method in the metadata points outside its lists: changed by the game, or damaged");
        std::vector<std::pair<uint32_t, uint32_t>> tx;
        if (!each(TextRecs, "texts", [&](Cursor& c) { uint32_t n = V < 35 ? c.u32() : 0; tx.push_back({ c.u32(), n }); })) return false;
        for (size_t i = 0; i < tx.size(); ++i) {
            uint64_t o = tx[i].first, n = V < 35 ? tx[i].second : i + 1 < tx.size() ? tx[i + 1].first - o : 0; if (V >= 35 && i + 1 == tx.size()) break;   // the last one only ends the one before
            p.texts.push_back(o <= part[TextData].size && n <= part[TextData].size - o ? std::string((const char*)&m[part[TextData].off + o], n) : std::string()); }
        p.constants = part[Constants].off; p.constantsSize = part[Constants].size;
        return true;
    }

    // ---- the program's side
    uint64_t P() const { return p.img.P; }
    uint64_t W(uint64_t va) const { return p.img.word(va); }
    // every aligned word pair (a small number, an address) in the data
    template <class F> void pairs(uint64_t lo, uint64_t hi, F f) {
        for (auto& s : p.img.secs) { if (s.exec || s.rawSize < 2 * P()) continue; const uint8_t* q = &p.img.b[s.raw];
            for (uint64_t o = 0; o + 2 * P() <= s.rawSize; o += P()) { uint64_t n = Image::rd(q + o, (int)P()); if (n < lo || n > hi) continue; if (f(s.va + o, n, Image::rd(q + o + P(), (int)P()))) return; } }
    }

    bool code() {
        std::unordered_map<std::string, size_t> byName; for (size_t i = 0; i < p.modules.size(); ++i) byName[p.modules[i].name] = i;
        uint64_t best = 0;
        if (!oldTokens) {
            pairs(1, p.modules.size() + 8, [&](uint64_t va, uint64_t n, uint64_t list) {
                if (n <= best) return false; uint64_t mod = W(list), nm = mod ? W(mod) : 0; if (!nm || !byName.count(p.img.str(nm))) return false;
                for (uint64_t i = 1; i < n; ++i) { mod = W(list + i * P()); if (!mod || !(nm = W(mod)) || p.img.str(nm).empty()) return false; }
                best = n; p.codeModules = va; return false; });
            if (!best) return fail("no table of assemblies in the program that fits this metadata: another game's or build's metadata, or a protected program");
            uint64_t list = W(p.codeModules + P());
            for (uint64_t i = 0; i < best; ++i) { uint64_t mod = W(list + i * P()); auto f = byName.find(p.img.str(W(mod))); if (f != byName.end()) { p.modules[f->second].npointers = W(mod + P()) & 0xffffffff; p.modules[f->second].pointers = W(mod + 2 * P()); } }
        } else {
            pairs(maxIndex + 1, maxIndex + 1, [&](uint64_t va, uint64_t n, uint64_t list) { for (uint64_t i = 0; i < n; i += 1 + n / 200) if (!p.img.code(W(list + i * P()))) return false; p.codeModules = va; return true; });
            if (!p.codeModules) return fail("no table of methods in the program that fits this metadata: another game's or build's metadata, or a protected program");
        }
        const uint64_t all = oldTokens ? W(p.codeModules + P()) : 0;
        for (auto& mo : p.modules) for (int32_t c = mo.firstClass; c < mo.firstClass + mo.classes; ++c) {
            auto& k = p.classes[c]; k.image = (int32_t)(&mo - p.modules.data());
            for (int32_t i = k.methods; k.nmethods && i >= 0 && i < k.methods + k.nmethods && (size_t)i < p.methods.size(); ++i) {
                auto& x = p.methods[i]; uint64_t t = x.token & 0xffffff; uint64_t v = oldTokens ? (x.index >= 0 ? W(all + x.index * P()) : 0) : t && t <= mo.npointers ? W(mo.pointers + (t - 1) * P()) : 0; x.va = p.img.code(v) ? v : 0; } }
        return true;
    }

    bool registration() {
        const uint64_t n = p.classes.size(); const int before = V >= 108 ? 6 : 10; uint64_t at = 0;
        pairs(n, n, [&](uint64_t va, uint64_t, uint64_t a) {
            if (W(va + 2 * P()) != n) return false; uint64_t b = W(va + 3 * P());
            for (uint64_t i = 0; i < n; i += 1 + n / 200) { uint64_t x = W(a + i * P()); if ((x && !p.img.sec(x)) || !p.img.at(W(b + i * P()), 16)) return false; }
            uint64_t r = va - before * P(); if (!p.img.at(W(W(r + (before - (V >= 108 ? 1 : 3)) * P())), P() + 4)) return false;
            at = r; return true; });
        if (!at) return fail("no table of types in the program that fits this metadata: another game's or build's metadata, or a protected program");
        p.metadataRegistration = at; const int ty = V >= 108 ? 4 : 6; uint64_t nt = W(at + ty * P()), tl = W(at + (ty + 1) * P());
        if (nt < n / 2 || nt > 50000000 || !p.img.at(tl, nt * P())) return fail("the program's table of types is damaged");
        p.types.resize(nt); for (uint64_t i = 0; i < nt; ++i) p.types[i] = W(tl + i * P());
        p.newTypeBits = V >= 29; if (V == 27) for (uint64_t t : p.types) { uint32_t b = p.img.u32(t + P()); if (((b >> 16) & 0xff) == ValueType && b >> 31) { p.newTypeBits = true; break; } }
        const uint64_t off = W(at + (before + 1) * P()), sz = W(at + (before + 3) * P());
        for (size_t c = 0; c < p.classes.size(); ++c) {
            auto& k = p.classes[c]; uint64_t s = W(sz + c * P()), o = W(off + c * P()); k.size = p.img.u32(s); k.statics = p.img.u32(s + 8);
            for (int i = 0; o && k.fields >= 0 && i < k.nfields && (size_t)(k.fields + i) < p.fields.size(); ++i) p.fields[k.fields + i].offset = (int32_t)p.img.u32(o + 4 * i); }
        return true;
    }

    // generic methods for given types: (method, class arguments, method arguments) with its own address
    void generics() {
        const uint64_t r = p.metadataRegistration, ni = W(r + 2 * P()), il = W(r + 3 * P()); auto inst = [&](int64_t i) { return i >= 0 && (uint64_t)i < ni ? W(il + i * P()) : 0; };
        struct Fn { int32_t spec, fn; }; std::vector<Fn> fns; auto spec = [&](int64_t meth, int64_t c, int64_t a) { Instance x; x.method = meth >= 0 && (uint64_t)meth < p.methods.size() ? (int32_t)meth : -1; x.cls = inst(c); x.args = inst(a); p.specs.push_back(x); };
        if (V < 108) {
            const uint64_t ns = W(r + 8 * P()), sl = W(r + 9 * P()), nf = W(r + 4 * P()), fl = W(r + 5 * P()); if (ns > p.img.b.size() || nf > p.img.b.size() || !p.img.at(sl, ns * 12) || !p.img.at(fl, nf * 12)) return;
            for (uint64_t i = 0; i < ns; ++i) spec((int32_t)p.img.u32(sl + i * 12), (int32_t)p.img.u32(sl + i * 12 + 4), (int32_t)p.img.u32(sl + i * 12 + 8));
            for (int st : { 16, 12 }) {                                   // 2019.4.21 and later have a fourth number
                fns.clear(); bool ok = p.img.at(fl, nf * st) != nullptr;
                for (uint64_t i = 0; ok && i < nf; ++i) { uint32_t a = p.img.u32(fl + i * st), b = p.img.u32(fl + i * st + 4); if (a >= ns || (int32_t)b < -1 || b + 1 > 20000000) ok = false; fns.push_back({ (int32_t)a, (int32_t)b }); }
                if (ok) break; }
        } else {
            auto width = [](const Range& x) { return x.count ? (int)(x.size / x.count) : 0; }; const Range &c1 = part[ClassSpecs], &c2 = part[MethodSpecs], &c3 = part[BothSpecs]; const int wm = w[iMethod];
            int wi = c1.count ? width(c1) - wm : c2.count ? width(c2) - wm : (width(c3) - wm) / 2; if (wi != 1 && wi != 2 && wi != 4) return;
            auto g = [](Cursor& c, int n) -> int64_t { uint64_t v = c.get(n); return n < 4 && v == (1ull << (8 * n)) - 1 ? -1 : (int32_t)v; };
            { Cursor c{ m, c1.off, w }; for (uint64_t i = 0; i < c1.count && c.ok; ++i) { auto a = c.idx(iMethod); spec(a, g(c, wi), -1); } }
            { Cursor c{ m, c2.off, w }; for (uint64_t i = 0; i < c2.count && c.ok; ++i) { auto a = c.idx(iMethod); spec(a, -1, g(c, wi)); } }
            { Cursor c{ m, c3.off, w }; for (uint64_t i = 0; i < c3.count && c.ok; ++i) { auto a = c.idx(iMethod); auto b = g(c, wi); spec(a, b, g(c, wi)); } }
            const int ws = p.specs.size() <= 0xff ? 1 : p.specs.size() <= 0xffff ? 2 : 4;
            // spec, function, invoker [, adjustor]: the function's width is the one that keeps every number in range
            const Range &f1 = part[GenericFns], &f2 = part[GenericFnsAdj];
            for (int wf : { 2, 4, 1 }) { fns.clear(); bool ok = true;
                for (auto* f : { &f1, &f2 }) { int all = width(*f); for (uint64_t i = 0; ok && i < f->count; ++i) { Cursor c{ m, f->off + i * all, w }; int64_t a = g(c, ws), b = g(c, wf); ok = c.ok && a >= 0 && (size_t)a < p.specs.size() && b >= -1 && b < 20000000 && ws + wf < all; fns.push_back({ (int32_t)a, (int32_t)b }); } }
                int64_t mx = -1; std::vector<bool> seen; if (ok) { for (auto& f : fns) mx = std::max<int64_t>(mx, f.fn); ok = mx < (int64_t)fns.size() * 2 + 16; }
                if (ok && pointers(mx + 1)) break; if (!ok) fns.clear(); }
        }
        int64_t mx = -1; for (auto& f : fns) mx = std::max<int64_t>(mx, f.fn); uint64_t list = pointers(mx + 1); if (!list) return;
        for (auto& f : fns) { if (f.fn < 0 || (size_t)f.spec >= p.specs.size()) continue; Instance x = p.specs[f.spec]; x.va = W(list + f.fn * P()); if (x.method >= 0 && p.img.code(x.va)) p.instances.push_back(x); }
    }
    // the list of n generic methods' addresses, in the same record as the table of assemblies / methods
    uint64_t pointers(int64_t n) const {
        if (n <= 0) return 0;
        for (int i = -24; i <= 24; ++i) { uint64_t a = p.codeModules + i * (int64_t)P(); if ((W(a) & 0xffffffff) != (uint64_t)n) continue; uint64_t l = W(a + P()); bool ok = p.img.at(l, n * P()) != nullptr; int hits = 0, looked = 0;
            for (int64_t k = 0; ok && k < n; k += 1 + n / 200) { uint64_t f = W(l + k * P()); if (f && !p.img.code(f)) ok = false; ++looked; hits += f != 0; }
            if (ok && hits * 2 > looked) return l; }
        return 0;
    }

    void slots() {
        auto valid = [&](int k, uint32_t i) { switch (k) { case SlotClass: case SlotType: return i < p.types.size(); case SlotMethod: return i < p.methods.size(); case SlotField: case SlotFieldData: return i < p.fieldRefs.size(); case SlotText: return i < p.texts.size(); case SlotInstance: return i < p.specs.size(); } return false; };
        if (V < 27) {                                                    // a table: which global, what it holds
            const uint64_t r = p.metadataRegistration, n = W(r + 14 * P()), l = W(r + 15 * P()); std::unordered_map<uint32_t, uint32_t> to; Cursor c{ m, part[UsagePairs].off, w };
            for (uint64_t i = 0; i + 8 <= part[UsagePairs].size; i += 8) { uint32_t d = c.u32(), s = c.u32(); if (d < n) to[d] = s; }
            for (auto& [d, s] : to) { Slot x; x.va = W(l + d * P()); x.kind = (SlotKind)(s >> 29); x.index = s & 0x1fffffff; if (valid(x.kind, x.index) && p.img.sec(x.va)) p.slots.push_back(x); }
        } else {                                                          // the global itself holds the number until the first use: kind << 29 | index << 1 | 1
            // the plain "type" kind went away in 6000.6, which moved the others down by one
            size_t best = 0; for (int shift = V >= 106 ? 1 : 0; shift >= 0; --shift) { std::vector<Slot> found;
                for (auto& s : p.img.secs) { if (!s.write || s.exec) continue; std::vector<Slot> run; auto flush = [&] { if (run.size() >= 3) found.insert(found.end(), run.begin(), run.end()); run.clear(); };
                    for (uint64_t o = 0; o + P() <= s.rawSize; o += P()) { uint64_t v = Image::rd(&p.img.b[s.raw + o], (int)P()); int k = (int)(v >> 29); if (v >> 32 || !(v & 1)) { flush(); continue; } if (shift && k > 1) ++k; Slot x{ s.va + o, (SlotKind)k, (uint32_t)(v & 0x1fffffff) >> 1 }; if (valid(k, x.index)) run.push_back(x); else flush(); }
                    flush(); }
                if (found.size() > best) { best = found.size(); p.slots = found; } }
        }
        std::sort(p.slots.begin(), p.slots.end(), [](auto& a, auto& b) { return a.va < b.va; });
    }

    // What the compiled C# calls all the time, told by how it is called (64-bit x86):
    //   lea rcx, [global] / call X, or mov ecx, [number] / call X / mov byte [flag], 1   loads what a method needs, on its first run
    //   je  -> call X / int3     a null check that failed
    //   jae -> call X / int3     an index past the end
    //   cmp dword [class + n], 0                                                          has the static constructor run?
    void helpers() {
        if (P() != 8 || p.img.machine != 0x8664) return; std::vector<uint64_t> at; for (auto& s : p.slots) at.push_back(s.va); auto i32 = [](const uint8_t* q) { return (int32_t)Image::rd(q, 4); };
        std::unordered_map<uint64_t, size_t> load, method; std::map<uint32_t, size_t> ready; std::unordered_map<uint64_t, std::pair<size_t, size_t>> fail; std::unordered_map<uint64_t, size_t> total;
        for (auto& s : p.img.secs) { if (!s.exec || s.rawSize < 32) continue; const uint8_t* b = &p.img.b[s.raw]; const uint64_t n = s.rawSize - 24;
            for (uint64_t i = 0; i < n; ++i) { const uint8_t* q = b + i;
                if (q[0] == 0x48 && q[1] == 0x8d && q[2] == 0x0d && q[7] == 0xe8) { if (std::binary_search(at.begin(), at.end(), s.va + i + 7 + i32(q + 3))) ++load[s.va + i + 12 + i32(q + 8)]; }
                else if (q[0] == 0x8b && q[1] == 0x0d && q[6] == 0xe8 && q[11] == 0xc6 && q[12] == 5 && q[17] == 1) ++method[s.va + i + 11 + i32(q + 7)];
                else if (q[0] == 0x83 && (q[1] & 0xf8) == 0xb8 && !q[6] && !q[4] && !q[5]) ++ready[(uint32_t)i32(q + 2)];
                uint64_t t = 0; int k = 0; if (q[0] >= 0x72 && q[0] <= 0x77) { t = i + 2 + (int8_t)q[1]; k = q[0] & 15; } else if (q[0] == 0x0f && q[1] >= 0x82 && q[1] <= 0x87) { t = i + 6 + i32(q + 2); k = q[1] & 15; }
                if (k && t < n && b[t] == 0xe8 && b[t + 5] == 0xcc) { uint64_t f = s.va + t + 5 + i32(b + t + 1); ++total[f]; if (k == 4) ++fail[f].first; if (k == 3 || k == 6) ++fail[f].second; }
            } }
        auto top = [&](auto& m, const char* name) { uint64_t f = 0; size_t c = 7; for (auto& [a, k] : m) if (k > c && p.img.code(a)) { c = k; f = a; } if (f) p.helpers.push_back({ f, name }); };
        top(load, "il2cpp_codegen_initialize_runtime_metadata"); top(method, "il2cpp_codegen_initialize_method");
        std::unordered_map<uint64_t, size_t> null, index; for (auto& [f, c] : fail) { if (c.first * 10 > total[f] * 9) null[f] = c.first; if (c.second * 10 > total[f] * 9) index[f] = c.second; } top(null, "il2cpp_codegen_raise_null_reference_exception"); top(index, "il2cpp_codegen_raise_index_out_of_range_exception");
        size_t all = 0, best = 0; for (auto& [o, k] : ready) { all += k; if (k > best) { best = k; p.readyAt = o; } } if (best < 8 || best * 10 < all * 8 || p.readyAt < 0x80 || p.readyAt > 0x200) p.readyAt = 0;
        // cmp byte [flag], 0: a method tests its own flag before anything else, but inlined copies of a method have a flag as well, so a flag is
        // named only when it comes first in exactly one function
        std::vector<std::pair<uint64_t, int32_t>> fn; for (size_t m = 0; m < p.methods.size(); ++m) if (p.methods[m].va) fn.push_back({ p.methods[m].va, (int32_t)m }); for (auto& x : p.instances) fn.push_back({ x.va, x.method }); std::stable_sort(fn.begin(), fn.end(), [](auto& a, auto& b) { return a.first < b.first; });
        std::map<uint64_t, std::pair<size_t, int32_t>> own;               // flag -> functions that test it first, the method of one (-1: not one method's, or too far in)
        for (auto& s : p.img.secs) { if (!s.exec || s.rawSize < 32) continue; const uint8_t* b = &p.img.b[s.raw]; auto f = std::lower_bound(fn.begin(), fn.end(), s.va, [](auto& a, uint64_t v) { return a.first < v; });
            while (f != fn.end() && f->first < s.va + s.rawSize) { auto next = f; bool one = true; for (; next != fn.end() && next->first == f->first; ++next) one &= next->second == f->second;
                const uint64_t from = f->first - s.va, to = std::min(next == fn.end() ? s.rawSize : next->first - s.va, s.rawSize - 8);
                for (uint64_t i = from; i < to; ++i) if (b[i] == 0x80 && b[i + 1] == 0x3d && !b[i + 6]) { uint64_t g = s.va + i + 7 + i32(b + i + 2); auto x = p.img.sec(g); if (!x || !x->write) continue; auto& o = own[g]; ++o.first; o.second = one && i - from <= 0x40 ? f->second : -1; break; }
                f = next; } }
        for (auto& [g, o] : own) if (o.first == 1 && o.second >= 0) p.flags.push_back({ g, o.second });
    }

    // Where the runtime's record of a class keeps the static fields and the virtual methods: it differs between Unity
    // versions, and the code tells. 64-bit x86 only.
    //   mov r, [class global] / mov x, [r + statics]
    //   call [r + v] near mov rdx, [r + v + 8]: slot (v - vtable) / 16. Slots 0, 2, 3 are Equals, GetHashCode, ToString
    void record() {
        if (P() != 8 || p.img.machine != 0x8664) return; std::map<uint32_t, size_t> st, vt; std::vector<uint64_t> cls; for (auto& s : p.slots) if (s.kind == SlotClass) cls.push_back(s.va);
        for (auto& s : p.img.secs) { if (!s.exec || s.rawSize < 32) continue; const uint8_t* b = &p.img.b[s.raw];
            for (uint64_t i = 0; i + 32 < s.rawSize; ++i) {
                if ((b[i] & 0xfb) == 0x48 && b[i + 1] == 0x8b && (b[i + 2] & 0xc7) == 5) {
                    int r = (b[i + 2] >> 3 & 7) | (b[i] & 4) << 1; const uint8_t* q = b + i + 7; if ((q[0] & 0xfa) == 0x48 && (q[0] & 1) == r >> 3 && q[1] == 0x8b && (q[2] & 0xc7) == (0x80 | (r & 7)) && (r & 7) != 4 && std::binary_search(cls.begin(), cls.end(), s.va + i + 7 + (int32_t)Image::rd(b + i + 3, 4))) ++st[(uint32_t)Image::rd(q + 3, 4)]; }
                if (b[i] == 0xff && (b[i + 1] & 0xf8) == 0x90 && (b[i + 1] & 7) != 4) {        // call [r + disp32]
                    uint32_t v = (uint32_t)Image::rd(b + i + 2, 4); if (v < 0x80 || v > 0x4000 || v & 7) continue; const uint8_t lo = b[i + 1] & 7;
                    for (int k = 7; k <= 24 && (uint64_t)k <= i; ++k) { const uint8_t* q = b + i - k; if ((q[0] & 0xfb) == 0x48 && q[1] == 0x8b && (q[2] & 0xc7) == (0x80 | lo) && (uint32_t)Image::rd(q + 3, 4) == v + 8) { ++vt[v]; break; } } }
            } }
        size_t all = 0, top = 0; for (auto& [o, n] : st) { all += n; if (n > top) { top = n; p.staticsAt = o; } } if (top < 8 || top * 2 < all || p.staticsAt > 0x200 || p.staticsAt & 7) p.staticsAt = 0;
        all = 0; for (auto& [o, n] : vt) all += n;
        for (auto& [o, n] : vt) { if (!vt.count(o + 0x20) || !vt.count(o + 0x30) || vt.count(o + 0x10)) continue; size_t fit = 0; for (auto& [x, k] : vt) if (x >= o && (x - o) % 16 == 0) fit += k; if (fit * 20 >= all * 19) p.vtableAt = o; break; }
        if (!p.vtableAt && V == 31) { size_t fit = 0; for (auto& [x, k] : vt) if (x >= 0x138 && x % 16 == 8) fit += k; if (fit * 20 >= all * 19) p.vtableAt = 0x138; }   // built for small size: such calls go through a helper
    }
};

std::string FindMetadata(const std::string& program) {
    std::error_code ec; fs::path d = fs::path(program).parent_path(); if (d.empty()) d = "."; const fs::path tail = fs::path("il2cpp_data") / "Metadata" / "global-metadata.dat";
    for (auto& q : { d / "global-metadata.dat", d / tail, d / "Data" / tail }) if (fs::is_regular_file(q, ec)) return q.string();
    for (fs::directory_iterator it(d, ec), e; !ec && it != e; it.increment(ec)) { std::string n = it->path().filename().string(); if (n.size() > 5 && n.compare(n.size() - 5, 5, "_Data") == 0 && fs::is_regular_file(it->path() / tail, ec)) return (it->path() / tail).string(); }
    return "";
}

bool Program::load(const std::string& program, const std::string& metadata, std::string& err) {
    if (!img.load(program, err)) return false;
    metadataPath = metadata.empty() ? FindMetadata(program) : metadata;
    if (metadataPath.empty()) { err = "no global-metadata.dat next to " + program + " (a game has it in <Name>_Data/il2cpp_data/Metadata; give its path after the program)"; return false; }
    if (!ReadFile(metadataPath, m)) { err = "cannot read " + metadataPath; return false; }
    Loader l(*this, err); if (!l.metadata() || !l.code() || !l.registration()) return false;
    for (size_t i = 0; i < classes.size(); ++i) if (classes[i].type >= 0) byToken[classes[i].type] = (int32_t)i;
    l.generics(); l.slots(); l.record(); l.helpers(); layout = l.oldTokens ? "one method table" : "a method table per assembly"; return true;
}

} // namespace il2cpp

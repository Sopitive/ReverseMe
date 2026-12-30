// types/Db.cpp — Db lookups and C text (types.h, prototypes).
#include "types/Db.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace types {

std::unique_ptr<Db> Db::Load(const Inputs& in, std::string& err, int jobs) {
    ExtractOptions eo; eo.jobs = jobs;
    if (getenv("REVERSEME_TYPES_ANY_BUILD_FACTS")) eo.anyBuild = true;   // facts of another build of the tool (IR unchanged)
    FactSet fs;
    if (!LoadOrExtract(in.pePath, in.cacheDir, eo, fs, err)) return nullptr;
    return Build(in, fs, err);
}

const Type* Db::typeByName(const std::string& n) const { auto it = byName_.find(n); return it == byName_.end() ? nullptr : &types_[it->second]; }
const Signature* Db::signature(uint32_t rva) const { auto it = sigIdx_.find(rva); return it == sigIdx_.end() ? nullptr : &sigs_[it->second]; }
const GlobalVar* Db::global(uint32_t rva) const { auto it = globIdx_.find(rva); return it == globIdx_.end() ? nullptr : &globals_[it->second]; }

const Field* Db::fieldAt(int typeId, int32_t off) const {
    const Type* T = type(typeId); if (!T) return nullptr;
    // fields are sorted by offset: binary search, then walk back over the few that can cover `off`
    auto it = std::upper_bound(T->fields.begin(), T->fields.end(), off, [](int32_t o, const Field& f) { return o < f.off; });
    const Field* best = nullptr; int steps = 0;
    while (it != T->fields.begin() && steps++ < 256) {
        const Field& f = *--it;
        uint32_t ext = f.size * std::max<uint32_t>(1, f.count);
        if (off < f.off + (int64_t)ext && (!best || ext < best->size * std::max<uint32_t>(1, best->count))) best = &f;
        if (f.off < off - 0x10000) break;
    }
    return best;
}

int Db::paramPointee(uint32_t fn, int idx, int32_t* delta) const {
    const Signature* s = signature(fn);
    if (!s || idx < 0 || idx >= (int)s->params.size() || s->params[idx].kind != K_PTR) return -1;
    if (delta) *delta = s->params[idx].delta;
    return s->params[idx].pointee;
}

std::string Db::cName(int id) const { const Type* T = type(id); return T ? T->name : "void"; }

static const char* IntName(uint32_t size) {
    switch (size) { case 1: return "_BYTE"; case 2: return "_WORD"; case 4: return "_DWORD"; default: return "_QWORD"; }
}

static std::string ScalarPtr(uint8_t kind, uint8_t size) {
    if (kind & K_PTR) return "void **";
    if ((kind & K_FLOAT) && !(kind & K_INT)) return size == 8 ? "double *" : size == 4 ? "float *" : "void *";
    switch (size) { case 1: return "char *"; case 2: return "__int16 *"; case 4: return "int *"; case 8: return "__int64 *"; default: return "void *"; }
}

std::string Db::cType(const ValType& v) const {
    if (v.kind == K_PTR) return v.pointee >= 0 ? cName(v.pointee) + " *" : ScalarPtr(v.tKind, v.tSize);
    if (v.kind == K_FLOAT) return v.size == 4 ? "float" : "double";
    if (v.kind == 0) return "void";
    switch (v.size) { case 1: return "char"; case 2: return "__int16"; case 4: return "int"; default: return "__int64"; }
}

std::string Db::fieldName(const Field& f) const {
    char nb[32]; snprintf(nb, sizeof nb, "field_%X", (unsigned)f.off);
    return f.name.empty() ? nb : f.name;
}

std::string Db::fieldCType(const Field& f) const {
    if ((f.kind & K_PTR) && f.size == 8) return f.pointee >= 0 ? cName(f.pointee) + " *" : ScalarPtr(f.ptKind, f.ptSize);
    if ((f.kind & K_FLOAT) && !(f.kind & K_PTR) && (f.size == 4 || f.size == 8)) return f.size == 4 ? "float" : "double";
    if (f.size == 1 || f.size == 2 || f.size == 4 || f.size == 8) return IntName(f.size);
    return "";
}

std::string Db::cFieldDecl(const Field& f) const {
    char nb[32]; snprintf(nb, sizeof nb, "field_%X", (unsigned)f.off);
    std::string name = f.name.empty() ? nb : f.name, t;
    if ((f.kind & K_PTR) && f.size == 8) t = f.pointee >= 0 ? cName(f.pointee) + " *" : ScalarPtr(f.ptKind, f.ptSize);
    else if ((f.kind & K_FLOAT) && !(f.kind & K_PTR) && (f.size == 4 || f.size == 8)) t = f.size == 4 ? "float" : "double";
    else if (f.size == 1 || f.size == 2 || f.size == 4 || f.size == 8) t = IntName(f.size);
    else { char b[24]; snprintf(b, sizeof b, "[%u]", f.size * std::max<uint32_t>(1, f.count)); return "_BYTE " + name + b; }
    if (f.count > 1) { char b[24]; snprintf(b, sizeof b, "[%u]", f.count); return t + " " + name + b; }
    return t + " " + name;
}

} // namespace types

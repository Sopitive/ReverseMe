#pragma once
// instr/CliHook.h — `instrument` / `trace` glue. Included INTO Cli.cpp after GlobalExplain.h (it uses
// nbridge::Target, rmnames, dcbridge, UseUserTypes and the user-types store). It fills instr::StaticHost
// with the CLI's own static analysis, keyed by the FILE a live process mapped (not by module name:
// nothing here consults or writes dllpaths.txt), then hands over to instr::RunInstrument / RunTrace.
#include "instr/Instr.h"
#include "types/User.h"

#include <map>
#include <memory>

namespace instrcli {

struct Mod {
    std::shared_ptr<nbridge::Target> t;
    bool tried = false;
    types::UserStore us; bool usTried = false, usOk = false;
};
static std::map<std::string, Mod>& Mods() { static std::map<std::string, Mod> m; return m; }

static Mod* Get(const std::string& module, const std::string& path) {
    Mod& m = Mods()[path];
    if (m.tried) return m.t ? &m : nullptr;
    m.tried = true;
    auto t = std::make_shared<nbridge::Target>();
    t->g.moduleName = module; t->g.path = WidenUtf8(path);
    if (!ReadPeImageBase(t->g.path, t->g.base) || !LoadPeImage(t->g.path, t->g.img, t->g.secs)) return nullptr;
    if (!nbridge::FinishOpen(*t, false)) return nullptr;
    m.t = t; return &m;
}

static instr::TypeRef ToRef(const types::UserTypes& u, const types::UTy& y) {
    instr::TypeRef r; r.spelled = u.spell(y); r.ptr = y.ptr + (y.fnptr ? 1 : 0);
    r.base = y.sid >= 0 ? u.structs[y.sid].name : y.base;
    r.size = y.bsize; r.isFloat = y.bfloat; r.isSigned = y.bsigned; r.isStruct = y.sid >= 0;
    return r;
}

// the members of a user struct (anonymous aggregates flattened with adjusted offsets)
static void Flatten(const types::UserTypes& u, const types::UStruct& s, uint32_t off, std::vector<instr::Field>& out, int depth) {
    for (auto& m : s.m) {
        if (m.anon >= 0 && m.name.empty()) { if (depth < 4) Flatten(u, u.structs[m.anon], off + m.off, out, depth + 1); continue; }
        instr::Field f; f.name = m.name; f.off = off + m.off; f.elemSize = m.elemSize; f.dims = m.dims; f.ty = ToRef(u, m.ty);
        out.push_back(std::move(f));
    }
}

static std::string Bare(std::string t) {
    for (const char* kw : { "struct ", "union ", "const " }) { size_t p; while ((p = t.find(kw)) != std::string::npos) t.erase(p, strlen(kw)); }
    while (!t.empty() && (t.back() == '*' || t.back() == ' ')) t.pop_back();
    while (!t.empty() && t.front() == ' ') t.erase(t.begin());
    return t;
}

static instr::StaticHost MakeHost() {
    instr::StaticHost h;
    h.nameAt = [](const std::string& m, const std::string& p, uint32_t rva) -> std::string {
        Mod* x = Get(m, p); if (!x) return "";
        auto it = x->t->names.find(rva); return it == x->t->names.end() ? std::string() : it->second;
    };
    h.nameBelow = [](const std::string& m, const std::string& p, uint32_t rva, std::string& name, uint32_t& at) {
        Mod* x = Get(m, p); if (!x) return false;
        auto it = x->t->names.upper_bound(rva); if (it == x->t->names.begin()) return false;
        --it; name = it->second; at = it->first; return !name.empty();
    };
    h.resolve = [](const std::string& m, const std::string& p, const std::string& tok, uint32_t& rva, std::string& err) -> int {
        Mod* x = Get(m, p); if (!x) return 0;
        try { return x->t->resolve(tok, rva) ? 1 : 0; }
        catch (const rmnames::AmbiguousName& a) {
            err = "the name '" + a.name + "' is on " + std::to_string(a.rvas.size()) + " addresses in " + m + " -- pass the address of the one you mean:";
            for (uint32_t r : a.rvas) { char b[40]; snprintf(b, sizeof b, " 0x%llX", (unsigned long long)(x->t->g.base + r)); err += b; }
            return -1;
        }
    };
    h.setName = [](const std::string& m, const std::string& p, uint32_t rva, const std::string& name, std::string& err) {
        Mod* x = Get(m, p); if (!x) { err = "cannot open " + m; return false; }
        std::string sha = annot::Sha256File(p); if (sha.empty()) { err = "cannot hash " + p; return false; }
        auto cur = annot::Load(sha); annot::Record r; auto it = cur.find(rva); if (it != cur.end()) r = it->second;
        r.confidence = "high"; r.evidence = "set from an instrument script"; r.rva = rva; r.module = m; r.name = name; r.by = "instrument"; r.ts = annot::NowStamp();
        if (!annot::Append(sha, r, err)) return false;
        x->t->names[rva] = name; return true;
    };
    h.names = [](const std::string& m, const std::string& p) {
        std::vector<std::pair<uint32_t, std::string>> o; Mod* x = Get(m, p);
        if (x) for (auto& kv : x->t->names) o.push_back(kv);
        return o;
    };
    h.functionAt = [](const std::string& m, const std::string& p, uint32_t rva, bool, uint32_t& st, uint32_t& en) {
        Mod* x = Get(m, p); if (!x) return false;
        st = x->t->fnOf(rva); if (!st) return false;
        en = x->t->fnEnd(st); return en > st;
    };
    h.decompile = [](const std::string& m, const std::string& p, uint32_t rva, std::string& out, std::string& err) {
        Mod* x = Get(m, p); if (!x) { err = "cannot open " + m; return false; }
        UseUserTypes(m, x->t->g.path);
        const rmnames::Provider& P = rmnames::For(m, p, x->t->g.base);
        dcbridge::NameFn fn = [&P](uint32_t r) { return P.nameOf(r); };
        return dcbridge::Decompile(p, rva, false, fn, fn, out, err);
    };
    h.structInfo = [](const std::string& m, const std::string& p, const std::string& type, instr::StructInfo& out, std::string& err) {
        Mod* x = Get(m, p); if (!x) { err = "cannot open " + m; return false; }
        if (!x->usTried) {
            x->usTried = true;
            std::string sha = annot::Sha256File(p);
            x->usOk = !sha.empty() && types::LoadUserStore(annot::StoreRoot() + "/usertypes", sha, x->us, err) && !x->us.t.empty();
        }
        if (!x->usOk) { err = "no user types imported for " + m + " (types <module> import)"; return false; }
        int sid = x->us.t.find(Bare(type)); if (sid < 0) { err = "no user type '" + Bare(type) + "'"; return false; }
        const types::UStruct& s = x->us.t.structs[sid];
        out = instr::StructInfo(); out.name = s.name; out.size = s.size; out.isUnion = s.isUnion;
        Flatten(x->us.t, s, 0, out.fields, 0);
        return true;
    };
    return h;
}

static int RunInstrumentVerb(int argc, char** argv) { static instr::StaticHost h = MakeHost(); return instr::RunInstrument(argc, argv, h); }
static int RunTraceVerb(int argc, char** argv) { static instr::StaticHost h = MakeHost(); return instr::RunTrace(argc, argv, h); }

} // namespace instrcli

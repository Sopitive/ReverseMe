#pragma once
// types/CliHook.h — `types <module> ...` glue. Included by Cli.cpp after ClassModel.h
// (it uses the CLI's module resolver, name provider, RTTI model and tagdefs reader);
// fills types::Inputs and hands over to types::RunVerb (types/Verb.cpp).
#include "types/Inputs.h"
#include "cls/Load.h"      // the class layer: user / applied memberships seed the type of `this`
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include "types/Facts.h"
#include "types/Db.h"
#include <filesystem>
#include <memory>

namespace typescli {

// tagdefs -> TagStruct tree (tool builds only; returns false when there is no reflection data)
inline bool GatherTagDefs(const std::string& path, uint64_t base, types::Inputs& in) {
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) return false;
    std::string err; std::string pe = WideToUtf8(path);
    static std::map<uint32_t, std::string> strAt;   // the Reader keeps a reference; string scan not needed (Reader::str reads the image)
    tagdefs::Reader R(img, secs, base, strAt); tagdefs::Model M; uint32_t typeTable = 0;
    if (!tagdefs::FindTypeNames(R, M, typeTable)) return false;
    uint32_t sizeTable = 0; tagdefs::FindSizeTable(R, M, sizeTable);
    tagdefs::FindGroups(R, M);
    if (M.groups.empty()) return false;
    tagdefs::LoadReachable(R, M); tagdefs::Solve(R, M);
    in.tagBlockSize = (uint32_t)std::max(0, M.solved[tagdefs::T_BLOCK]);
    std::map<uint32_t, int> idxOf;
    auto kindOf = [](const std::string& t) -> uint8_t {
        if (t.find("real") != std::string::npos || t.find("angle") != std::string::npos || t.find("fraction") != std::string::npos) return types::K_FLOAT;
        return types::K_INT; };
    std::function<int(uint32_t, int)> build = [&](uint32_t fsRva, int depth) -> int {
        auto it = idxOf.find(fsRva); if (it != idxOf.end()) return it->second;
        if (depth > 24) return -1;
        auto fit = M.fieldSets.find(fsRva); if (fit == M.fieldSets.end()) tagdefs::LoadFieldSet(R, M, fsRva);
        const tagdefs::FieldSet& fs = M.fieldSets[fsRva];
        int me = (int)in.tagStructs.size(); idxOf[fsRva] = me;
        in.tagStructs.push_back(types::TagStruct{});
        in.tagStructs[me].name = fs.name; in.tagStructs[me].rva = fsRva;
        std::vector<types::TagField> out; uint32_t off = 0; bool exact = true;
        for (auto& f : fs.f) {
            if (f.type == tagdefs::T_TERMINATOR) break;
            uint32_t sz = 0; bool ok = tagdefs::FieldSize(R, M, f, sz);
            if (!ok) { exact = false; break; }
            if (sz && f.type != tagdefs::T_PAD && f.type != tagdefs::T_USELESS_PAD && f.type != tagdefs::T_SKIP &&
                f.type != tagdefs::T_EXPLANATION && f.type != tagdefs::T_CUSTOM) {
                types::TagField tf; tf.off = off; tf.size = sz; tf.type = f.type < M.typeNames.size() ? M.typeNames[f.type] : "";
                std::string units, help; tagdefs::SplitName(f.name, tf.name, units, help);
                tf.kind = kindOf(tf.type);
                if (f.type == tagdefs::T_BLOCK) { auto b = M.blocks.find(f.def); if (b != M.blocks.end()) tf.sub = build(b->second.fieldSet, depth + 1); tf.kind = types::K_INT; }
                else if (f.type == tagdefs::T_STRUCT || f.type == tagdefs::T_ARRAY) {
                    uint32_t p, d; if (tagdefs::StructFieldSet(R, f, p, d)) { tagdefs::LoadFieldSet(R, M, p); tf.sub = build(p, depth + 1);
                        uint32_t es = 0; if (f.type == tagdefs::T_ARRAY && tagdefs::SetSize(R, M, M.fieldSets[p], es) && es) tf.count = sz / es; }
                    tf.kind = 0; }
                out.push_back(tf);
            }
            off += sz;
        }
        in.tagStructs[me].fields = std::move(out);
        in.tagStructs[me].size = exact ? off : fs.size;
        in.tagStructs[me].exact = exact;
        return me;
    };
    for (auto& g : M.groups) {
        auto chain = tagdefs::Chain(M, g);
        types::TagStruct root; root.name = g.name; uint32_t baseOff = 0; bool ok = true;
        for (auto* c : chain) {
            uint32_t own = tagdefs::OwnFields(R, M, *c);
            int si = build(own, 0); if (si < 0) { ok = false; break; }
            for (auto f : in.tagStructs[si].fields) { f.off += baseOff; root.fields.push_back(f); }
            if (!in.tagStructs[si].exact) root.exact = false;
            uint32_t sz = 0; if (!tagdefs::SetSize(R, M, M.fieldSets[own], sz)) { ok = false; break; }
            baseOff += sz;
            if (c == chain.back()) root.name = M.fieldSets[own].name.empty() ? g.name : M.fieldSets[own].name;
        }
        if (!ok) continue;
        root.size = baseOff;
        types::TagGroupSeed gs; gs.tag = g.tag; gs.name = g.name; gs.root = (int)in.tagStructs.size();
        in.tagStructs.push_back(root); in.tagGroups.push_back(gs);
    }
    return true;
}

// Everything the type DB takes from the CLI (names, resolver, RTTI, tagdefs) for one module.
inline void FillInputs(types::Inputs& in, const std::string& path, uint64_t base) {
    in.pePath = WideToUtf8(path); in.base = base;
    in.userDir = annot::StoreRoot() + "/usertypes"; in.sha256 = annot::Sha256File(in.pePath);   // user types (User.h)
    bincache::EnsureCacheDir(); in.cacheDir = bincache::CacheRoot();
    const rmnames::Provider* names = &rmnames::For(in.module, in.pePath, base);
    in.fnName = [names](uint32_t rva) { return names->nameOf(rva); };
    in.dataName = [names](uint32_t rva) { return names->nameOf(rva); };
    std::string modName = in.module;
    in.resolve = [modName, path, base](const std::string& tok, uint32_t& rva) { return ResolveFnArg(modName, path, base, tok, rva); };
    // RTTI
    {
        std::vector<uint8_t> img; std::vector<ExSec> secs; clsm::Model m;
        if (LoadPeImage(path, img, secs) && m.build(img, secs, base)) {
            for (auto& [nm, c] : m.byName) {
                types::ClassSeed cs; cs.name = nm;
                for (auto& b : c.bases) cs.bases.push_back({ b.name, b.mdisp });
                in.classes[nm] = cs;
                for (auto& v : c.vts) { types::VtableSeed vs; vs.rva = v.rva; vs.cls = nm; vs.offset = v.offset; vs.fns = v.fns; in.vtables.push_back(vs); }
            }
        }
    }
    GatherTagDefs(path, base, in);
    {   // class memberships you made (or stored with `class infer --apply`): the function's `this` is that class
        rmcls::Db cdb = rmcls::LoadStoreDb(in.sha256);
        for (auto& m : cdb.members) {
            if (m.shadowed || !(m.user || m.conf == "high")) continue;
            if (m.role != rmcls::Role::Ctor && m.role != rmcls::Role::Dtor && m.role != rmcls::Role::DeletingDtor && m.role != rmcls::Role::Method && m.role != rmcls::Role::Virtual) continue;
            if (cdb.primary(m.fn) == &m) in.thisClass[m.fn] = m.cls;
        }
    }
}

// The build's user-supplied types (User.h), nullptr when there are none (the usual case: then
// nothing is hashed or read beyond one stat of the store's usertypes/ directory).
inline std::shared_ptr<types::UserStore> LoadUserTypes(const std::string& module, const std::string& path) {
    std::string dir = annot::StoreRoot() + "/usertypes";
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) return nullptr;
    auto s = std::make_shared<types::UserStore>();
    std::string err, sha = annot::Sha256File(WideToUtf8(path));
    if (!types::LoadUserStore(dir, sha, *s, err)) { std::cerr << "[WARN] user types ignored: " << err << "\n"; return nullptr; }
    if (s->empty()) return nullptr;
    s->module = module;
    std::cerr << "[types] user types for " << module << " (build " << sha.substr(0, 16) << "): " << s->t.structs.size()
              << " struct(s), " << s->a.size() << " applied\n";
    return s;
}

// func / decompile-all / emit without --types: a DB holding only the user's types (nullptr = none).
inline const types::Db* LoadUserDb(const std::string& module, const std::string& path) {
    static std::map<std::string, std::unique_ptr<types::Db>> dbs;
    auto it = dbs.find(path); if (it != dbs.end()) return it->second.get();
    auto s = LoadUserTypes(module, path);
    if (!s) { dbs[path] = nullptr; return nullptr; }
    return (dbs[path] = types::Db::UserOnly(s)).get();
}

// `func|decompile-all|compare ... --types`: the module's type DB (cached facts + solve), kept for
// the process (forked decompile-all workers inherit it). nullptr (with a message) on failure.
inline const types::Db* LoadDb(const std::string& module, const std::string& path, uint64_t base) {
    static std::map<std::string, std::unique_ptr<types::Db>> dbs;
    auto it = dbs.find(path); if (it != dbs.end()) return it->second.get();
    types::Inputs in; in.module = module;
    FillInputs(in, path, base);
    std::string err;
    auto db = types::Db::Load(in, err, 12);
    if (!db) { std::cerr << "[ERROR] types: " << err << "\n"; return nullptr; }
    if (!g_skipUserTypes) if (auto u = LoadUserTypes(module, path)) db->attachUser(u);   // user types win over inferred ones
    std::cerr << "[types] " << db->stats().types << " types, " << db->stats().paramsStruct << " struct-pointer params\n";
    return (dbs[path] = std::move(db)).get();
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> args; std::string dll;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) { dll = argv[++i]; continue; } args.push_back(a); }
    if (args.empty()) { std::cerr << "usage: reverseme types <module> stats|list|show <type|fn|global>|header [--out types.h]|sigs|dump|facts <fn> [--jobs N] [--rebuild]\n"
                                     "       reverseme types <module> import|apply|set-arg|set-ret|set-global|set-local|set-tls-block|unset|applied|user-header|check ...\n"; return rmhelp::UsageHint("types"); }
    types::Inputs in;
    in.module = ResolveModuleName(TrimCopy(args[0]));
    std::string path; uint64_t base = 0;
    if (!dll.empty()) { path = dll; if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(in.module, path, base)) { std::cerr << "[ERROR] couldn't find " << in.module << " on disk. Pass --dll <path>.\n"; return 2; }
    FillInputs(in, path, base);
    std::vector<std::string> rest(args.begin() + 1, args.end());
    return types::RunVerb(in, rest);
}

// `reverseme localname <module> <fn> <vN|aN> <name>` -- set (or, with --unset / empty name, clear) the user
// NAME of a decompiler local/argument. Kept OUT of the `types` verb so it is NOT PPC-gated: the Xbox 360
// path refuses `types` (x64-centric type import), but renaming a variable is just a store write.
inline int RunLocalName(int argc, char** argv) {
    std::vector<std::string> args; std::string dll; bool unset = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) { dll = argv[++i]; continue; } if (a == "--unset") { unset = true; continue; } args.push_back(a); }
    if (args.size() < 3 || (!unset && args.size() < 4)) { std::cerr << "usage: reverseme localname <module> <fn> <vN|aN> <name>   (--unset clears)\n"; return 2; }
    types::Inputs in;
    in.module = ResolveModuleName(TrimCopy(args[0]));
    std::string path; uint64_t base = 0;
    if (!dll.empty()) { path = dll; if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(in.module, path, base)) { std::cerr << "[ERROR] couldn't find " << in.module << " on disk. Pass --dll <path>.\n"; return 2; }
    FillInputs(in, path, base);
    uint32_t rva = 0;
    if (!in.resolve || !in.resolve(args[1], rva)) { std::cerr << "[ERROR] can't resolve function '" << args[1] << "'\n"; return 2; }
    types::UserStore s; std::string err;
    types::LoadUserStore(in.userDir, in.sha256, s, err);   // empty store if none yet
    // Key by the decompiler's AUTO name (vN/aN). `var` may be the auto name (first rename) OR the current
    // user name (a re-rename, since the decompile now shows that) -- so if it matches an existing override's
    // value for this function, re-key that entry instead of creating a stray one.
    std::string key = args[2];
    for (auto& [k, v] : s.a.localNames) if (k.first == rva && v == args[2]) { key = k.second; break; }
    if (unset || args.size() < 4 || args[3].empty()) s.a.localNames.erase({ rva, key });
    else s.a.localNames[{ rva, key }] = args[3];
    if (!types::SaveUserApplied(in.userDir, s, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    printf("// localname %s %s %s -> %s\n", in.module.c_str(), args[1].c_str(), key.c_str(), (unset || args.size() < 4 || args[3].empty()) ? "(cleared)" : args[3].c_str());
    return 0;
}

} // namespace typescli

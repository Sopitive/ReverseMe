#pragma once
// sdk/TypesApply.h -- recovered struct types for the decompiler. The header (TypesGen) is parsed by the `types`
// subsystem's own parser, `this` of every slot function of a labeled class is typed `struct <Class> *`, and the
// result is handed to the decompiler as an in-memory user-types database: the store is never written unless
// `sdk types --apply` says so.
#include "Stitch.h"
#include "TypesGen2.h"
#include "../types/User.h"
#include "../types/Db.h"

namespace typescli { inline std::shared_ptr<types::UserStore> LoadUserTypes(const std::string& module, const std::string& path); }

namespace sdkverb {

struct SdkTypes { std::shared_ptr<types::UserStore> store; std::unique_ptr<types::Db> db; sdk::GenStats gs; size_t args = 0, inferred = 0; std::map<std::pair<uint32_t, int>, std::string> argCls; bool ok = false; std::string header, note; };

inline Stitched* StitchedOf(Ctx& C) { return static_cast<Stitched*>(C.stitched.get()); }

struct ArgType { uint32_t rva; int arg; std::string cls; int hits, total, uniq; };
inline std::vector<ArgType> InferArgTypes(const Ctx& C, const std::vector<sdk::HkClass>& cls, const std::set<std::string>& emitted, const std::map<uint32_t, std::string>& known);   // TypesInfer2.h

inline SdkTypes BuildSdkTypes(Ctx& C) {
    SdkTypes T; Stitched* S = StitchedOf(C); if (!S) { T.note = "no stitched classes"; return T; }
    T.header = sdk::GenerateHeader(S->classes, T.gs);
    auto st = std::make_shared<types::UserStore>(); std::vector<std::string> diags; std::string err;
    if (!types::ParseUserHeader(T.header, st->t, diags, err)) { T.note = "generated header does not parse: " + err; return T; }
    std::vector<std::string> bad; types::CheckUserAsserts(st->t, bad); if (!bad.empty()) { T.note = "layout check failed: " + bad[0]; return T; }
    for (auto& kv : S->thisTypes) if (T.gs.emittedNames.count(sdk::Ident(kv.second))) { st->a.args[{ kv.first, 0 }] = "struct " + sdk::Ident(kv.second) + " *"; ++T.args; }
    for (auto& at : InferArgTypes(C, S->classes, T.gs.emittedNames, S->thisTypes)) if (!st->a.args.count({ at.rva, at.arg })) { st->a.args[{ at.rva, at.arg }] = "struct " + sdk::Ident(at.cls) + " *"; ++T.args; ++T.inferred; }
    for (auto& kv : st->a.args) { std::string t = kv.second; if (t.compare(0, 7, "struct ") == 0) t = t.substr(7); while (!t.empty() && (t.back() == ' ' || t.back() == '*')) t.pop_back(); T.argCls[kv.first] = t; }
    st->module = C.L.modName; st->sha256 = C.L.sha; T.store = st; T.ok = true; return T;
}

// the database the decompiler reads (kept in C.typesDb); nothing when the build already carries user types of its own
inline SdkTypes* InstallSdkTypes(Ctx& C, std::string* note = nullptr) {
    auto T = std::make_shared<SdkTypes>(BuildSdkTypes(C));
    if (T->ok && typescli::LoadUserTypes(C.L.modName, C.L.path)) { T->ok = false; T->note = "this build already has user types: the recovered ones are not overlaid"; }
    if (T->ok && T->gs.emitted == 0) { T->ok = false; T->note = "no reflected classes"; }
    if (T->ok) T->db = types::Db::UserOnly(T->store);
    if (note) *note = T->note; C.typesDb = T; return T.get();
}
inline const types::Db* SdkDb(const Ctx& C) { auto* t = static_cast<SdkTypes*>(C.typesDb.get()); return t ? t->db.get() : nullptr; }

} // namespace sdkverb
#include "TypesInfer2.h"

#pragma once
// sql/Sdk.h -- the optional sdk_* tables of `reverseme db` (db <m> --sdk <name>[,<name>]|auto): the result of
// `reverseme sdk` for one or more SDKs. Included by SqlDb.h after sdk/Run.h.
namespace sqldb {

inline const char* Tier(const sdk::Result& R, size_t f) {
    if (R.ev[f].empty()) return "";
    const sdk::Ev* best = &R.ev[f][0]; for (auto& e : R.ev[f]) if (e.w > best->w) best = &e;
    static const char* direct[] = { "string", "path", "name", "sig", "range", "fingerprint", "stub", "handler" };
    for (auto* d : direct) if (best->kind == d) return "direct";
    return best->kind.c_str();
}

// `--sdk auto`: every function gets at most one owner (sdkverb::AutoCtx: overlaps resolved, CRT / STL / unknown libraries included),
// so sdk_members is a partition and `game_code_v` (the functions NOT in it) is the list of game code to rebuild.
inline bool BuildSdkAuto(const Target& T, size_t& nRows, std::string& err) {
    sdkverb::Args a; a.noUnknown = false; sdkverb::AutoCtx X; if (!sdkverb::PrepareAuto(a, T.modName, X)) { err = "cannot attribute the functions of " + T.modName; return false; }
    const sdk::Input& I = X.L.in; const sdk::Attr& A = X.A;
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    for (const char* t : { "sdk_members", "sdk_classes", "sdk_fields", "sdk_edges", "sdk_versions" }) if (!ReplaceTable(db, t, "db --sdk auto", err)) return false;
    rmsql::Stmt sm, sc, sf, se, sv;
    if (!sm.prepare(db.get(), "INSERT INTO sdk_members VALUES(?,?,?,?,?,?,?,?,?,?)", err) || !sc.prepare(db.get(), "INSERT INTO sdk_classes VALUES(?,?,?,?,?,?,?,?,?)", err) ||
        !sf.prepare(db.get(), "INSERT INTO sdk_fields VALUES(?,?,?,?,?,?)", err) || !se.prepare(db.get(), "INSERT INTO sdk_edges VALUES(?,?,?,?)", err) ||
        !sv.prepare(db.get(), "INSERT INTO sdk_versions VALUES(?,?,?,?,?,?)", err)) return false;
    for (size_t i = 0; i < A.ps.size(); ++i) { if (A.nStrong[i] == 0) continue;
        sdk::VerInfo v = sdkverb::DetectVersionFull(X.C, A.ps[i].name, sdkverb::LibMask(I, A, i));
        sv.t(1, A.ps[i].name).t(2, v.tier).t(3, v.value).t(4, v.evidence);
        if (v.hasRunnerUp) sv.t(5, v.ruValue).t(6, v.ruEvidence); else { sv.n(5); sv.n(6); }
        if (!sv.run(err)) return false; }
    nRows = 0; std::vector<std::string> owner(I.n());
    for (size_t f = 0; f < I.n(); ++f) owner[f] = sdkverb::OwnerName(X, f, true);
    for (size_t f = 0; f < I.n(); ++f) { if (owner[f].empty()) continue; std::string kinds, detail; double conf = X.A.owner[f] >= 0 ? A.conf[f] : 0.6; const char* tier = "";
        if (X.A.owner[f] >= 0) { for (auto& e : A.res[(size_t)A.owner[f]].ev[f]) { kinds += (kinds.empty() ? "" : ",") + e.kind; if (detail.empty()) detail = e.detail; } tier = Tier(A.res[(size_t)A.owner[f]], f); }
        else { kinds = "unknown-library"; tier = "unknown"; }
        sm.i(1, I.fb[f]).t(2, owner[f]).d(3, conf).t(4, tier).t(5, kinds).t(6, detail).t(7, "").n(8).t(9, sdkverb::NameFor(X, f)).i(10, I.size(f)); if (!sm.run(err)) return false; ++nRows;
        for (uint32_t t : I.out[f]) { se.t(1, owner[f]).i(2, I.fb[f]).i(3, I.fb[t]).t(4, owner[t] == owner[f] ? "internal" : "out"); if (!se.run(err)) return false; }
        for (uint32_t c : I.in[f]) if (owner[c] != owner[f]) { se.t(1, owner[f]).i(2, I.fb[c]).i(3, I.fb[f]).t(4, "in"); if (!se.run(err)) return false; } }
    for (size_t i = 0; i < A.ps.size(); ++i) { auto obj = sdk::ObjNames(A.classes[i]);
        for (auto& c : A.classes[i]) { sc.t(1, A.ps[i].name).t(2, c.name).t(3, c.parentName).i(4, c.size).i(5, c.obj).i(6, c.vtable).i(7, c.tinfo).i(8, c.classFn).i(9, (long long)c.mem.size()); if (!sc.run(err)) return false;
            for (auto& m : c.mem) { sf.t(1, A.ps[i].name).t(2, c.name).i(3, m.offset).t(4, m.name).t(5, sdk::MemberType(m, obj)); if (m.enumName.empty()) sf.n(6); else sf.t(6, m.enumName); if (!sf.run(err)) return false; } } }
    if (!db.exec("CREATE INDEX sdk_members_func ON sdk_members(func)", err) || !db.exec("CREATE INDEX sdk_edges_callee ON sdk_edges(callee)", err)) return false;
    return db.exec("COMMIT", err);
}

inline bool BuildSdk(const Target& T, const std::string& which, size_t& nRows, std::string& err) {
    if (which == "auto") return BuildSdkAuto(T, nRows, err);
    std::vector<std::string> names;
    if (false) {                                    // every built-in profile with 3+ strong seeds
        sdk::Loaded L; if (!sdk::Load(T.modName, "", L, false)) { err = "cannot open " + T.modName; return false; }
        auto ps = sdk::BuiltinProfiles(); sdk::Options none; auto seeds = sdk::SeedAll(L.in, ps, none, ps.size());
        for (size_t i = 0; i < ps.size(); ++i) { size_t k = 0; for (size_t f = 0; f < L.in.n(); ++f) if (seeds[i].seed[f] && seeds[i].conf[f] >= 0.7) ++k; if (k >= 3) names.push_back(ps[i].name); }
    } else { size_t p = 0; while (p <= which.size()) { size_t q = which.find(',', p); std::string x = which.substr(p, q == std::string::npos ? std::string::npos : q - p); if (!x.empty()) names.push_back(x); if (q == std::string::npos) break; p = q + 1; } }
    if (names.empty()) { err = "no SDK to record (name one: reverseme sdk list)"; return false; }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    for (const char* t : { "sdk_members", "sdk_classes", "sdk_fields", "sdk_edges", "sdk_versions" }) if (!ReplaceTable(db, t, "db --sdk " + which, err)) return false;
    rmsql::Stmt sm, sc, sf, se, sv;
    if (!sm.prepare(db.get(), "INSERT INTO sdk_members VALUES(?,?,?,?,?,?,?,?,?,?)", err) || !sc.prepare(db.get(), "INSERT INTO sdk_classes VALUES(?,?,?,?,?,?,?,?,?)", err) ||
        !sf.prepare(db.get(), "INSERT INTO sdk_fields VALUES(?,?,?,?,?,?)", err) || !se.prepare(db.get(), "INSERT INTO sdk_edges VALUES(?,?,?,?)", err) ||
        !sv.prepare(db.get(), "INSERT INTO sdk_versions VALUES(?,?,?,?,?,?)", err)) return false;
    nRows = 0;
    for (auto& nm : names) {
        sdkverb::Args a; a.profileFile = ""; sdkverb::Ctx C; if (!sdkverb::Prepare(a, T.modName, nm, C)) { err = "sdk " + nm + ": cannot analyse"; return false; }
        const sdk::Input& I = C.L.in; auto attr = sdk::AttributeFields(I, C.classes, C.isMem); auto G = sdk::AssignGroups(I, C.R, C.isMem, C.names, C.classes, attr);
        { sdk::VerInfo v = sdkverb::DetectVersionFull(C, nm); sv.t(1, nm).t(2, v.tier).t(3, v.value).t(4, v.evidence);
          if (v.hasRunnerUp) sv.t(5, v.ruValue).t(6, v.ruEvidence); else { sv.n(5); sv.n(6); } if (!sv.run(err)) return false; }
        for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f]) continue;
            std::string kinds, detail; for (auto& e : C.R.ev[f]) { kinds += (kinds.empty() ? "" : ",") + e.kind; if (detail.empty()) detail = e.detail; }
            sm.i(1, I.fb[f]).t(2, C.P().name).d(3, C.R.conf[f]).t(4, Tier(C.R, f)).t(5, kinds).t(6, detail).t(7, G.kind[f] + "/" + G.name[f] + ".c");
            if (G.kind[f] == "classes") sm.t(8, G.name[f]); else sm.n(8);
            std::string dn = sdkverb::Disp(C, f); sm.t(9, dn).i(10, I.size(f)); if (!sm.run(err)) return false; ++nRows;
            for (uint32_t t : I.out[f]) { se.t(1, C.P().name).i(2, I.fb[f]).i(3, I.fb[t]).t(4, C.isMem[t] ? "internal" : "out"); if (!se.run(err)) return false; }
            for (uint32_t c : I.in[f]) if (!C.isMem[c]) { se.t(1, C.P().name).i(2, I.fb[c]).i(3, I.fb[f]).t(4, "in"); if (!se.run(err)) return false; } }
        auto obj = sdk::ObjNames(C.classes);
        for (auto& c : C.classes) { sc.t(1, C.P().name).t(2, c.name).t(3, c.parentName).i(4, c.size).i(5, c.obj).i(6, c.vtable).i(7, c.tinfo).i(8, c.classFn).i(9, (long long)c.mem.size()); if (!sc.run(err)) return false;
            for (auto& m : c.mem) { sf.t(1, C.P().name).t(2, c.name).i(3, m.offset).t(4, m.name).t(5, sdk::MemberType(m, obj)); if (m.enumName.empty()) sf.n(6); else sf.t(6, m.enumName); if (!sf.run(err)) return false; } }
    }
    if (!db.exec("CREATE INDEX sdk_members_func ON sdk_members(func)", err) || !db.exec("CREATE INDEX sdk_edges_callee ON sdk_edges(callee)", err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb

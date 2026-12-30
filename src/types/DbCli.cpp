// types/DbCli.cpp — `types <module> stats|list|show|header|sigs` (after facts are loaded).
#include "types/Db.h"
#include "types/UserVerb.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include <map>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sys/resource.h>

namespace types {

namespace {
bool WriteOut(const std::string& path, const std::string& text) {
    if (path.empty()) { std::cout << text; return true; }
    std::ofstream f(path, std::ios::binary); f << text;
    if (!f) { fprintf(stderr, "[ERROR] can't write %s\n", path.c_str()); return false; }
    fprintf(stderr, "wrote %s (%zu bytes)\n", path.c_str(), text.size());
    return true;
}
// a user type: its members as the user wrote them (anonymous aggregates inline)
void ShowUserMembers(const UserTypes& u, int sid, int64_t base, int ind) {
    for (auto& m : u.structs[sid].m) {
        std::string dims; for (auto d : m.dims) dims += "[" + std::to_string(d) + "]";
        if (m.anon >= 0) { printf("  +0x%-5llX %*s%s {\n", (unsigned long long)(base + m.off), ind * 2, "", u.structs[m.anon].isUnion ? "union" : "struct");
                           ShowUserMembers(u, m.anon, base + m.off, ind + 1); printf("  %*s}\n", ind * 2 + 7, ""); continue; }
        std::string t = u.spell(m.ty);
        printf("  +0x%-5llX %*s%s%s%s%s   // %u byte(s)\n", (unsigned long long)(base + m.off), ind * 2, "", t.c_str(), t.back() == '*' ? "" : " ",
               m.name.c_str(), dims.c_str(), m.total());
    }
}
void ShowType(const Db& db, const Type& T) {
    if (int sid = db.userSid(T.id); sid >= 0) {
        const UStruct& S = db.user()->t.structs[sid];
        printf("%s  [user%s%s] size 0x%X%s, %zu member(s)\n", T.name.c_str(), S.base.empty() ? "" : ", derived from ", S.base.c_str(),
               T.size, S.defined ? " exact" : " (forward-declared)", S.m.size());
        for (auto& e : T.evidence) printf("  from %s\n", e.c_str());
        ShowUserMembers(db.user()->t, sid, 0, 0);
        return;
    }
    printf("%s  [%s%s%s] size 0x%X%s, %zu field(s)\n", T.name.c_str(), T.origin.c_str(), T.seed.empty() ? "" : " ", T.seed.c_str(),
           T.size, T.sizeExact ? " exact" : "", T.fields.size());
    if (T.tableCount) printf("  a table entry: pointers to it index (a1[i].field), %u entries of 0x%X seen\n", T.tableCount, T.stride);
    else if (T.stride) printf("  indexed with stride 0x%X\n", T.stride);
    for (auto& e : T.evidence) printf("  from %s\n", e.c_str());
    for (auto& f : T.fields) {
        printf("  +0x%-5X %-40s r%u w%u%s%s\n", f.off, db.cFieldDecl(f).c_str(), f.reads, f.writes,
               f.note.empty() ? "" : "  ", f.note.c_str());
    }
    for (auto& c : T.conflicts) printf("  conflict: %s\n", c.c_str());
}
} // namespace

int RunDbVerb(Inputs& in, const FactSet& fs, const std::string& sub, const std::vector<std::string>& pos,
              const std::string& outPath, bool json, size_t maxN, double tFacts) {
    (void)json;
    std::string err;
    auto db = Db::Build(in, fs, err);
    if (!db) { fprintf(stderr, "[ERROR] types: %s\n", err.c_str()); return 3; }
    { auto us = std::make_shared<UserStore>(); if (LoadUser(in, *us, true) && !us->empty()) db->attachUser(us); }   // origin user
    const DbStats& s = db->stats();
    if (sub == "stats") {
        printf("// types %s: %zu function(s), %zu with signatures\n", in.module.c_str(), s.functions, s.analysed);
        printf("types           %zu (%zu seeded from RTTI/tagdefs)\n", s.types, s.seededTypes);
        printf("fields          %zu (%zu with conflicting evidence)\n", s.fields, s.conflicts);
        printf("params          %zu, %zu pointers, %zu struct pointers (%.1f%%)\n", s.params, s.paramsPtr, s.paramsStruct, s.params ? 100.0 * s.paramsStruct / s.params : 0.0);
        printf("struct globals  %zu\n", s.globals);
        { size_t nt = 0, ne = 0; for (auto& T : db->types_) if (T.tableCount) { ++nt; ne += T.tableCount; }
          printf("tables          %zu folded into one entry type (%zu entries seen)\n", nt, ne);
          std::map<uint32_t, std::pair<size_t, size_t>> bs;   // entry size -> tables, entries
          for (auto& T : db->types_) if (T.tableCount) { auto& b = bs[T.stride <= 8 ? T.stride : T.stride <= 0x20 ? 0x20 : T.stride <= 0x80 ? 0x80 : 0x1000]; ++b.first; b.second += T.tableCount; }
          for (auto& [k, b] : bs) printf("                entry %s0x%X: %zu table(s), %zu entries\n", k > 8 ? "<= " : "", k, b.first, b.second); }
        printf("rejected merges %zu\n", s.rejected);
        struct rusage ru{}; getrusage(RUSAGE_SELF, &ru);
        printf("time            facts %.1f s, solve %.1f s; peak rss %.0f MB\n", tFacts, s.solveSeconds, ru.ru_maxrss / 1024.0);
        return 0;
    }
    if (sub == "list") {
        std::vector<const Type*> v; for (auto& T : db->types()) v.push_back(&T);
        std::sort(v.begin(), v.end(), [](const Type* a, const Type* b) { return a->fields.size() > b->fields.size(); });
        printf("// %zu type(s), most fields first\n", v.size());
        size_t n = 0;
        for (auto* T : v) {
            if (n++ >= maxN) { printf("// ... %zu more (--all)\n", v.size() - maxN); break; }
            printf("%-48s %-9s size 0x%-6X fields %zu", T->name.c_str(), T->origin.c_str(), T->size, T->fields.size());
            if (T->tableCount) printf("  table entry x%u", T->tableCount);
            printf("\n");
        }
        return 0;
    }
    if (sub == "show") {
        if (pos.empty()) { fprintf(stderr, "usage: reverseme types <module> show <type|fn>\n"); return rmhelp::UsageHint("types"); }
        for (auto& p : pos) {
            if (const Type* T = db->typeByName(p)) { ShowType(*db, *T); continue; }
            uint32_t rva = 0;
            if (!in.resolve(p, rva)) return 4;
            const Signature* sg = db->signature(rva);
            if (!sg) { printf("%s: no signature\n", p.c_str()); continue; }
            printf("%s %s(", db->cType(sg->ret).c_str(), p.c_str());
            for (size_t i = 0; i < sg->params.size(); ++i) printf("%s%s a%zu", i ? ", " : "", db->cType(sg->params[i]).c_str(), i + 1);
            printf(")\n");
            for (size_t i = 0; i < sg->params.size(); ++i) if (const UTy* ut = db->userArg(rva, (int)i)) printf("  user: a%zu is %s\n", i + 1, db->userSpell(*ut).c_str());
            if (const UTy* ut = db->userRet(rva)) printf("  user: returns %s\n", db->userSpell(*ut).c_str());
            for (auto& v : sg->params) if (v.kind == K_PTR && v.pointee >= 0) ShowType(*db, *db->type(v.pointee));
        }
        return 0;
    }
    if (sub == "dump") {   // machine-readable DB (JSONL): one line per type, then one per signature
        std::string o; char b[256];
        for (auto& T : db->types()) {
            snprintf(b, sizeof b, "{\"k\":\"t\",\"id\":%d,\"name\":\"", T.id); o += b; o += T.name;
            snprintf(b, sizeof b, "\",\"origin\":\"%s\",\"size\":%u,\"nfns\":%u,\"f\":[", T.origin.c_str(), T.size, T.nfns); o += b;
            for (size_t i = 0; i < T.fields.size(); ++i) { const Field& f = T.fields[i];
                snprintf(b, sizeof b, "%s[%d,%u,%u,%u,%d,%u]", i ? "," : "", f.off, f.size, f.kind, f.flags, f.pointee, f.count); o += b; }
            o += "]}\n";
        }
        auto vt = [&](const ValType& v) { snprintf(b, sizeof b, "[%u,%u,%d,%d]", v.kind, v.size, v.pointee, v.delta); return std::string(b); };
        for (auto& [rva, i] : db->sigIdx_) { const Signature& sg = db->sigs_[i];
            snprintf(b, sizeof b, "{\"k\":\"s\",\"rva\":%u,\"ret\":", rva); o += b; o += vt(sg.ret); o += ",\"p\":[";
            for (size_t k = 0; k < sg.params.size(); ++k) { if (k) o += ","; o += vt(sg.params[k]); }
            o += "]}\n"; }
        return WriteOut(outPath, o) ? 0 : 2;
    }
    if (sub == "header") return WriteOut(outPath, db->header()) ? 0 : 2;
    if (sub == "sigs") return WriteOut(outPath, db->signaturesText()) ? 0 : 2;
    fprintf(stderr, "types: unknown subcommand %s (stats|list|show|header|sigs|dump|facts|extract|import|apply|set-arg|set-ret|set-global|set-local|set-tls-block|unset|applied|user-header|check)\n", sub.c_str());
    return 1;
}

} // namespace types

#pragma once
// ResourcesVerb2.h -- the decoding subcommands of `resources` (version, manifest, strings, icons,
// rich) and the verb entry point. Part of ResourcesVerb.h; included at its end.
namespace resverb {

inline std::vector<size_t> OfType(const Ctx& c, uint32_t id) {
    std::vector<size_t> v; for (size_t i = 0; i < c.res.size(); ++i) if (!c.res[i].type.isStr && c.res[i].type.id == id) v.push_back(i);
    return v;
}

inline int Version(const Ctx& c) {
    auto idx = OfType(c, 16); size_t n = 0;
    if (c.json) printf("{\"module\":\"%s\",\"versions\":[", Esc(c.module).c_str());
    else if (idx.empty()) printf("// resources %s: no VERSIONINFO resource\n", c.module.c_str());
    for (size_t i : idx) {
        peres::VerInfo v; const peres::Res& r = c.res[i];
        if (!peres::ParseVersion(c.pe, r, v)) { if (!c.json) printf("// resource #%zu: VERSIONINFO is malformed\n", i); continue; }
        if (c.json) {
            printf("%s{\"index\":%zu,\"lang\":%u", n++ ? "," : "", i, r.lang.id);
            if (v.fixedOk) printf(",\"fixed\":{\"file_version\":\"%s\",\"product_version\":\"%s\",\"flags\":\"%s\",\"flags_mask\":%u,\"os\":\"%s\",\"type\":\"%s\",\"subtype\":%u,\"date\":%llu}",
                peres::Quad(v.fvMS, v.fvLS).c_str(), peres::Quad(v.pvMS, v.pvLS).c_str(), peres::FlagNames(v.flags & v.flagsMask).c_str(), v.flagsMask,
                peres::OsName(v.os).c_str(), peres::FileTypeName(v.type).c_str(), v.subtype, (unsigned long long)((uint64_t)v.dateMS << 32 | v.dateLS));
            printf(",\"strings\":{");
            for (size_t t = 0; t < v.tables.size(); ++t) { printf("%s\"%s\":{", t ? "," : "", Esc(v.tables[t].lang).c_str());
                for (size_t k = 0; k < v.tables[t].strings.size(); ++k) printf("%s\"%s\":\"%s\"", k ? "," : "", Esc(v.tables[t].strings[k].key).c_str(), Esc(v.tables[t].strings[k].value).c_str());
                printf("}"); }
            printf("},\"translations\":[");
            for (size_t t = 0; t < v.translations.size(); ++t) printf("%s\"%s\"", t ? "," : "", v.translations[t].c_str());
            printf("]}");
            continue;
        }
        printf("// version info of %s (resource #%zu, lang %s)\n", c.module.c_str(), i, LangStr(r.lang).c_str());
        if (v.fixedOk) {
            printf("  fixed file info\n    FileVersion     %s\n    ProductVersion  %s\n    FileFlags       %s (mask 0x%X)\n    FileOS          %s\n    FileType        %s (subtype %u)\n",
                   peres::Quad(v.fvMS, v.fvLS).c_str(), peres::Quad(v.pvMS, v.pvLS).c_str(), peres::FlagNames(v.flags & v.flagsMask).c_str(), v.flagsMask,
                   peres::OsName(v.os).c_str(), peres::FileTypeName(v.type).c_str(), v.subtype);
            if (v.dateMS || v.dateLS) printf("    FileDate        0x%08X%08X\n", v.dateMS, v.dateLS);
        }
        for (auto& t : v.tables) { printf("  string table %s\n", t.lang.c_str());
            for (auto& s : t.strings) printf("    %-18s %s\n", s.key.c_str(), s.value.c_str()); }
        if (!v.translations.empty()) { printf("  translations     "); for (auto& t : v.translations) printf(" %s", t.c_str()); printf("\n"); }
    }
    if (c.json) printf("]}\n");
    return 0;
}

inline int Manifest(const Ctx& c) {
    auto idx = OfType(c, 24); size_t n = 0;
    if (c.json) printf("{\"module\":\"%s\",\"manifests\":[", Esc(c.module).c_str());
    else if (idx.empty()) printf("// resources %s: no embedded manifest\n", c.module.c_str());
    for (size_t i : idx) { const peres::Res& r = c.res[i]; if (!r.inFile) continue;
        std::string x((const char*)c.pe.d.data() + r.off, r.size);
        if (x.compare(0, 3, "\xEF\xBB\xBF") == 0) x.erase(0, 3);
        if (c.json) printf("%s{\"index\":%zu,\"name\":\"%s\",\"lang\":%u,\"xml\":\"%s\"}", n++ ? "," : "", i, Esc(peres::IdName(r.name)).c_str(), r.lang.id, Esc(x).c_str());
        else printf("// manifest of %s (resource #%zu, id %s, %u bytes)\n%s%s", c.module.c_str(), i, peres::IdName(r.name).c_str(), r.size, x.c_str(), x.empty() || x.back() == '\n' ? "" : "\n");
    }
    if (c.json) printf("]}\n");
    return 0;
}

inline int Strings(const Ctx& c, size_t max) {
    std::vector<peres::StrEntry> all;
    for (size_t i : OfType(c, 6)) peres::ParseStrings(c.pe, c.res[i], all);
    std::sort(all.begin(), all.end(), [](const peres::StrEntry& a, const peres::StrEntry& b) { return a.id != b.id ? a.id < b.id : a.lang < b.lang; });
    size_t n = max && all.size() > max ? max : all.size();
    if (c.json) {
        printf("{\"module\":\"%s\",\"count\":%zu,\"strings\":[", Esc(c.module).c_str(), all.size());
        for (size_t i = 0; i < n; ++i) printf("%s{\"id\":%u,\"lang\":%u,\"text\":\"%s\"}", i ? "," : "", all[i].id, all[i].lang, Esc(all[i].text).c_str());
        printf("]}\n"); return 0;
    }
    printf("// resources %s: %zu STRINGTABLE entr%s\n", c.module.c_str(), all.size(), all.size() == 1 ? "y" : "ies");
    for (size_t i = 0; i < n; ++i) printf("  %5u  lang 0x%04X  %s\n", all[i].id, all[i].lang, Esc(all[i].text).c_str());
    if (n < all.size()) printf("  ... %zu more (--max 0 for all)\n", all.size() - n);
    return 0;
}

inline int Icons(const Ctx& c) {
    size_t n = 0, groups = 0;
    if (c.json) printf("{\"module\":\"%s\",\"groups\":[", Esc(c.module).c_str());
    else printf("// resources %s: icon and cursor groups (sizes only)\n", c.module.c_str());
    for (size_t i = 0; i < c.res.size(); ++i) { const peres::Res& r = c.res[i];
        if (r.type.isStr || (r.type.id != 14 && r.type.id != 12)) continue;
        std::vector<peres::IconEnt> e; peres::ParseIconGroup(c.pe, r, e);
        const char* kind = r.type.id == 14 ? "icon" : "cursor"; ++groups;
        if (c.json) { printf("%s{\"index\":%zu,\"kind\":\"%s\",\"name\":\"%s\",\"lang\":%u,\"images\":[", n++ ? "," : "", i, kind, Esc(peres::IdName(r.name)).c_str(), r.lang.id);
            for (size_t k = 0; k < e.size(); ++k) printf("%s{\"width\":%u,\"height\":%u,\"bpp\":%u,\"bytes\":%u,\"id\":%u}", k ? "," : "", e[k].w, e[k].h, e[k].bpp, e[k].bytes, e[k].id);
            printf("]}"); continue; }
        printf("  %s group %s (resource #%zu, lang %s): %zu image(s)\n", kind, peres::IdName(r.name).c_str(), i, LangStr(r.lang).c_str(), e.size());
        for (auto& x : e) printf("    %ux%u  %u bpp  %u bytes  (%s id %u)\n", x.w, x.h, x.bpp, x.bytes, r.type.id == 14 ? "RT_ICON" : "RT_CURSOR", x.id);
    }
    if (c.json) printf("]}\n"); else if (!groups) printf("  (none)\n");
    return 0;
}

inline int RichHeader(const Ctx& c) {
    auto rows = pefile::ParseRich(c.pe);
    if (c.json) {
        printf("{\"module\":\"%s\",\"rich_header\":[", Esc(c.module).c_str());
        for (size_t i = 0; i < rows.size(); ++i) printf("%s{\"prodid\":%u,\"build\":%u,\"count\":%u,\"product\":\"%s\",\"toolset\":\"%s\"}", i ? "," : "",
            rows[i].prodid, rows[i].build, rows[i].count, pefile::ProdName(rows[i].prodid), pefile::ToolsetHint(rows[i].build));
        printf("]}\n"); return 0;
    }
    printf("// rich header of %s: %zu entr%s (who built each object: tool, compiler build, objects)\n", c.module.c_str(), rows.size(), rows.size() == 1 ? "y" : "ies");
    if (rows.empty()) printf("  (none: not linked by MSVC link.exe, or stripped)\n");
    for (auto& r : rows) printf("  prodid %5u  build %5u  count %5u  %-14s %s\n", r.prodid, r.build, r.count, pefile::ProdName(r.prodid), pefile::ToolsetHint(r.build));
    return 0;
}

// resources <module> [list|tree|extract <sel>|version|manifest|strings|icons|rich] [--type T] [--out F] [--max N] [--json]
inline int Run(int argc, char** argv) {
    const std::vector<std::string> kSubs = { "list", "tree", "extract", "version", "manifest", "strings", "icons", "rich" };
    Ctx c; std::string sub, sel, out, mod; size_t max = 1000;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") c.json = true;
        else if (a == "--out" && i + 1 < argc) out = argv[++i];
        else if (a == "--type" && i + 1 < argc) c.typeFilter = argv[++i];
        else if (a == "--max" && i + 1 < argc) max = (size_t)atol(argv[++i]);
        else if (a.size() > 1 && a[0] == '-' && !isdigit((unsigned char)a[1])) { fprintf(stderr, "[ERROR] resources: unknown option %s\n", a.c_str()); return rmhelp::UsageHint("resources"); }
        else if (mod.empty()) mod = a;
        else if (sub.empty()) sub = a;
        else if (sel.empty()) sel = a;
        else { fprintf(stderr, "[ERROR] resources: unexpected argument %s\n", a.c_str()); return rmhelp::UsageHint("resources"); } }
    if (mod.empty()) { fprintf(stderr, "usage: reverseme resources <module> [list|tree|extract <sel> --out F|version|manifest|strings|icons|rich] [--type T] [--json]\n"); return rmhelp::UsageHint("resources"); }
    if (sub.empty()) sub = "list";
    bool known = false; for (auto& k : kSubs) known |= sub == k;
    if (!known) return rmhelp::UnknownSub("resources", sub, kSubs, "reverseme resources <module> [list|tree|extract|version|manifest|strings|icons|rich]");
    // A readable file path is used as given (nothing is recorded); anything else is a module name.
    if ((mod.find('/') != std::string::npos || mod.find('\\') != std::string::npos) && std::filesystem::is_regular_file(mod)) {
        c.path = mod; c.module = std::filesystem::path(mod).filename().string();
    } else {
        uint64_t base = 0; std::string sha;
        if (!AnnotTarget(mod, "", c.module, c.path, base, sha)) return 2;
    }
    std::string err;
    if (!pefile::Load(c.path, c.pe, err)) { fprintf(stderr, "[ERROR] resources: %s: %s\n", c.path.c_str(), err.c_str()); return 3; }
    if (!peres::Walk(c.pe, c.res, c.note)) { fprintf(stderr, "[ERROR] resources: %s\n", c.note.c_str()); return 3; }
    if (sub == "list") return List(c);
    if (sub == "tree") return Tree(c);
    if (sub == "extract") return Extract(c, sel, out);
    if (sub == "version") return Version(c);
    if (sub == "manifest") return Manifest(c);
    if (sub == "strings") return Strings(c, max);
    if (sub == "icons") return Icons(c);
    return RichHeader(c);
}

} // namespace resverb

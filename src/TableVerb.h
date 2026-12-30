#pragma once
// ---------------------------------------------------------------------------
// TableVerb.h  --  `table <module> <addr|name> [--count N] [--json]`
//
// Decodes a run of 8-byte function pointers in data (an event-handler table, a
// HaloScript dispatch array, a callback list): one line per slot with the target
// and a one-line gist of what it does (FnGist.h: "returns 0xC", "string '...'",
// "calls X, Y", "tail to Z", "empty"). Without --count it stops at the first slot
// that is not a pointer to an indexed function start; --count N prints exactly N
// slots (non-function slots are shown as such). Then the table's own referrers:
// code that reads its base (RIP-relative), functions the index links to any of its
// cells (fn-ptr table edges), and pointers to its base stored elsewhere in data.
//
// Included INTO Cli.cpp after NativeBridge.h (uses nbridge::Target/Open/ScanCodeRefs,
// OpenIndexFor, IndexGraphOf).
// ---------------------------------------------------------------------------

namespace nbridge {

static int RunTable(int argc, char** argv) {
    long count = 0; std::vector<char*> av;
    for (int i = 0; i < argc; ++i) {
        if (i >= 2 && std::string(argv[i]) == "--count" && i + 1 < argc) { count = strtol(argv[++i], nullptr, 0); continue; }
        av.push_back(argv[i]); }
    Args a = ParseArgs((int)av.size(), av.data());
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme table <module> <addr|name> [--count N] [--json] [--dll <path>]\n"; return rmhelp::UsageHint("table"); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    uint32_t rva = 0;
    if (!t.resolve(a.pos[1], rva)) { std::cerr << "[ERROR] " << (t.resolveErr.empty() ? "can't resolve '" + a.pos[1] + "'" : t.resolveErr) << "\n"; return 1; }
    bincache::View view; std::string sha; uint64_t b2 = 0;
    if (!OpenIndexFor(t.g.moduleName, t.g.path, view, sha, b2)) return 2;
    cg::Graph G; G.Load(view);
    auto nameOf = [&](uint32_t r) { return t.nameOf(r); };
    auto rdq = [&](uint32_t r, uint64_t& q) { long long fo = t.g.fileOffOf(r); if (fo < 0 || (size_t)fo + 8 > t.g.img.size()) return false;
        memcpy(&q, &t.g.img[(size_t)fo], 8); return true; };
    struct Slot { uint32_t cell = 0; uint64_t q = 0; uint32_t fn = 0; bool isFn = false; };
    std::vector<Slot> slots;
    const long cap = count > 0 ? count : 65536;
    for (long i = 0; i < cap; ++i) {
        Slot s; s.cell = rva + 8u * (uint32_t)i;
        if (!rdq(s.cell, s.q)) { if (count <= 0) break; slots.push_back(s); continue; }
        if (s.q >= t.g.base && s.q - t.g.base <= 0xFFFFFFFFull) { s.fn = (uint32_t)(s.q - t.g.base); s.isFn = view.find(s.fn) != nullptr; }
        if (!s.isFn && count <= 0) break;
        slots.push_back(s);
    }
    // referrers: RIP-relative code reads of the base, fn-ptr-table edges into any cell, data pointers to the base
    std::unordered_set<uint32_t> ts{ rva };
    auto refs = ScanCodeRefs(t, ts, false, true);
    std::set<uint32_t> cellReaders; uint32_t end = rva + 8u * (uint32_t)slots.size();
    for (auto& kv : G.iout) for (auto& e : kv.second)
        if (e.kind == iedge::K_TABLE) { uint32_t cell = e.aux + 8u * e.slot; if (cell >= rva && cell < (std::max)(end, rva + 8)) cellReaders.insert(e.src); }
    std::vector<uint32_t> dataRefs;
    for (auto& sc : t.g.secs) {
        if ((sc.ch & 0x20000000u) || !sc.rs || (size_t)sc.rp >= t.g.img.size()) continue;
        size_t len = (std::min)((size_t)sc.rs, t.g.img.size() - sc.rp) & ~(size_t)7;
        for (size_t o = 0; o + 8 <= len; o += 8) { uint64_t q; memcpy(&q, &t.g.img[sc.rp + o], 8); if (q == t.g.base + rva) dataRefs.push_back(sc.va + (uint32_t)o); }
    }
    auto hx = [](uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return std::string(b); };
    if (a.json) {
        std::ostringstream o;
        o << "{\"module\":\"" << JsonEsc(t.g.moduleName) << "\",\"table\":\"" << hx(t.g.base + rva) << "\",\"rva\":\"" << hx(rva)
          << "\",\"count\":" << slots.size() << ",\"slots\":[";
        for (size_t i = 0; i < slots.size(); ++i) { const Slot& s = slots[i];
            o << (i ? "," : "") << "{\"slot\":" << i << ",\"cell\":\"" << hx(s.cell) << "\",\"value\":\"" << hx(s.q) << "\"";
            if (s.isFn) o << ",\"rva\":\"" << hx(s.fn) << "\",\"name\":\"" << JsonEsc(t.nameOf(s.fn)) << "\",\"gist\":\"" << JsonEsc(fngist::Gist(view, s.fn, nameOf)) << "\"";
            o << ",\"function\":" << (s.isFn ? "true" : "false") << "}"; }
        o << "],\"code_refs\":[";
        for (size_t i = 0; i < refs.size(); ++i) { uint32_t f = t.fnOf(refs[i].site);
            o << (i ? "," : "") << "{\"site\":\"" << hx(refs[i].site) << "\",\"kind\":\"" << refs[i].kind << "\",\"fn\":" << (f ? "\"" + JsonEsc(t.nameOf(f)) + "\"" : "null") << "}"; }
        o << "],\"cell_readers\":["; size_t k = 0;
        for (uint32_t f : cellReaders) o << (k++ ? "," : "") << "{\"rva\":\"" << hx(f) << "\",\"name\":\"" << JsonEsc(t.nameOf(f)) << "\"}";
        o << "],\"data_refs\":["; k = 0;
        for (uint32_t c : dataRefs) o << (k++ ? "," : "") << "\"" << hx(c) << "\"";
        o << "]}\n"; std::cout << o.str(); return slots.empty() ? 3 : 0;
    }
    printf("// table %s %s (%s): %zu slot(s)%s\n", t.g.moduleName.c_str(), hx(t.g.base + rva).c_str(), ModOff(t, rva).c_str(), slots.size(),
           count > 0 ? " (--count)" : "; stops at the first slot that is not a function pointer (--count N to read past it)");
    for (size_t i = 0; i < slots.size(); ++i) { const Slot& s = slots[i];
        if (s.isFn) printf("  [%3zu] %s  %-44s %s\n", i, hx(t.g.base + s.fn).c_str(), t.nameOf(s.fn).c_str(), fngist::Gist(view, s.fn, nameOf).c_str());
        else printf("  [%3zu] %s  %s\n", i, hx(s.q).c_str(), s.q == 0 ? "(null)" : "(not a function start)"); }
    if (slots.empty()) printf("  (the first qword is not a pointer to an indexed function start)\n");
    printf("// referrers of the table\n");
    for (auto& r : refs) printf("%s\n", SiteLine(t, r).c_str());
    if (!cellReaders.empty()) { printf("  functions the index links to a cell (fnptr_table edges):"); for (uint32_t f : cellReaders) printf(" %s", t.nameOf(f).c_str()); printf("\n"); }
    for (uint32_t c : dataRefs) printf("  %s  data  %s   [a pointer to the table base]\n", hx(t.g.base + c).c_str(), ModOff(t, c).c_str());
    if (refs.empty() && cellReaders.empty() && dataRefs.empty())
        printf("  (none found: the base may be reached as base+offset or computed at run time; try `xrefdata %s %s`)\n", t.g.moduleName.c_str(), hx(t.g.base + rva - 8).c_str());
    return slots.empty() ? 3 : 0;
}

} // namespace nbridge

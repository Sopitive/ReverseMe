#pragma once
// ---------------------------------------------------------------------------
// GlobalExplain.h  --  `explain <module> <data address | g_/qword_/dword_ name>`
//                      and `fieldio --via <global> +0xOFF`
//
// "Who writes qword_1824FB710, and with what?" A data address gets every WRITE site with
// its function and the decompiled statement at that site:
//     0x1803A43C2  in  game_engine_startup  (+0x62)
//         qword_1824FB710 = EngineAlloc(0x1380000);
// then the readers and the address-taken (lea) sites. Sites are the per-site scan the SQL
// `xrefs` table uses (sql/Scan.h: data_read / data_write / addr_taken), restricted to the
// functions whose index SP_GLOBAL span holds the address. The statement comes from dc with
// statement site marks on (dcbridge::SetSiteMarks: each line ends ` /*@<ip>*/`), matched on
// the write instruction's address; `func` output itself never carries the marks.
//
// fieldio --via G +0xOFF keeps only the hits whose base register holds the pointer loaded
// from G earlier in the same function (a linear walk: `mov r, [rip+G]`, copies `mov r2, r`,
// any other write to the register ends it).
//
// Included INTO Cli.cpp after sql/SqlDb.h (sqlscan), dc/Bridge.h and OpenIndexFor.
// ---------------------------------------------------------------------------

namespace gexplain {

struct Site { uint32_t site = 0, fn = 0; uint8_t kind = 0; std::string stmt; };

// Every data_read / data_write / addr_taken site on exactly `rva`, from the functions the
// index says reference it. false = no usable index.
inline bool CollectSites(const std::string& modName, const std::string& path, uint32_t rva, std::vector<Site>& out, std::string& why) {
    bincache::View view; std::string sha; uint64_t base = 0;
    if (!OpenIndexFor(modName, path, view, sha, base)) { why = "no usable index"; return false; }
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(WidenUtf8(path), img, secs)) { why = "couldn't load the PE image"; return false; }
    sqlscan::Classifier C;
    for (auto& s : secs) if (!(s.ch & 0x20000000u)) C.data.push_back({ s.va, s.va + (std::max)(s.vs, s.rs) });
    std::vector<sqlscan::Fn> fns;
    for (uint32_t i = 0; i < view.hdr->fnCount; ++i) {
        const bincache::FnEntry& fe = view.fns[i];
        if (!view.has(fe, bincache::SP_GLOBAL, (int64_t)rva)) continue;
        sqlscan::Fn f; f.begin = fe.begin; f.end = fe.end; fns.push_back(f);
    }
    if (!sqlscan::ScanAll(img, secs, base, C, fns, idx::JobsDefault(0))) { why = "capstone would not open"; return false; }
    for (auto& f : fns) for (auto& r : f.rows)
        if (r.dst == rva && r.kind >= sqlscan::K_READ) { Site s; s.site = r.site; s.fn = f.begin; s.kind = r.kind; out.push_back(s); }
    std::sort(out.begin(), out.end(), [](const Site& a, const Site& b) { return a.site != b.site ? a.site < b.site : a.kind < b.kind; });
    return true;
}

// The statement dc prints for the instruction at `site` inside `fn` ("" = none found).
// One decompile per function; `cache` keeps the marked text by function.
inline std::string StatementAt(const std::string& pe, uint64_t base, uint32_t fn, uint32_t site,
                               const dcbridge::NameFn& names, std::map<uint32_t, std::string>& cache) {
    auto it = cache.find(fn);
    if (it == cache.end()) {
        std::string out, err;
        dcbridge::SetSiteMarks(true);
        bool ok = dcbridge::Decompile(pe, fn, false, names, names, out, err);
        dcbridge::SetSiteMarks(false);
        it = cache.emplace(fn, ok ? out : std::string()).first;
    }
    char va[40], rv[40];
    snprintf(va, sizeof va, "/*@%llX*/", (unsigned long long)(base + site)); snprintf(rv, sizeof rv, "/*@%X*/", site);
    auto clean = [](std::string h) {      // strip every mark and the indentation
        for (size_t p; (p = h.find("/*@")) != std::string::npos; ) { size_t e = h.find("*/", p); if (e == std::string::npos) break;
            size_t b = p; while (b > 0 && h[b - 1] == ' ') --b; h.erase(b, e + 2 - b); }
        size_t a = h.find_first_not_of(' '); return a == std::string::npos ? std::string() : h.substr(a); };
    std::vector<std::string> lines; { std::istringstream in(it->second); std::string ln; while (std::getline(in, ln)) lines.push_back(ln); }
    for (size_t k = 0; k < lines.size(); ++k) {
        if (lines[k].find(va) == std::string::npos && lines[k].find(rv) == std::string::npos) continue;
        std::string st = clean(lines[k]);
        // `g = v10;`: also show where v10 came from (the nearest earlier `v10 = ...;`)
        size_t eq = st.find(" = ");
        std::string rhs = eq == std::string::npos ? "" : st.substr(eq + 3);
        if (!rhs.empty() && rhs.back() == ';') rhs.pop_back();
        bool var = rhs.size() >= 2 && rhs[0] == 'v' && rhs.find_first_not_of("0123456789", 1) == std::string::npos;
        if (var) for (size_t j = k; j-- > 0; ) { std::string d = clean(lines[j]);
            if (d.compare(0, rhs.size() + 3, rhs + " = ") == 0) { st += "   // " + d; break; } }
        return st;
    }
    return std::string();
}

// `explain` on a data address. path = the module on disk; maxFns caps the decompiled writers.
inline int Run(const std::string& modName, const std::string& path, uint64_t base, uint32_t rva, bool json, size_t maxFns = 24) {
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    auto fnName = [&](uint32_t r) { return P.display(r); };
    char gv[40]; snprintf(gv, sizeof gv, "g_%llX", (unsigned long long)(base + rva));
    const rmnames::Entry* ge = P.find(rva);
    std::string gname = ge ? rmnames::Shown(*ge) : std::string(gv);
    std::vector<Site> sites; std::string why;
    if (!CollectSites(modName, path, rva, sites, why)) { std::cerr << "[ERROR] explain: " << why << "\n"; return 2; }
    UseUserTypes(modName, WidenUtf8(path));      // the same printer setup as `func`
    dcbridge::NameFn names = [&P](uint32_t r) { return P.nameOf(r); };
    std::map<uint32_t, std::string> dcText; std::set<uint32_t> decompiled;
    for (auto& s : sites) if (s.kind == sqlscan::K_WRITE) {
        if (!decompiled.count(s.fn) && decompiled.size() >= maxFns) { s.stmt = "(not decompiled: more than --max writer functions)"; continue; }
        decompiled.insert(s.fn);
        s.stmt = StatementAt(path, base, s.fn, s.site, names, dcText);
        if (s.stmt.empty()) s.stmt = "(no statement at this site in dc's output -- `func --raw " + modName + " " + fnName(s.fn) + "`)";
    }
    auto count = [&](uint8_t k) { size_t n = 0; std::set<uint32_t> f; for (auto& s : sites) if (s.kind == k) { ++n; f.insert(s.fn); } return std::make_pair(n, f.size()); };
    auto hx = [](uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return std::string(b); };
    if (json) {
        std::ostringstream o;
        o << "{\"target\":\"" << JsonEsc(modName) << "+" << hx(rva) << "\",\"va\":\"" << hx(base + rva) << "\",\"name\":\"" << JsonEsc(gname) << "\",\"sites\":[";
        for (size_t i = 0; i < sites.size(); ++i) { auto& s = sites[i];
            o << (i ? "," : "") << "{\"kind\":\"" << sqlscan::KindName(s.kind) << "\",\"site\":\"" << hx(base + s.site) << "\",\"fn\":\"" << JsonEsc(fnName(s.fn))
              << "\",\"fn_rva\":\"" << hx(s.fn) << "\"";
            if (s.kind == sqlscan::K_WRITE) o << ",\"statement\":\"" << JsonEsc(s.stmt) << "\"";
            o << "}"; }
        o << "]}\n"; std::cout << o.str(); return 0;
    }
    auto w = count(sqlscan::K_WRITE), r = count(sqlscan::K_READ), l = count(sqlscan::K_LEA);
    printf("=== EXPLAIN GLOBAL  %s+0x%X  (%s, VA %s) ===\n\n", modName.c_str(), rva, gname.c_str(), hx(base + rva).c_str());
    printf("WRITES (%zu site(s) in %zu function(s))\n", w.first, w.second);
    for (auto& s : sites) if (s.kind == sqlscan::K_WRITE)
        printf("  %s  in  %s (+0x%X)\n      %s\n", hx(base + s.site).c_str(), fnName(s.fn).c_str(), s.site - s.fn, s.stmt.c_str());
    if (!w.first) printf("  (none: no RIP-relative store to this exact address -- written through a pointer, at an offset, or at load time)\n");
    printf("\nREADS (%zu site(s) in %zu function(s))\n", r.first, r.second);
    { std::map<uint32_t, std::vector<uint32_t>> by; for (auto& s : sites) if (s.kind == sqlscan::K_READ) by[s.fn].push_back(s.site);
      size_t k = 0;
      for (auto& kv : by) { if (k++ == 60) { printf("  ... %zu more function(s) (--json lists every site)\n", by.size() - 60); break; }
          printf("  %-48s %zu site(s): %s%s\n", fnName(kv.first).c_str(), kv.second.size(), hx(base + kv.second[0]).c_str(), kv.second.size() > 1 ? " ..." : ""); } }
    if (l.first) { printf("\nADDRESS TAKEN (lea; %zu site(s) in %zu function(s))\n", l.first, l.second);
        for (auto& s : sites) if (s.kind == sqlscan::K_LEA) printf("  %s  in  %s\n", hx(base + s.site).c_str(), fnName(s.fn).c_str()); }
    printf("\nNEXT STEPS\n");
    printf("  a writer in full:        reverseme func %s <writer>\n", modName.c_str());
    printf("  fields of the object:    reverseme fieldio %s +0xOFF --via %s\n", modName.c_str(), hx(base + rva).c_str());
    printf("  pointers to it in data:  reverseme xrefdata %s %s\n", modName.c_str(), hx(base + rva).c_str());
    return 0;
}

// fieldio --via: may `baseReg` at `site` hold the qword loaded from global `g`? A forward
// "may" dataflow over the function's blocks [fn, end): `mov r, [rip+g]` starts it, `mov r2, r`
// copies it, any other write to the register (or a call, for volatile registers) ends it.
// loadAt = the `mov r, [rip+g]` that reaches the site.
inline bool ViaLoaded(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                      uint32_t fn, uint32_t end, uint32_t site, uint32_t g, const std::string& baseReg, uint32_t& loadAt) {
    const ExSec* sec = nullptr;
    for (auto& s : secs) if (fn >= s.va && fn < s.va + (std::max)(s.vs, s.rs)) { sec = &s; break; }
    if (!sec || site < fn || site >= end || fn - sec->va >= sec->rs) return false;
    size_t fo = (size_t)sec->rp + (fn - sec->va), len = (std::min)((size_t)(end - fn), (size_t)(sec->rs - (fn - sec->va)));
    if (fo + len > img.size()) return false;
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo, len, base + fn, 0, &ins);
    unsigned want = 0; for (unsigned r = X86_REG_INVALID + 1; r < X86_REG_ENDING; ++r) { const char* nm = cs_reg_name(h, r); if (nm && baseReg == nm) { want = r; break; } }
    auto full = [&](unsigned r) { int k = fieldpp::gpIndex(r); return k >= 0 && k < 16 ? (unsigned)k : 100 + r; };
    using St = std::map<unsigned, uint32_t>;
    auto step = [&](size_t i, St& st) {
        cs_x86& d = ins[i].detail->x86; uint32_t at = (uint32_t)(ins[i].address - base);
        bool isMov = ins[i].id == X86_INS_MOV && d.op_count == 2 && d.operands[0].type == X86_OP_REG && d.operands[0].size == 8;
        if (isMov && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base == X86_REG_RIP
            && (uint32_t)(ins[i].address + ins[i].size + d.operands[1].mem.disp - base) == g) { st[full(d.operands[0].reg)] = at; return; }
        if (isMov && d.operands[1].type == X86_OP_REG) { auto it = st.find(full(d.operands[1].reg));
            if (it != st.end()) { st[full(d.operands[0].reg)] = it->second; return; } }
        cs_regs rr, ww; uint8_t nr = 0, nw = 0;
        if (cs_regs_access(h, &ins[i], rr, &nr, ww, &nw) == CS_ERR_OK) for (uint8_t k = 0; k < nw; ++k) st.erase(full(ww[k]));
        if (ins[i].id == X86_INS_CALL) for (unsigned r : { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11 }) st.erase(full(r));
    };
    // blocks: leaders at the entry, branch targets inside, and after every branch / ret
    std::map<uint32_t, size_t> idxOf; for (size_t i = 0; i < n; ++i) idxOf[(uint32_t)(ins[i].address - base)] = i;
    std::set<size_t> lead{ 0 };
    auto target = [&](size_t i) -> long { cs_x86& d = ins[i].detail->x86;
        if (d.op_count < 1 || d.operands[0].type != X86_OP_IMM) return -1;
        auto it = idxOf.find((uint32_t)(d.operands[0].imm - base)); return it == idxOf.end() ? -1 : (long)it->second; };
    auto isBr = [&](size_t i) { return ins[i].id == X86_INS_JMP || fieldpp::isJcc(ins[i].id) || ins[i].id == X86_INS_RET; };
    for (size_t i = 0; i < n; ++i) if (isBr(i)) { long t = target(i); if (t >= 0) lead.insert((size_t)t); if (i + 1 < n) lead.insert(i + 1); }
    std::vector<size_t> L(lead.begin(), lead.end());
    std::vector<St> in(L.size()); std::vector<char> seen(L.size(), 0); seen[0] = 1;
    auto blockOf = [&](size_t i) { return (size_t)(std::upper_bound(L.begin(), L.end(), i) - L.begin() - 1); };
    for (int pass = 0; pass < 24; ++pass) {
        bool ch = false;
        for (size_t b = 0; b < L.size(); ++b) {
            if (!seen[b]) continue;
            St st = in[b]; size_t last = b + 1 < L.size() ? L[b + 1] : n;
            for (size_t i = L[b]; i < last; ++i) step(i, st);
            std::vector<size_t> succ; size_t e = last - 1;
            if (ins[e].id == X86_INS_JMP) { long t = target(e); if (t >= 0) succ.push_back(blockOf((size_t)t)); }
            else if (ins[e].id != X86_INS_RET) { if (fieldpp::isJcc(ins[e].id)) { long t = target(e); if (t >= 0) succ.push_back(blockOf((size_t)t)); }
                                                  if (last < n) succ.push_back(b + 1); }
            for (size_t sb : succ) { if (!seen[sb]) { seen[sb] = 1; ch = true; }
                for (auto& kv : st) if (!in[sb].count(kv.first)) { in[sb][kv.first] = kv.second; ch = true; } }
        }
        if (!ch) break;
    }
    bool ok = false; auto si = idxOf.find(site);
    if (si != idxOf.end() && want) {
        size_t b = blockOf(si->second); St st = in[b];
        for (size_t i = L[b]; i < si->second; ++i) step(i, st);
        auto it = st.find(full(want)); if (it != st.end()) { ok = true; loadAt = it->second; }
    }
    if (n) cs_free(ins, n);
    cs_close(&h);
    return ok;
}

} // namespace gexplain

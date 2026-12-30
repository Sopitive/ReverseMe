#pragma once
// EmulateVerb.h -- `emulate`: run one function's original bytes under Unicorn with the arguments, memory and
// call results you choose, and report what it did: how it ended, rax, every call with its arguments, every
// byte it wrote outside its frame. The engine is behavecmp's (dc/Sem.h, dc/SemEmu.cpp); calls are recorded,
// not entered.
//
// Included INTO Cli.cpp after GoVerb.h (uses ResolveModuleName, FindModulePath, ResolveFnArg, rmnames, JsonEsc).
//
//   reverseme emulate <module> <fn> [--args A,B,C,D] [--reg NAME=V]... [--mem VA=HEX]... [--str VA=TEXT]...
//                     [--ret K=V]... [--seed N] [--steps N] [--reads] [--json]

namespace emuverb {

inline bool ParseU64(const std::string& s, uint64_t& v) {
    if (s.empty()) return false;
    char* e = nullptr;
    if (s[0] == '-') { long long x = strtoll(s.c_str(), &e, 0); v = (uint64_t)x; }
    else v = strtoull(s.c_str(), &e, 0);
    return e && !*e;
}
inline int RegIndex(std::string n) {
    for (char& c : n) c = (char)tolower((unsigned char)c);
    static const char* k[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    for (int i = 0; i < 16; ++i) if (n == k[i]) return i;
    return -1;
}
inline const char* RegName(int i) {
    static const char* k[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    return i >= 0 && i < 16 ? k[i] : "?";
}

inline int Usage() {
    std::cerr << "usage: reverseme emulate <module> <fn> [--args A,B,C,D] [--reg NAME=V]... [--mem VA=HEX]... [--str VA=TEXT]...\n"
                 "                         [--ret K=V]... [--seed N] [--steps N] [--reads] [--json]\n";
    return rmhelp::UsageHint("emulate");
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false, reads = false;
    dcbridge::EmuIn in;
    auto bad = [&](const std::string& what) { std::cerr << "[ERROR] emulate: " << what << "\n"; return Usage(); };
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--json") json = true;
        else if (a == "--reads") reads = true;
        else if (a == "--dll") dll = next();
        else if (a == "--seed") { if (!ParseU64(next(), in.seed)) return bad("--seed needs a number"); }
        else if (a == "--steps") { if (!ParseU64(next(), in.maxSteps)) return bad("--steps needs a number"); }
        else if (a == "--args") {
            static const int order[] = { 1, 2, 8, 9 };   // rcx rdx r8 r9 (Windows x64)
            std::string list = next(); size_t p = 0; int k = 0;
            while (p <= list.size() && k < 4) {
                size_t q = list.find(',', p); std::string x = list.substr(p, q == std::string::npos ? std::string::npos : q - p);
                if (!x.empty()) { uint64_t v; if (!ParseU64(x, v)) return bad("bad --args value " + x); in.regs.push_back({ order[k], v }); }
                ++k; if (q == std::string::npos) break; p = q + 1;
            }
        } else if (a == "--reg" || a == "--mem" || a == "--str" || a == "--ret") {
            std::string kv = next(); size_t eq = kv.find('=');
            if (eq == std::string::npos) return bad(a + " takes KEY=VALUE");
            std::string k = kv.substr(0, eq), v = kv.substr(eq + 1);
            if (a == "--reg") { int r = RegIndex(k); uint64_t x; if (r < 0 || r == 4) return bad("unknown register " + k + " (rsp is fixed)"); if (!ParseU64(v, x)) return bad("bad value " + v); in.regs.push_back({ r, x }); }
            else if (a == "--ret") { uint64_t n, x; if (!ParseU64(k, n) || !ParseU64(v, x)) return bad("--ret K=V: call index K (0 = first call), value V"); in.rets.push_back({ (int)n, x }); }
            else {
                uint64_t va; if (!ParseU64(k, va)) return bad("bad address " + k);
                std::vector<uint8_t> bytes;
                if (a == "--str") { bytes.assign(v.begin(), v.end()); bytes.push_back(0); }
                else { if (v.size() % 2) return bad("--mem HEX needs whole bytes"); for (size_t j = 0; j < v.size(); j += 2) { unsigned b; if (sscanf(v.c_str() + j, "%2x", &b) != 1) return bad("bad hex " + v); bytes.push_back((uint8_t)b); } }
                in.mem.push_back({ va, bytes });
            }
        } else if (a.size() > 1 && a[0] == '-' && !isdigit((unsigned char)a[1])) return bad("unknown option " + a);
        else pos.push_back(a);
    }
    std::string moduleName, fnTok;
    if (pos.size() == 1 && pos[0].find('+') != std::string::npos) { size_t p = pos[0].find('+'); moduleName = ResolveModuleName(TrimCopy(pos[0].substr(0, p))); fnTok = TrimCopy(pos[0].substr(p + 1)); }
    else if (pos.size() == 2) { moduleName = ResolveModuleName(pos[0]); fnTok = pos[1]; }
    else return Usage();
    std::string path; uint64_t base = 0;
    if (!dll.empty()) { path = WidenUtf8(dll); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint32_t rva = 0;
    if (!ResolveFnArg(moduleName, path, base, fnTok, rva)) return 1;
    std::string pe = WideToUtf8(path);
    dcbridge::EmuOut out; std::string err;
    if (!dcbridge::Emulate(pe, rva, in, out, err)) { std::cerr << "[ERROR] emulate: " << err << "\n"; return 3; }
    const rmnames::Provider& P = rmnames::For(moduleName, pe, base);
    auto where = [&](uint64_t va) -> std::string {
        char b[64];
        if (va >= base && va - base < 0x80000000ull) { uint32_t r = (uint32_t)(va - base); auto e = P.find(r); if (e) return rmnames::Shown(*e);
            snprintf(b, sizeof b, "sub_%llX", (unsigned long long)va); return b; }
        snprintf(b, sizeof b, "0x%llX", (unsigned long long)va); return b;
    };
    auto region = [&](uint64_t a) -> const char* {
        if (a >= out.imageBase && a < out.imageBase + 0x80000000ull) return "image";
        if (a >= out.stackLo && a < out.stackTop + 0x1000) return "stack";
        if (a >= out.teb && a < out.teb + 0x10000) return "teb";
        if (a >= out.heap && a < out.heap + 0x100000000000ull) return "heap";
        return "other";
    };
    auto hex = [](const std::vector<uint8_t>& v, size_t cap) { std::string s; char b[4]; for (size_t i = 0; i < v.size() && i < cap; ++i) { snprintf(b, sizeof b, "%02x", v[i]); s += b; } if (v.size() > cap) s += "..."; return s; };
    if (json) {
        std::ostringstream js; char b[40];
        auto H = [&](uint64_t v) { snprintf(b, sizeof b, "\"0x%llX\"", (unsigned long long)v); return std::string(b); };
        js << "{\"module\":\"" << JsonEsc(moduleName) << "\",\"rva\":" << H(rva) << ",\"name\":\"" << JsonEsc(where(base + rva)) << "\",\"seed\":" << in.seed
           << ",\"end\":\"" << JsonEsc(out.end) << "\",\"why\":\"" << JsonEsc(out.why) << "\",\"rax\":" << H(out.rax) << ",\"xmm0\":" << H(out.xmm0)
           << ",\"in\":{\"rcx\":" << H(out.entry[1]) << ",\"rdx\":" << H(out.entry[2]) << ",\"r8\":" << H(out.entry[8]) << ",\"r9\":" << H(out.entry[9]) << "}"
           << ",\"steps\":" << out.steps << ",\"executed\":" << out.executed << ",\"insns\":" << out.insns << ",\"null_page\":" << (out.nullPage ? "true" : "false") << ",\"calls\":[";
        for (size_t i = 0; i < out.calls.size(); ++i) { auto& c = out.calls[i];
            js << (i ? "," : "") << "{\"ip\":" << H(c.ip) << ",\"target\":" << H(c.target) << ",\"name\":\"" << JsonEsc(c.imp.empty() ? where(c.target) : c.imp) << "\",\"tail\":" << (c.tail ? "true" : "false") << ",\"args\":[";
            for (size_t k = 0; k < c.a.size() && k < 4; ++k) js << (k ? "," : "") << H(c.a[k]);
            js << "]}"; }
        js << "],\"writes\":[";
        for (size_t i = 0; i < out.writes.size(); ++i) js << (i ? "," : "") << "{\"va\":" << H(out.writes[i].first) << ",\"region\":\"" << region(out.writes[i].first) << "\",\"bytes\":\"" << hex(out.writes[i].second, 4096) << "\"}";
        js << "]";
        if (reads) { js << ",\"reads\":["; for (size_t i = 0; i < out.reads.size(); ++i) js << (i ? "," : "") << "{\"va\":" << H(out.reads[i].first) << ",\"size\":" << (int)out.reads[i].second << ",\"region\":\"" << region(out.reads[i].first) << "\"}"; js << "]"; }
        js << "}\n"; std::cout << js.str(); return 0;
    }
    printf("// emulate %s+0x%X %s  (seed %llu; unset registers and memory are seeded values, see `help emulate`)\n", moduleName.c_str(), rva, where(base + rva).c_str(), (unsigned long long)in.seed);
    printf("in:    rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX\n", (unsigned long long)out.entry[1], (unsigned long long)out.entry[2], (unsigned long long)out.entry[8], (unsigned long long)out.entry[9]);
    printf("end:   %s%s%s\n", out.end.c_str(), out.why.empty() ? "" : " -- ", out.why.c_str());
    if (out.end == "Halt" && out.haltTarget) printf("       halted at a call to %s (it does not return)\n", where(out.haltTarget).c_str());
    printf("rax:   0x%llX (%lld)    xmm0: 0x%llX\n", (unsigned long long)out.rax, (long long)out.rax, (unsigned long long)out.xmm0);
    printf("ran:   %llu step(s), %zu of %zu instruction(s) executed%s\n", (unsigned long long)out.steps, out.executed, out.insns, out.nullPage ? "; touched the null page (a real run faults there)" : "");
    printf("calls: %zu\n", out.calls.size());
    for (size_t i = 0; i < out.calls.size(); ++i) { auto& c = out.calls[i];
        printf("  [%zu] +0x%llX %s%s(", i, (unsigned long long)(c.ip - base), c.tail ? "tail " : "", (c.imp.empty() ? where(c.target) : c.imp).c_str());
        for (size_t k = 0; k < c.a.size() && k < 4; ++k) printf("%s0x%llX", k ? ", " : "", (unsigned long long)c.a[k]);
        printf(")\n"); }
    printf("writes: %zu run(s) outside the frame\n", out.writes.size());
    for (auto& w : out.writes) printf("  0x%llX [%s] %zu byte(s): %s\n", (unsigned long long)w.first, region(w.first), w.second.size(), hex(w.second, 64).c_str());
    if (reads) { printf("reads: %zu address(es) outside the frame (first read each)\n", out.reads.size());
        for (auto& r : out.reads) printf("  0x%llX [%s] %d byte(s)\n", (unsigned long long)r.first, region(r.first), (int)r.second); }
    return 0;
}

} // namespace emuverb

#pragma once
// yarascan/YaraVerb.h -- `yara`: scan with YARA rules (vendored libyara 4.5.8, third_party/yara) and generate rules.
//
//   reverseme yara scan <module|file|dir> <rules.yar|rules dir|compiled rules>... [--json] [--recursive] [--timeout S]
//   reverseme yara gen <module|file> <fn|addr>... [--name N] [--loose] [--max-bytes N] [--out F] [--goodware DIR]
//   reverseme yara gen <module|file> --strings [--name N] [--count N] [--out F] [--goodware DIR]
//   reverseme yara check <rules.yar|dir>...
//
// scan: every match with its strings; in a PE, each string match is placed at its RVA / section / function.
// gen <fn>: the function's bytes as a hex string with everything that changes between builds or load addresses
// wildcarded (RIP-relative displacements, call / jump targets, absolute addresses; --loose also struct offsets and large
// immediates). gen --strings: distinctive strings of the file plus pe.imphash(). Every generated rule is compiled and
// scanned against its own sample (it must match); --goodware DIR drops strings found in those files and reports the
// rule's false positives on them.
//
// Included INTO Cli.cpp after crypto/CryptoVerb.h (uses cmtverb::Resolve, ResolveFnArg, rmnames::, pefile::, capstone).
#include "YaraLib.h"   // libyara behind a neutral API (yara.h pulls in <windows.h>; YaraLib.cpp is built natively)

namespace yaraverb {

using yaralib::CompileLog; using yaralib::RuleHit; using yaralib::StrHit;

inline std::string Printable(const std::string& d) {
    if (d.size() >= 4 && d.size() % 2 == 0) {   // UTF-16LE text
        bool wide = true; std::string a;
        for (size_t i = 0; i + 1 < d.size(); i += 2) { unsigned char c = d[i]; if (d[i + 1] || c < 0x20 || c > 0x7E) { wide = false; break; } a += (char)c; }
        if (wide) return "L\"" + a + "\"";
    }
    bool text = !d.empty(); for (unsigned char c : d) if (c < 0x20 && c != '\t' && c != '\r' && c != '\n' && c) text = false; else if (c > 0x7E) text = false;
    if (text) { std::string s = "\""; for (char c : d) s += c ? c : '.'; return s + "\""; }
    std::string s; char t[4]; for (size_t i = 0; i < d.size() && i < 24; ++i) { snprintf(t, sizeof t, "%02X ", (unsigned char)d[i]); s += t; } if (!s.empty()) s.pop_back();
    return s;
}

// file offset -> rva / section / containing function, for PE files
struct PeMap {
    pefile::Pe pe; bool ok = false; uint64_t base = 0; std::vector<std::pair<uint32_t, uint32_t>> fns;
    const rmnames::Provider* names = nullptr;
    bool Load(const std::string& path) {
        std::string err; ok = pefile::Load(path, pe, err); if (!ok) return false;
        base = pe.imageBase;
        if (pe.dir[3][0]) for (uint32_t i = 0, o; i < pe.dir[3][1] / 12; ++i) { if (!pe.off(pe.dir[3][0] + i * 12, o) || !pe.ok(o, 12)) break; uint32_t b = pe.u32(o), e = pe.u32(o + 4); if (e > b) fns.push_back({ b, e }); }
        std::sort(fns.begin(), fns.end()); return true;
    }
    bool Rva(uint64_t off, uint32_t& rva, std::string& sec) const {
        for (auto& s : pe.secs) if (s.rawsize && off >= s.raw && off < (uint64_t)s.raw + s.rawsize) { rva = (uint32_t)(s.va + off - s.raw); sec = std::string(s.name, strnlen(s.name, 8)); return true; }
        return false;
    }
    std::pair<uint32_t, uint32_t> Fn(uint32_t rva) const {
        auto it = std::upper_bound(fns.begin(), fns.end(), std::make_pair(rva, 0xFFFFFFFFu));
        if (it == fns.begin()) return { 0, 0 }; --it; return rva < it->second ? *it : std::make_pair(0u, 0u);
    }
    std::string Name(uint32_t f) const {
        if (names) { auto it = names->best.find(f); if (it != names->best.end()) return rmnames::Shown(it->second); }
        char t[32]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + f)); return t;
    }
};

inline bool ReadAll(const std::string& p, std::vector<uint8_t>& d) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    d.assign(std::istreambuf_iterator<char>(f), {}); return true;
}

// <module|file|dir> -> (display name, path, is module) ; a module name goes through the store's path resolution
inline bool Target(const std::string& tok, std::string& name, std::string& path, std::string& sha, uint64_t& base, bool& isModule) {
    namespace fs = std::filesystem; std::error_code ec;
    if ((tok.find_first_of("/\\") != std::string::npos || fs::is_directory(tok, ec)) && fs::exists(tok, ec)) { name = fs::path(tok).filename().string(); path = tok; isModule = false; return true; }
    std::string wp; isModule = true;
    if (!cmtverb::Resolve(tok, "", name, wp, base, sha)) return false;
    path = WideToUtf8(wp); return true;
}

inline int Scan(const std::vector<std::string>& pos, bool json, bool recursive, int timeout) {
    if (pos.size() < 2) { std::cerr << "usage: reverseme yara scan <module|file|dir> <rules.yar|dir|compiled>... [--json] [--recursive]\n"; return rmhelp::UsageHint("yara"); }
    namespace fs = std::filesystem;
    std::string name, path, sha; uint64_t base = 0; bool isMod = false;
    if (!Target(pos[0], name, path, sha, base, isMod)) return 2;
    CompileLog log; size_t nf = 0;
    void* rules = yaralib::LoadRules({ pos.begin() + 1, pos.end() }, log, nf);
    for (auto& w : log.warnings) std::cerr << "[warning] " << w << "\n";
    if (!rules) { for (auto& e : log.errors) std::cerr << "[ERROR] " << e << "\n"; return 1; }
    std::vector<std::string> files; std::error_code ec;
    if (fs::is_directory(path, ec)) {
        if (recursive) { for (auto& e : fs::recursive_directory_iterator(path, fs::directory_options::skip_permission_denied, ec)) if (e.is_regular_file()) files.push_back(e.path().string()); }
        else for (auto& e : fs::directory_iterator(path, ec)) if (e.is_regular_file()) files.push_back(e.path().string());
        std::sort(files.begin(), files.end());
    } else files.push_back(path);
    rmjson::Array jfiles; size_t matched = 0, total = 0;
    if (!json) printf("// yara %s  (%zu rule file(s), %zu file(s) to scan)\n", name.c_str(), nf, files.size());
    for (auto& f : files) {
        std::vector<uint8_t> d; if (!ReadAll(f, d)) continue; ++total;
        std::vector<RuleHit> hits;
        std::string serr;
        if (!yaralib::Scan(rules, d.data(), d.size(), timeout, hits, serr)) std::cerr << "[warning] " << f << ": scan stopped (" << serr << ")\n";
        if (hits.empty()) continue;
        ++matched;
        PeMap pm; bool pe = pm.Load(f); if (pe && isMod) { pm.names = &rmnames::For(name, path, base); }
        rmjson::Array jr;
        if (!json) printf("\n%s\n", f.c_str());
        for (auto& h : hits) {
            std::string tags; for (auto& t : h.tags) tags += (tags.empty() ? "" : " ") + t;
            if (!json) {
                printf("  %s%s%s%s\n", h.ns.empty() || h.ns == "default" ? "" : (h.ns + ":").c_str(), h.rule.c_str(), tags.empty() ? "" : "  [", tags.empty() ? "" : (tags + "]").c_str());
                for (auto& m : h.meta) if (m.first == "description" || m.first == "author" || m.first == "reference") printf("      %s: %s\n", m.first.c_str(), m.second.c_str());
            }
            rmjson::Array js;
            for (auto& s : h.strings) {
                uint32_t rva = 0; std::string sec, fn; bool hasRva = pe && pm.Rva(s.off, rva, sec);
                if (hasRva) { auto F = pm.Fn(rva); if (F.first) fn = pm.Name(F.first); }
                if (json) { rmjson::Object o; char t[24]; o["id"] = s.id; snprintf(t, sizeof t, "0x%llX", (unsigned long long)s.off); o["offset"] = t; o["length"] = (double)s.len;
                    if (hasRva) { snprintf(t, sizeof t, "0x%llX", (unsigned long long)(pm.base + rva)); o["va"] = t; o["section"] = sec; o["function"] = fn; }
                    o["data"] = Printable(s.data); js.push_back(o); }
                else printf("      %-12s file+0x%-8llX %s%s%s  %s\n", s.id.c_str(), (unsigned long long)s.off,
                            hasRva ? ("0x" + [&] { char t[24]; snprintf(t, sizeof t, "%llX", (unsigned long long)(pm.base + rva)); return std::string(t); }() + " " + sec).c_str() : "",
                            fn.empty() ? "" : " in ", fn.c_str(), Printable(s.data).c_str());
            }
            if (json) { rmjson::Object o; o["namespace"] = h.ns; o["rule"] = h.rule; rmjson::Array tg; for (auto& t : h.tags) tg.push_back(t); o["tags"] = tg;
                rmjson::Object mo; for (auto& m : h.meta) mo[m.first] = m.second; o["meta"] = mo; o["strings"] = js; jr.push_back(o); }
        }
        if (json) { rmjson::Object o; o["file"] = f; o["matches"] = jr; jfiles.push_back(o); }
    }
    yaralib::Destroy(rules);
    if (json) { rmjson::Object o; o["target"] = name; o["rule_files"] = (double)nf; o["scanned"] = (double)total; o["matched"] = (double)matched; o["files"] = jfiles; printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str()); }
    else printf("\n%zu of %zu file(s) matched\n", matched, total);
    return 0;
}

// ---------------------------------------------------------------------------------------------------- generation
inline std::string Ident(std::string s) {
    for (auto& c : s) if (!isalnum((unsigned char)c) && c != '_') c = '_';
    if (s.empty() || isdigit((unsigned char)s[0])) s = "r_" + s;
    return s.substr(0, 120);
}
inline std::string YaraStr(const std::string& s) {
    std::string o; for (unsigned char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c < 0x20 || c > 0x7E) { char t[8]; snprintf(t, sizeof t, "\\x%02X", c); o += t; } else o += (char)c; }
    return o;
}

// one function's bytes with position-dependent fields wildcarded; "" when it cannot be decoded
inline std::string FunctionHex(const pefile::Pe& pe, uint32_t rva, uint32_t len, bool loose, size_t maxBytes, size_t& used, size_t& wild) {
    used = wild = 0; uint32_t off; if (!pe.off(rva, off) || !pe.ok(off, 1)) return "";
    len = (uint32_t)std::min<uint64_t>(len, pe.d.size() - off); len = (uint32_t)std::min<size_t>(len, maxBytes);
    csh h = 0; if (cs_open(CS_ARCH_X86, pe.pe32plus ? CS_MODE_64 : CS_MODE_32, &h) != CS_ERR_OK) return "";
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::vector<int> b; uint32_t o = 0; const uint64_t lo = pe.imageBase, hi = pe.imageBase + 0x80000000ull;
    while (o < len) {
        cs_insn* in = nullptr;
        if (cs_disasm(h, &pe.d[off + o], len - o, pe.imageBase + rva + o, 1, &in) != 1) break;
        const cs_insn& I = in[0]; const cs_x86& X = I.detail->x86;
        std::vector<int> v(I.bytes, I.bytes + I.size);
        auto mask = [&](int at, int n) { for (int k = at; k < at + n && k < (int)v.size(); ++k) if (k >= 0 && v[k] >= 0) { v[k] = -1; } };
        bool relBranch = false;
        for (int k = 0; k < X.op_count; ++k) {
            const cs_x86_op& op = X.operands[k];
            if (op.type == X86_OP_MEM) {
                bool rip = op.mem.base == X86_REG_RIP, absAddr = (uint64_t)(uint32_t)op.mem.disp >= lo && (uint64_t)(uint32_t)op.mem.disp < hi && !pe.pe32plus;
                bool imgRel = pe.pe32plus && op.mem.index != X86_REG_INVALID && op.mem.disp >= 0x1000 && (uint64_t)op.mem.disp < (uint64_t)pe.u32(pe.nt + 24 + 56);
                if ((rip || absAddr || imgRel || (loose && op.mem.disp != 0)) && X.encoding.disp_size) mask(X.encoding.disp_offset, X.encoding.disp_size);
            } else if (op.type == X86_OP_IMM) {
                bool isAddr = (uint64_t)op.imm >= lo && (uint64_t)op.imm < hi;
                if (cs_insn_group(h, &I, CS_GRP_JUMP) || cs_insn_group(h, &I, CS_GRP_CALL)) relBranch = true;
                if ((isAddr || (loose && (op.imm > 0xFFFF || op.imm < -0xFFFF))) && X.encoding.imm_size && !relBranch) mask(X.encoding.imm_offset, X.encoding.imm_size);
            }
        }
        // rel8/rel32 targets: everything after the opcode is the offset (call/jmp/jcc imm)
        if (relBranch && X.encoding.imm_size) {
            bool shortJcc = I.size == 2 && X.encoding.imm_size == 1;
            if (!shortJcc || loose) mask(X.encoding.imm_offset, X.encoding.imm_size);   // short jumps inside a function are stable
        }
        for (int x : v) { b.push_back(x); if (x < 0) ++wild; }
        o += I.size; cs_free(in, 1);
    }
    cs_close(&h);
    while (!b.empty() && b.back() < 0) b.pop_back();
    size_t s0 = 0; while (s0 < b.size() && b[s0] < 0) ++s0;
    used = b.size() - s0;
    std::string out; char t[4];
    for (size_t i = s0; i < b.size(); ++i) { if (i > s0) out += (i - s0) % 16 ? " " : "\n              "; if (b[i] < 0) out += "??"; else { snprintf(t, sizeof t, "%02X", b[i]); out += t; } }
    return out;
}

// printable ASCII / UTF-16LE strings of a file (offset, text, wide)
struct FStr { uint32_t off; std::string s; bool wide; };
inline std::vector<FStr> FileStrings(const std::vector<uint8_t>& d, size_t minLen) {
    std::vector<FStr> v; auto pr = [](uint8_t c) { return c >= 0x20 && c < 0x7F; };
    for (size_t i = 0; i < d.size();) { size_t j = i; while (j < d.size() && pr(d[j])) ++j; if (j - i >= minLen) v.push_back({ (uint32_t)i, std::string((const char*)&d[i], j - i), false }); i = j + 1; }
    for (size_t i = 0; i + 1 < d.size();) { size_t j = i; std::string s; while (j + 1 < d.size() && pr(d[j]) && d[j + 1] == 0) { s += (char)d[j]; j += 2; } if (s.size() >= minLen) v.push_back({ (uint32_t)i, s, true }); i = j > i ? j : i + 1; }
    return v;
}
// how distinctive a string is: positive = worth a rule
inline int Score(const std::string& s, const std::set<std::string>& importNames) {
    static const char* kCommon[] = { "This program cannot be run in DOS mode", "Microsoft", "Visual C++", "bad allocation", "string too long", "invalid string position",
        "vector too long", "bad array new length", "Unknown exception", "bad exception", "ios_base", "iostream", "<assembly", "xmlns", "requestedExecutionLevel", "asInvoker",
        "!This program", "GetProcAddress", "LoadLibrary", "KERNEL32", "kernel32", "USER32", "ntdll", "mscoree", "CorExitProcess", "FlsAlloc", "InitializeCriticalSection",
        "api-ms-win", "ext-ms-win", "Runtime Error", "R6016", "R6030", "__based(", "__cdecl", "__stdcall", "__thiscall", "__fastcall", "`vftable'", "`vbtable'", ".?AV", "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "constructor iterator'", "destructor iterator'", "`eh vector", "`vector ", "`managed vector", "`local static", "`dynamic ", "`anonymous namespace'", "`placement delete", "`string'", "`RTTI ", ".?AVtype_info@@", ".?AVexception@std", ".?AVbad_", "std::", "basic_string", "Copyright", "(null)", "invalid argument", "permission denied", "no such file", "resource unavailable", "operation not permitted", "SunMonTueWedThuFriSat", "JanFebMar" };
    if (importNames.count(s)) return -100;
    for (auto* c : kCommon) if (s.find(c) != std::string::npos) return -50;
    int alpha = 0, digit = 0, other = 0, upperRun = 0, maxRun = 0; char prev = 0; int repeats = 0;
    for (char c : s) { if (isalpha((unsigned char)c)) ++alpha; else if (isdigit((unsigned char)c)) ++digit; else ++other; if (c == prev) ++repeats; prev = c;
        upperRun = isupper((unsigned char)c) ? upperRun + 1 : 0; maxRun = std::max(maxRun, upperRun); }
    if (alpha < (int)s.size() / 3 || repeats > (int)s.size() / 3) return -10;
    int sc = std::min<int>((int)s.size(), 40);
    if (s.compare(0, 3, ".?A") == 0) sc -= 12;   // RTTI type names: specific to the code base, but shared by every build of it and its libraries
    std::string l = s; for (auto& c : l) c = (char)tolower((unsigned char)c);
    for (const char* k : { "http", "https", ".php", ".exe", ".dll", ".bat", ".ps1", "\\\\", "hkey_", "software\\", "currentversion", "mutex", "global\\", "user-agent", "mozilla/", "cmd.exe", "powershell", ".pdb", "%s", "%d", "password", "token", "config", "\\appdata", "temp\\", "@" })
        if (l.find(k) != std::string::npos) sc += 15;
    if (s.find(' ') != std::string::npos && alpha > 12) sc += 5;   // a message
    return sc;
}

inline int Gen(const std::vector<std::string>& pos, const std::string& ruleName, bool strMode, bool loose, size_t maxBytes, size_t count, const std::string& out, const std::string& goodware) {
    if (pos.empty() || (!strMode && pos.size() < 2)) { std::cerr << "usage: reverseme yara gen <module|file> <fn|addr>... | --strings  [--name N] [--out F] [--goodware DIR]\n"; return rmhelp::UsageHint("yara"); }
    std::string name, path, sha; uint64_t base = 0; bool isMod = false;
    if (!Target(pos[0], name, path, sha, base, isMod)) return 2;
    std::vector<uint8_t> d; if (!ReadAll(path, d)) { std::cerr << "[ERROR] cannot read " << path << "\n"; return 3; }
    PeMap pm; if (!pm.Load(path)) { std::cerr << "[ERROR] " << path << " is not a PE file\n"; return 3; }
    if (isMod) pm.names = &rmnames::For(name, path, base); else base = pm.base;
    if (sha.empty()) sha = rm_sha256_hex(d.data(), d.size());
    // goodware: whole files, capped, to drop strings that are not specific
    std::vector<std::vector<uint8_t>> good; std::vector<std::string> goodNames;
    if (!goodware.empty()) {
        namespace fs = std::filesystem; std::error_code ec; size_t total = 0;
        for (auto& e : fs::recursive_directory_iterator(goodware, fs::directory_options::skip_permission_denied, ec)) {
            if (!e.is_regular_file() || e.file_size(ec) > (64u << 20) || total > (2048ull << 20)) continue;
            std::vector<uint8_t> g; if (ReadAll(e.path().string(), g)) { total += g.size(); good.push_back(std::move(g)); goodNames.push_back(e.path().string()); }
        }
    }
    auto inGood = [&](const std::string& s, bool wide) {
        std::string pat = s; if (wide) { pat.clear(); for (char c : s) { pat += c; pat += '\0'; } }
        for (auto& g : good) if (std::search(g.begin(), g.end(), pat.begin(), pat.end()) != g.end()) return true;
        return false;
    };
    std::string rn = Ident(ruleName.empty() ? (strMode ? name + "_strings" : name + "_code") : ruleName);
    std::string meta = "    meta:\n        description = \"generated by ReverseMe from " + YaraStr(name) + "\"\n        sample_sha256 = \"" + sha + "\"\n        date = \"" + annot::NowStamp().substr(0, 10) + "\"\n        generator = \"ReverseMe yara gen\"\n";
    std::string strings, cond; std::vector<std::string> notes;
    if (!strMode) {
        int k = 0;
        for (size_t i = 1; i < pos.size(); ++i) {
            uint32_t rva = 0; std::string wp = WidenUtf8(path);
            if (isMod) { if (!ResolveFnArg(name, wp, base, pos[i], rva)) return 1; }
            else { uint64_t v = strtoull(pos[i].c_str(), nullptr, 16); rva = (uint32_t)(v >= pm.base ? v - pm.base : v); }
            auto F = pm.Fn(rva); uint32_t start = F.first ? F.first : rva, len = F.first ? F.second - F.first : 0;
            if (!len) {   // no .pdata: up to the first ret / int3 padding
                uint32_t o; if (!pm.pe.off(rva, o)) { std::cerr << "[ERROR] 0x" << std::hex << rva << std::dec << " is not in the file\n"; return 1; }
                len = 0; while (o + len < d.size() && len < 4096) { uint8_t c = d[o + len]; ++len; if (c == 0xC3 && (o + len >= d.size() || d[o + len] == 0xCC || d[o + len] == 0x90)) break; }
            }
            size_t used, wild; std::string hex = FunctionHex(pm.pe, start, len, loose, maxBytes, used, wild);
            if (used < 16) { std::cerr << "[ERROR] " << pos[i] << ": too few stable bytes for a rule (" << used << ")\n"; return 1; }
            char hdr[200]; snprintf(hdr, sizeof hdr, "        // %s @ 0x%llX: %zu bytes, %zu wildcarded%s\n", pm.Name(start).c_str(), (unsigned long long)(pm.base + start), used, wild, len > maxBytes ? " (truncated, --max-bytes)" : "");
            strings += hdr + std::string("        $f") + std::to_string(k++) + " = { " + hex + " }\n";
            meta += "        function_" + std::to_string(k - 1) + " = \"" + YaraStr(pm.Name(start)) + " 0x" + [&] { char t[24]; snprintf(t, sizeof t, "%llX", (unsigned long long)(pm.base + start)); return std::string(t); }() + "\"\n";
        }
        cond = "uint16(0) == 0x5A4D and all of ($f*)";
    } else {
        std::set<std::string> imports;
        // import names: the strings an import table holds are never distinctive
        { const uint32_t tsz = pm.pe.pe32plus ? 8 : 4; uint32_t r = pm.pe.dir[1][0];
          for (int i = 0; r && i < 4096; ++i, r += 20) { uint32_t o; if (!pm.pe.off(r, o) || !pm.pe.ok(o, 20)) break; uint32_t oft = pm.pe.u32(o), nm = pm.pe.u32(o + 12), ft = pm.pe.u32(o + 16); if (!oft && !nm && !ft) break;
            uint32_t no; if (pm.pe.off(nm, no)) imports.insert(std::string((const char*)&d[no], strnlen((const char*)&d[no], std::min<size_t>(256, d.size() - no))));
            for (uint32_t t = oft ? oft : ft, j = 0; j < 20000; ++j, t += tsz) { uint32_t to; if (!pm.pe.off(t, to) || !pm.pe.ok(to, tsz)) break; uint64_t v = tsz == 8 ? ((uint64_t)pm.pe.u32(to + 4) << 32 | pm.pe.u32(to)) : pm.pe.u32(to); if (!v) break;
                if (v >> (tsz * 8 - 1)) continue; uint32_t so; if (pm.pe.off((uint32_t)(v & 0x7FFFFFFF) + 2, so)) imports.insert(std::string((const char*)&d[so], strnlen((const char*)&d[so], std::min<size_t>(256, d.size() - so)))); } } }
        auto all = FileStrings(d, 8);
        uint32_t sigOff = pm.pe.dir[4][0] && pm.pe.dir[4][1] ? pm.pe.dir[4][0] : 0xFFFFFFFF;
        std::vector<std::pair<int, FStr>> cand; std::set<std::string> seen;
        size_t droppedGood = 0;
        for (auto& f : all) {
            if (f.off >= sigOff || f.s.size() > 200 || seen.count(f.s)) continue;
            int sc = Score(f.s, imports); if (sc <= 12) continue;
            seen.insert(f.s);
            if (!good.empty() && inGood(f.s, f.wide)) { ++droppedGood; continue; }
            cand.push_back({ sc, f });
        }
        std::stable_sort(cand.begin(), cand.end(), [](auto& a, auto& b) { return a.first > b.first; });
        if (cand.size() > count) cand.resize(count);
        if (cand.size() < 3) { std::cerr << "[ERROR] fewer than 3 distinctive strings found (" << cand.size() << "); try a function rule: yara gen <module> <fn>\n"; return 1; }
        int k = 0;
        for (auto& [sc, f] : cand) strings += "        $s" + std::to_string(k++) + " = \"" + YaraStr(f.s) + "\"" + (f.wide ? " wide" : " ascii") + "\n";
        // imphash with our own MD5 (triage's computation, = pefile / VirusTotal)
        triage::Report tr; std::string err; triage::Analyse(path, tr, 0, 0, err);
        size_t need = std::max<size_t>(2, (cand.size() * 6 + 9) / 10);
        cond = "uint16(0) == 0x5A4D and filesize < " + std::to_string((d.size() * 2 + 1023) / 1024) + "KB and (" + std::to_string(need) + " of ($s*)";
        if (!tr.imphash.empty()) { cond += " or pe.imphash() == \"" + tr.imphash + "\""; meta += "        imphash = \"" + tr.imphash + "\"\n"; }
        cond += ")";
        if (!good.empty()) notes.push_back(std::to_string(droppedGood) + " candidate string(s) dropped: also in the goodware set");
    }
    std::string rule = (strMode ? "import \"pe\"\n\n" : "") + std::string("rule ") + rn + "\n{\n" + meta + "    strings:\n" + strings + "    condition:\n        " + cond + "\n}\n";
    // verify: compiles, matches its own sample, and (with --goodware) count false positives
    CompileLog log; void* r = yaralib::CompileString(rule, log);
    if (!r) { std::cerr << "[ERROR] the generated rule does not compile:\n"; for (auto& e : log.errors) std::cerr << "  " << e << "\n"; std::cerr << rule; return 1; }
    std::vector<RuleHit> self; std::string serr; yaralib::Scan(r, d.data(), d.size(), 60, self, serr);
    size_t fp = 0; std::vector<std::string> fpFiles;
    for (size_t i = 0; i < good.size(); ++i) { std::vector<RuleHit> h; yaralib::Scan(r, good[i].data(), good[i].size(), 60, h, serr); if (!h.empty()) { ++fp; if (fpFiles.size() < 10) fpFiles.push_back(goodNames[i]); } }
    yaralib::Destroy(r);
    if (!out.empty()) { std::ofstream f(out); f << rule; if (!f) { std::cerr << "[ERROR] cannot write " << out << "\n"; return 1; } }
    else printf("%s", rule.c_str());
    fprintf(stderr, "// verified: compiles; %s its own sample%s\n", self.empty() ? "does NOT match" : "matches", out.empty() ? "" : (", written to " + out).c_str());
    if (!good.empty()) { fprintf(stderr, "// goodware: %zu file(s) scanned, %zu false positive(s)\n", good.size(), fp); for (auto& f : fpFiles) fprintf(stderr, "//   matches %s\n", f.c_str()); }
    for (auto& n : notes) fprintf(stderr, "// %s\n", n.c_str());
    return self.empty() ? 1 : 0;
}

inline int Run(int argc, char** argv) {
    if (!yaralib::Init()) { std::cerr << "[ERROR] libyara failed to initialise\n"; return 4; }
    std::vector<std::string> pos; bool json = false, rec = false, strMode = false, loose = false; int timeout = 120;
    std::string name, out, good; size_t maxBytes = 1024, count = 20;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--recursive" || a == "-r") rec = true; else if (a == "--strings") strMode = true; else if (a == "--loose") loose = true;
        else if (a == "--timeout" && i + 1 < argc) timeout = atoi(argv[++i]); else if (a == "--name" && i + 1 < argc) name = argv[++i];
        else if (a == "--out" && i + 1 < argc) out = argv[++i]; else if (a == "--goodware" && i + 1 < argc) good = argv[++i];
        else if (a == "--max-bytes" && i + 1 < argc) maxBytes = (size_t)std::max(32, atoi(argv[++i])); else if (a == "--count" && i + 1 < argc) count = (size_t)std::max(3, atoi(argv[++i]));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] yara: unknown option " << a << "\n"; return rmhelp::UsageHint("yara"); }
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme yara scan|gen|check ...\n"; return rmhelp::UsageHint("yara"); }
    std::string sub = pos[0]; pos.erase(pos.begin());
    if (sub == "scan") return Scan(pos, json, rec, timeout);
    if (sub == "gen") return Gen(pos, name, strMode, loose, maxBytes, count, out, good);
    if (sub == "check") {
        if (pos.empty()) return rmhelp::UsageHint("yara");
        CompileLog log; size_t nf = 0; void* r = yaralib::LoadRules(pos, log, nf);
        for (auto& w : log.warnings) printf("warning: %s\n", w.c_str());
        for (auto& e : log.errors) printf("error:   %s\n", e.c_str());
        if (!r) return 1;
        int n = yaralib::CountRules(r);
        printf("ok: %d rule(s) from %zu file(s)\n", n, nf); yaralib::Destroy(r); return 0;
    }
    return rmhelp::UnknownSub("yara", sub, { "scan", "gen", "check" }, "reverseme yara scan|gen|check");
}

} // namespace yaraverb

#pragma once
// PatchVerb.h -- `patch` / `patches`: change bytes of a binary the way IDA's Edit > Patch program and x64dbg's
// patch manager do. Patches are recorded in the store (never written to the analysed file) and `patch apply` writes a
// patched COPY, with the PE checksum recomputed and the Authenticode signature handled explicitly.
//
// Included INTO Cli.cpp after CommentsVerb.h (uses cmtverb::Resolve, ResolveAddrArg, annot::, JsonEsc).
//
//   reverseme patch <module> <addr> bytes <hex...>          replace bytes (data or code)
//   reverseme patch <module> <addr> asm "<insn>[; <insn>]"   assemble; pads to the next instruction boundary with NOPs
//   reverseme patch <module> <addr> nop [N]                  NOP out N instructions (default 1)
//   reverseme patch <module> <addr> undo                     remove the patch that covers <addr>
//   reverseme patch <module> undo --all
//   reverseme patch <module> apply --out FILE [--strip-signature] [--no-checksum] [--force]
//   reverseme patches <module> [--json]
//
// STORE. <annotations dir>/patches/<sha16>.jsonl, append-only, one object per line {rva, old, new, kind, text, by,
// ts}; an empty `new` removes the patch at that rva. The file is keyed by the ORIGINAL file's SHA-256, so patches can
// never be applied to a different build by accident.
#include <capstone/capstone.h>
#include "PeFile.h"
#include "live/Asm.h"

namespace patchverb {

struct Patch { uint32_t rva = 0; std::vector<uint8_t> oldB, newB; std::string kind, text, by, ts; };

inline std::string StorePath(const std::string& sha) { return annot::StoreRoot() + "/patches/" + sha.substr(0, 16) + ".jsonl"; }
inline std::string Hex(const std::vector<uint8_t>& b, const char* sep = "") {
    std::string s; char t[4];
    for (size_t i = 0; i < b.size(); ++i) { snprintf(t, sizeof t, "%02X", b[i]); if (i && *sep) s += sep; s += t; }
    return s;
}
inline bool ParseHexBytes(const std::string& in, std::vector<uint8_t>& out) {
    std::string h; for (char c : in) { if (isxdigit((unsigned char)c)) h += c; else if (c == ' ' || c == ',' || c == '\t') continue; else if (c == 'x' || c == 'X') { if (!h.empty() && h.back() == '0') h.pop_back(); } else return false; }
    if (h.empty() || h.size() % 2) return false;
    for (size_t i = 0; i < h.size(); i += 2) out.push_back((uint8_t)strtoul(h.substr(i, 2).c_str(), nullptr, 16));
    return true;
}

inline std::map<uint32_t, Patch> Load(const std::string& sha) {
    std::map<uint32_t, Patch> out; std::ifstream f(StorePath(sha)); std::string line;
    while (std::getline(f, line)) {
        rmjson::Value v; std::string err; if (line.empty() || !rmjson::Parse(line, v, err)) continue;
        Patch p; p.rva = (uint32_t)strtoul(v["rva"].str().c_str(), nullptr, 16);
        ParseHexBytes(v["old"].str(), p.oldB); ParseHexBytes(v["new"].str(), p.newB);
        p.kind = v["kind"].str(); p.text = v["text"].str(); p.by = v["by"].str(); p.ts = v["ts"].str();
        if (p.newB.empty()) out.erase(p.rva); else out[p.rva] = p;
    }
    return out;
}
inline bool Append(const std::string& sha, const Patch& p) {
    annot::EnsureDir(annot::StoreRoot() + "/patches");
    std::ofstream f(StorePath(sha), std::ios::app); if (!f) return false;
    char rv[16]; snprintf(rv, sizeof rv, "0x%X", p.rva);
    f << "{\"rva\":\"" << rv << "\",\"old\":\"" << Hex(p.oldB) << "\",\"new\":\"" << Hex(p.newB) << "\",\"kind\":\"" << JsonEsc(p.kind)
      << "\",\"text\":\"" << JsonEsc(p.text) << "\",\"by\":\"" << JsonEsc(p.by) << "\",\"ts\":\"" << p.ts << "\"}\n";
    return (bool)f;
}

struct Img {
    pefile::Pe pe;
    // file bytes at an rva, only when all n bytes are in one section's raw data (or the headers)
    bool At(uint32_t rva, uint32_t n, uint32_t& off) const {
        if (!pe.off(rva, off) || !pe.ok(off, n)) return false;
        for (auto& s : pe.secs) if (rva >= s.va && rva < s.va + std::max(s.vsize, s.rawsize)) return rva - s.va + n <= s.rawsize;
        return true;   // headers
    }
};

inline csh Cs() { static csh h = 0; static bool init = false; if (!init) { init = true; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) h = 0; } return h; }
struct Insn { uint32_t len = 0; std::string text; };
inline Insn Decode(const uint8_t* p, size_t n, uint64_t va) {
    Insn r; cs_insn* in = nullptr; csh h = Cs();
    if (h && cs_disasm(h, p, n, va, 1, &in) == 1) { r.len = in[0].size; r.text = std::string(in[0].mnemonic) + (in[0].op_str[0] ? " " : "") + in[0].op_str; cs_free(in, 1); }
    return r;
}
inline std::string DisasmAll(const std::vector<uint8_t>& b, uint64_t va) {
    std::string s; size_t o = 0;
    while (o < b.size()) { Insn i = Decode(b.data() + o, b.size() - o, va + o); if (!i.len) { s += (s.empty() ? "" : "; ") + std::string("db ") + Hex({ b.begin() + o, b.end() }, " "); break; } s += (s.empty() ? "" : "; ") + i.text; o += i.len; }
    return s;
}

inline int Usage() {
    std::cerr << "usage: reverseme patch <module> <addr> bytes <hex...> | asm \"<insn>[; <insn>]\" | nop [N] | undo\n"
                 "       reverseme patch <module> undo --all\n"
                 "       reverseme patch <module> apply --out FILE [--strip-signature] [--no-checksum] [--force]\n"
                 "       reverseme patches <module> [--json]\n";
    return rmhelp::UsageHint("patch");
}

inline int Apply(const std::string& path, const std::string& sha, const std::string& out, bool strip, bool checksum, bool force, bool json) {
    auto ps = Load(sha);
    if (ps.empty()) { std::cerr << "[ERROR] no patches recorded for this file (reverseme patches <module>)\n"; return 1; }
    namespace fs = std::filesystem;
    std::error_code ec;
    if (out.empty()) { std::cerr << "[ERROR] apply needs --out FILE (the original is never modified)\n"; return Usage(); }
    if (fs::exists(out, ec) && fs::equivalent(out, path, ec)) { std::cerr << "[ERROR] --out is the analysed file itself; write a copy\n"; return 1; }
    if (fs::exists(out, ec) && !force) { std::cerr << "[ERROR] " << out << " exists; --force to overwrite\n"; return 1; }
    Img im; std::string err; if (!pefile::Load(path, im.pe, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    auto& d = im.pe.d;
    int applied = 0; std::vector<std::string> notes;
    for (auto& [rva, p] : ps) {
        uint32_t off; if (!im.At(rva, (uint32_t)p.newB.size(), off)) { std::cerr << "[ERROR] patch at rva 0x" << std::hex << rva << std::dec << " is not in the file's data\n"; return 1; }
        if (!std::equal(p.oldB.begin(), p.oldB.end(), d.begin() + off)) { std::cerr << "[ERROR] the bytes at rva 0x" << std::hex << rva << std::dec << " are not the ones the patch was made against\n"; return 1; }
        std::copy(p.newB.begin(), p.newB.end(), d.begin() + off); ++applied;
    }
    const uint32_t opt = im.pe.nt + 24, secDir = opt + (im.pe.pe32plus ? 112 : 96) + 4 * 8;
    bool signedFile = im.pe.dir[4][0] && im.pe.dir[4][1];
    if (signedFile && strip) {
        uint32_t co = im.pe.dir[4][0], cs = im.pe.dir[4][1];
        if ((uint64_t)co + cs >= d.size() && co <= d.size()) d.resize(co);    // the table is at the end: drop it
        else notes.push_back("certificate table is not at the end of the file: entry cleared, bytes left in place");
        memset(&d[secDir], 0, 8);
        notes.push_back("Authenticode signature removed");
    } else if (signedFile) notes.push_back("the file was signed: the signature no longer matches the patched bytes (--strip-signature removes it)");
    uint32_t oldSum = im.pe.u32(opt + 64), newSum = oldSum;
    if (checksum) {
        // PE checksum over the patched bytes (triage::PeChecksum, inlined: that header is included later)
        uint64_t sum = 0; size_t n = d.size(), cso = opt + 64;
        for (size_t i = 0; i + 1 < n; i += 2) { if (i == cso || i == cso + 2) continue; sum += (uint32_t)(d[i] | d[i + 1] << 8); sum = (sum & 0xFFFF) + (sum >> 16); }
        if (n & 1) { sum += d[n - 1]; sum = (sum & 0xFFFF) + (sum >> 16); }
        sum = (sum & 0xFFFF) + (sum >> 16); newSum = (uint32_t)(sum + n);
        memcpy(&d[cso], &newSum, 4);
    }
    { std::ofstream f(out, std::ios::binary | std::ios::trunc); if (!f || !f.write((const char*)d.data(), (std::streamsize)d.size())) { std::cerr << "[ERROR] cannot write " << out << "\n"; return 1; } }
    if (json) {
        rmjson::Object o; o["out"] = out; o["applied"] = applied; o["checksum"] = (double)newSum; o["signed"] = signedFile; o["signature_removed"] = signedFile && strip;
        rmjson::Array a; for (auto& n : notes) a.push_back(n); o["notes"] = a; printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str());
    } else {
        printf("wrote %s: %d patch(es) applied", out.c_str(), applied);
        if (checksum) printf(", checksum 0x%08X -> 0x%08X", oldSum, newSum);
        printf("\n"); for (auto& n : notes) printf("note: %s\n", n.c_str());
    }
    return 0;
}

inline int List(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else pos.push_back(a); }
    if (pos.size() != 1) return Usage();
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    auto ps = Load(sha);
    if (json) {
        rmjson::Array a;
        for (auto& [rva, p] : ps) { rmjson::Object o; char rv[24]; snprintf(rv, sizeof rv, "0x%X", rva); o["rva"] = rv; snprintf(rv, sizeof rv, "0x%llX", (unsigned long long)(base + rva)); o["va"] = rv;
            o["old"] = Hex(p.oldB, " "); o["new"] = Hex(p.newB, " "); o["size"] = (double)p.newB.size(); o["kind"] = p.kind; o["text"] = p.text;
            o["old_asm"] = DisasmAll(p.oldB, base + rva); o["new_asm"] = DisasmAll(p.newB, base + rva); o["by"] = p.by; o["ts"] = p.ts; a.push_back(o); }
        rmjson::Object o; o["module"] = modName; o["patches"] = a; printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str()); return 0;
    }
    printf("// patches %s  (%zu)\n", modName.c_str(), ps.size());
    for (auto& [rva, p] : ps) {
        printf("0x%llX  rva 0x%X  %zu byte(s)  %s  by %s %s\n", (unsigned long long)(base + rva), rva, p.newB.size(), p.kind.c_str(), p.by.c_str(), p.ts.c_str());
        printf("    was  %-40s %s\n", Hex(p.oldB, " ").c_str(), p.kind == "bytes" ? "" : DisasmAll(p.oldB, base + rva).c_str());
        printf("    now  %-40s %s\n", Hex(p.newB, " ").c_str(), p.kind == "bytes" ? "" : DisasmAll(p.newB, base + rva).c_str());
    }
    if (ps.empty()) printf("(none)\n");
    return 0;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, by = "user", out; bool json = false, all = false, strip = false, nochk = false, force = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--all") all = true; else if (a == "--strip-signature") strip = true;
        else if (a == "--no-checksum") nochk = true; else if (a == "--force") force = true;
        else if (a == "--out" && i + 1 < argc) out = argv[++i]; else if (a == "--by" && i + 1 < argc) by = argv[++i];
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else pos.push_back(a); }
    if (pos.size() < 2) return Usage();
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    std::string fpath = WideToUtf8(path);
    if (pos[1] == "apply") return Apply(fpath, sha, out, strip, !nochk, force, json);
    if (pos[1] == "undo" && all) {
        auto ps = Load(sha); for (auto& [rva, p] : ps) { Patch z; z.rva = rva; z.by = by; z.ts = annot::NowStamp(); Append(sha, z); }
        printf("removed %zu patch(es)\n", ps.size()); return 0;
    }
    if (pos.size() < 3) return Usage();
    uint64_t va = 0; if (!ResolveAddrArg(modName, path, base, pos[1], va)) return 1;
    uint32_t rva = (uint32_t)(va - base);
    std::string op = pos[2];
    auto ps = Load(sha);
    if (op == "undo") {
        for (auto& [r, p] : ps) if (rva >= r && rva < r + p.newB.size()) {
            Patch z; z.rva = r; z.by = by; z.ts = annot::NowStamp();
            if (!Append(sha, z)) { std::cerr << "[ERROR] cannot write the patch store\n"; return 1; }
            printf("removed the patch at 0x%llX (%zu bytes)\n", (unsigned long long)(base + r), p.newB.size()); return 0;
        }
        std::cerr << "[ERROR] no patch covers 0x" << std::hex << va << std::dec << "\n"; return 1;
    }
    Img im; std::string err; if (!pefile::Load(fpath, im.pe, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    // original bytes from here to the end of the section's file data (decoding needs up to 15 per instruction)
    uint32_t off0; if (!im.At(rva, 1, off0)) { std::cerr << "[ERROR] 0x" << std::hex << va << std::dec << " has no bytes in the file (uninitialised data or outside the image)\n"; return 1; }
    size_t avail = 0; while (im.At(rva, (uint32_t)avail + 1, off0) && avail < 4096) ++avail;
    const uint8_t* orig = im.pe.d.data() + off0;
    Patch p; p.rva = rva; p.by = by; p.ts = annot::NowStamp(); p.kind = op;
    // instruction boundaries starting at rva (for asm padding and nop)
    auto coverTo = [&](size_t want) -> size_t { size_t o = 0; while (o < want) { Insn i = Decode(orig + o, avail - o, va + o); if (!i.len) return 0; o += i.len; } return o; };
    if (op == "bytes") {
        std::string h; for (size_t i = 3; i < pos.size(); ++i) h += pos[i] + " ";
        if (!ParseHexBytes(h, p.newB)) { std::cerr << "[ERROR] bytes: give hex bytes, e.g. 90 90 or EB05\n"; return 1; }
        p.text = Hex(p.newB, " ");
    } else if (op == "nop") {
        int n = pos.size() > 3 ? std::max(1, atoi(pos[3].c_str())) : 1; size_t o = 0;
        for (int k = 0; k < n; ++k) { Insn i = Decode(orig + o, avail - o, va + o); if (!i.len) { std::cerr << "[ERROR] cannot decode an instruction at 0x" << std::hex << va + o << std::dec << "\n"; return 1; } o += i.len; }
        p.newB.assign(o, 0x90); p.text = "nop x" + std::to_string(n);
    } else if (op == "asm") {
        std::string text; for (size_t i = 3; i < pos.size(); ++i) text += (text.empty() ? "" : " ") + pos[i];
        if (text.empty()) return Usage();
        liveasm::Result r;
        if (!liveasm::Assemble(text, va, [](const std::string&, uint64_t&) { return false; }, r)) { std::cerr << "[ERROR] assemble: " << r.error << (r.errLine > 0 ? " (instruction " + std::to_string(r.errLine) + ")" : "") << "\n"; return 1; }
        p.newB = r.bytes; p.text = text;
        size_t end = coverTo(p.newB.size());
        if (!end) { std::cerr << "[ERROR] cannot decode the original instructions being replaced\n"; return 1; }
        while (p.newB.size() < end) p.newB.push_back(0x90);   // never leave half an instruction behind
    } else { std::cerr << "[ERROR] patch: unknown operation " << op << " (bytes, asm, nop, undo)\n"; return Usage(); }
    if (p.newB.size() > avail) { std::cerr << "[ERROR] the patch runs past the section's file data\n"; return 1; }
    for (auto& [r, q] : ps) if (rva < r + q.newB.size() && r < rva + p.newB.size() && r != rva) {
        std::cerr << "[ERROR] overlaps the patch at 0x" << std::hex << base + r << std::dec << "; undo it first\n"; return 1; }
    p.oldB.assign(orig, orig + p.newB.size());
    if (p.oldB == p.newB) { std::cerr << "[ERROR] the new bytes are the same as the original\n"; return 1; }
    if (!Append(sha, p)) { std::cerr << "[ERROR] cannot write the patch store\n"; return 1; }
    if (json) {
        rmjson::Object o; char rv[24]; snprintf(rv, sizeof rv, "0x%llX", (unsigned long long)va); o["va"] = rv; o["size"] = (double)p.newB.size();
        o["old"] = Hex(p.oldB, " "); o["new"] = Hex(p.newB, " "); o["old_asm"] = DisasmAll(p.oldB, va); o["new_asm"] = DisasmAll(p.newB, va);
        printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str());
    } else {
        printf("patched 0x%llX, %zu byte(s)\n    was  %-40s %s\n    now  %-40s %s\n", (unsigned long long)va, p.newB.size(), Hex(p.oldB, " ").c_str(), DisasmAll(p.oldB, va).c_str(),
               Hex(p.newB, " ").c_str(), DisasmAll(p.newB, va).c_str());
        printf("recorded; the file is unchanged. Write a patched copy: reverseme patch %s apply --out <file>\n", modName.c_str());
    }
    return 0;
}

} // namespace patchverb

#pragma once
#include "platform_compat.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
//
// TlsAnalysis.h — static thread-local / TLS resolution for ReverseMe.
//
// WHY THIS EXISTS
//   A hot function reads a thread-local object with the canonical Windows x64 idiom:
//
//       mov  r15d, 0x60
//       mov  r14d, dword ptr [rip -> some global]     ; a SLOT INDEX
//       mov  rax, qword ptr gs:[0x58]                 ; TEB->ThreadLocalStoragePointer
//       mov  rax, qword ptr [rax + r14*8]             ; this thread's TLS block for that slot
//       mov  rdi, qword ptr [rax + 0x60]              ; the object actually used
//
//   Reading the index global off disk shows 0x00000000, which invites the WRONG conclusion
//   that "this can only be known at runtime". The PE itself carries IMAGE_TLS_DIRECTORY64,
//   which pins the static TLS block's size, its CRT-assigned index variable, and the callbacks.
//   From that you can tell:
//     * whether the index global the code reads IS the PE AddressOfIndex (=> CRT static TLS)
//       or a DIFFERENT global (=> TlsAlloc/FlsAlloc-style dynamic slot),
//     * whether an offset inside the block can hold the object inline or must be a POINTER
//       (a 0x650-byte block cannot contain a struct that is later indexed at +0x1EBC0).
//
//   These verbs exist so the tool states the LIMIT of static knowledge explicitly instead of
//   pushing the user to a live run for something the file already encodes.
//
// This header is included from Cli.cpp AFTER PeGeom/LoadPeGeom/LoadProjectLabels are defined
// (single translation unit), so it can reuse that machinery without duplicating it.
//

// ---------------------------------------------------------------------------
// IMAGE_TLS_DIRECTORY64
// ---------------------------------------------------------------------------
struct TlsDirInfo {
    bool     present   = false;
    uint32_t dirRva    = 0;      // data directory entry 9
    uint32_t dirSize   = 0;
    uint64_t startVA   = 0;      // StartAddressOfRawData
    uint64_t endVA     = 0;      // EndAddressOfRawData
    uint64_t indexVA   = 0;      // AddressOfIndex
    uint64_t callbackVA= 0;      // AddressOfCallBacks
    uint32_t zeroFill  = 0;      // SizeOfZeroFill
    uint32_t characteristics = 0;

    uint64_t rawSize() const { return (endVA > startVA) ? (endVA - startVA) : 0; }
    uint64_t footprint() const { return rawSize() + zeroFill; }
};

// Alignment lives in IMAGE_SCN_ALIGN_* form in bits 20..23 of Characteristics.
static uint32_t TlsAlignBytes(uint32_t characteristics) {
    uint32_t f = (characteristics & 0x00F00000u) >> 20;
    if (f == 0) return 0;                    // unspecified
    return 1u << (f - 1);                    // 1 => 1 byte, 2 => 2 bytes, ... 0x5 => 16
}

// Read data directory 9 and decode the 40-byte IMAGE_TLS_DIRECTORY64 it points at.
static bool ParseTlsDirectory(const PeGeom& g, TlsDirInfo& t) {
    if (g.img.size() < 0x40) return false;
    uint32_t e_lfanew = 0; memcpy(&e_lfanew, &g.img[0x3C], 4);
    if (!e_lfanew || (size_t)e_lfanew + 0x18 + 2 > g.img.size()) return false;
    uint16_t magic = 0; memcpy(&magic, &g.img[e_lfanew + 0x18], 2);
    if (magic != 0x20B) return false;                     // PE32+ only (x64)
    size_t dirOff = (size_t)e_lfanew + 0x18 + 112;        // OptionalHeader64 -> DataDirectory[0]
    size_t tlsEnt = dirOff + 9 * 8;                       // IMAGE_DIRECTORY_ENTRY_TLS
    if (tlsEnt + 8 > g.img.size()) return false;
    memcpy(&t.dirRva,  &g.img[tlsEnt],     4);
    memcpy(&t.dirSize, &g.img[tlsEnt + 4], 4);
    if (!t.dirRva) return false;                          // module has no TLS directory
    long long fo = g.fileOffOf(t.dirRva);
    if (fo < 0 || (size_t)fo + 40 > g.img.size()) return false;
    const uint8_t* p = &g.img[(size_t)fo];
    memcpy(&t.startVA,    p +  0, 8);
    memcpy(&t.endVA,      p +  8, 8);
    memcpy(&t.indexVA,    p + 16, 8);
    memcpy(&t.callbackVA, p + 24, 8);
    memcpy(&t.zeroFill,   p + 32, 4);
    memcpy(&t.characteristics, p + 36, 4);
    t.present = true;
    return true;
}

// Read a little-endian value of `size` bytes at an RVA from the on-disk image.
// Returns false when the RVA has no raw bytes (BSS: zero on disk, filled at runtime).
static bool TlsReadStatic(const PeGeom& g, uint32_t rva, uint32_t size, uint64_t& out) {
    out = 0;
    long long fo = g.fileOffOf(rva);
    if (fo < 0 || (size_t)fo + size > g.img.size()) return false;
    memcpy(&out, &g.img[(size_t)fo], size);
    return true;
}

// ---------------------------------------------------------------------------
// Whole-binary RIP-relative reference scan (readers + writers), one pass for a
// SET of target RVAs. This is the same coverage strategy `ripxref` uses: union
// every .pdata RUNTIME_FUNCTION with the analyzer's function list, so references
// living in functions the analyzer missed are still found.
// ---------------------------------------------------------------------------
struct TlsRef {
    uint32_t targetRva = 0;
    uint32_t siteRva   = 0;
    uint32_t fnRva     = 0;
    std::string fnName;
    std::string text;         // "mov dword ptr [rip + 0x..], eax"
    bool  isWrite = false;
    // For writers: the nearest preceding direct call in the same basic run — the
    // allocator whose return value is being stored (TlsAlloc / FlsAlloc / custom).
    uint32_t sourceCallRva = 0;
    std::string sourceCallName;
};

// Names for functions: analyzer symbols overlaid with the user's project labels.
static void TlsBuildNameMap(const PeGeom& g, std::map<uint32_t, std::string>& names) {
    std::string pe = WideToUtf8(g.path);
    NativeAnalyze::Report rep; std::string e;
    if (NativeAnalyze::Analyze(pe, rep, e))
        for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    std::map<uint32_t, std::string> proj;
    LoadProjectLabels(g.moduleName, g.path, g.base, proj);
    for (auto& kv : proj) names[kv.first] = kv.second;      // project labels win
}

// Every code range worth disassembling, merged.
static void TlsCodeRanges(const PeGeom& g, std::vector<std::pair<uint32_t, uint32_t>>& merged) {
    std::vector<decpp::Sec> ds; for (auto& s : g.secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    size_t pdOff = 0, nent = 0;
    if (decpp::pdataArray(g.img, ds, pdOff, nent))
        for (size_t i = 0; i < nent; ++i) {
            uint32_t b = 0, en = 0;
            memcpy(&b,  &g.img[pdOff + i * 12], 4);
            memcpy(&en, &g.img[pdOff + i * 12 + 4], 4);
            if (en > b) ranges.push_back({ b, en });
        }
    std::string pe = WideToUtf8(g.path);
    NativeAnalyze::Report rep; std::string e;
    if (NativeAnalyze::Analyze(pe, rep, e))
        for (auto& fe : rep.functions) if (fe.endRva > fe.beginRva) ranges.push_back({ fe.beginRva, fe.endRva });
    std::sort(ranges.begin(), ranges.end());
    for (auto& r : ranges) {
        if (!merged.empty() && r.first <= merged.back().second) {
            if (r.second > merged.back().second) merged.back().second = r.second;
        } else merged.push_back(r);
    }
}

// Scan for every instruction that reads or writes any RVA in `wants`.
// maxPerTarget caps the per-target result list so a hot global can't flood output.
static void TlsScanRefs(const PeGeom& g, const std::set<uint32_t>& wants,
                        const std::map<uint32_t, std::string>& names,
                        std::vector<TlsRef>& out, size_t maxPerTarget = 64) {
    if (wants.empty()) return;
    std::vector<std::pair<uint32_t, uint32_t>> merged; TlsCodeRanges(g, merged);
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    for (auto& r : merged) fns.push_back(r);
    auto containing = [&](uint32_t r) -> uint32_t {
        size_t lo = 0, hi = fns.size();
        while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].first <= r) lo = m + 1; else hi = m; }
        if (lo == 0) return 0; auto& f = fns[lo - 1]; return (r < f.second) ? f.first : 0; };
    auto nameOf = [&](uint32_t b) -> std::string {
        auto it = names.find(b); if (it != names.end() && !it->second.empty()) return it->second;
        char t[32]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(g.base + b)); return t; };

    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::map<uint32_t, size_t> perTarget;
    for (auto& fe : merged) {
        uint32_t b = fe.first, en = fe.second;
        if (en <= b || en - b > 0x40000) en = b + 0x40000;
        const ExSec* s = g.secOf(b); if (!s || !(s->ch & 0x20000000u)) continue;
        uint32_t off = b - s->va; if (off >= s->rs) continue;
        size_t fo = (size_t)s->rp + off, clen = (std::min)((size_t)(en - b), (size_t)(s->rs - off));
        if (fo + clen > g.img.size()) clen = g.img.size() - fo;
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, g.img.data() + fo, clen, g.base + b, 0, &ins);
        // Track the most recent direct call so a writer can name its value source.
        uint32_t lastCallRva = 0; size_t lastCallIdx = (size_t)-1;
        for (size_t i = 0; i < n; ++i) {
            cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
            if (in.id == X86_INS_CALL && d.op_count >= 1 && d.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t)d.operands[0].imm;
                if (t >= g.base && t < g.base + 0x100000000ULL) { lastCallRva = (uint32_t)(t - g.base); lastCallIdx = i; }
            }
            for (int k = 0; k < d.op_count; ++k) {
                cs_x86_op& op = d.operands[k];
                if (op.type != X86_OP_MEM || op.mem.base != X86_REG_RIP || op.mem.index != X86_REG_INVALID) continue;
                uint32_t tgt = (uint32_t)((in.address + in.size + (uint64_t)op.mem.disp) - g.base);
                if (!wants.count(tgt)) continue;
                if (perTarget[tgt] >= maxPerTarget) continue;
                TlsRef r;
                r.targetRva = tgt;
                r.siteRva   = (uint32_t)(in.address - g.base);
                r.fnRva     = containing(r.siteRva);
                r.fnName    = r.fnRva ? nameOf(r.fnRva) : "(no function)";
                r.text      = std::string(in.mnemonic) + " " + in.op_str;
                r.isWrite   = (op.access & CS_AC_WRITE) != 0 && k == 0;
                // Only a REGISTER source can be a call's return value. `mov [rip+X], 1`
                // stores a constant, so blaming the preceding call would be a lie.
                bool srcIsReg = false;
                for (int q = 1; q < d.op_count; ++q)
                    if (d.operands[q].type == X86_OP_REG) srcIsReg = true;
                if (r.isWrite && srcIsReg && lastCallRva && lastCallIdx != (size_t)-1 && i - lastCallIdx <= 6) {
                    r.sourceCallRva  = lastCallRva;
                    r.sourceCallName = nameOf(lastCallRva);
                }
                perTarget[tgt]++;
                out.push_back(r);
            }
        }
        if (n) cs_free(ins, n);
    }
    cs_close(&h);
}

// ---------------------------------------------------------------------------
// tls <module> [--dll <path>]
// ---------------------------------------------------------------------------
static int RunTls(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else pos.push_back(a);
    }
    if (pos.empty()) { std::cerr << "usage: reverseme tls <module> [--dll <path>]\n"; return rmhelp::UsageHint("tls"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;

    TlsDirInfo t;
    if (!ParseTlsDirectory(g, t) || !t.present) {
        printf("// tls %s: this module has NO IMAGE_TLS_DIRECTORY (data directory 9 is empty).\n",
               g.moduleName.c_str());
        printf("//   It declares no __declspec(thread) storage and no TLS callbacks. Any gs:[0x58]\n"
               "//   access you see here indexes a slot allocated by TlsAlloc/FlsAlloc at runtime —\n"
               "//   find the index global's writers with:  tlsslot %s <index-global-rva>\n",
               g.moduleName.c_str());
        return 3;
    }

    auto rvaOf = [&](uint64_t va) -> uint32_t { return (uint32_t)(va - g.base); };
    auto secName = [&](uint32_t rva) -> const char* { const ExSec* s = g.secOf(rva); return s ? s->name : "<none>"; };

    printf("// tls %s  (image base 0x%llX)\n", g.moduleName.c_str(), (unsigned long long)g.base);
    printf("// IMAGE_TLS_DIRECTORY64 at data directory 9: rva 0x%X size 0x%X (file off 0x%llX)\n",
           t.dirRva, t.dirSize, (unsigned long long)g.fileOffOf(t.dirRva));
    printf("\n");
    printf("  StartAddressOfRawData  va 0x%llX   rva 0x%X   (%s)\n",
           (unsigned long long)t.startVA, rvaOf(t.startVA), secName(rvaOf(t.startVA)));
    printf("  EndAddressOfRawData    va 0x%llX   rva 0x%X   (%s)\n",
           (unsigned long long)t.endVA, rvaOf(t.endVA), secName(rvaOf(t.endVA)));
    printf("  raw block size         0x%llX bytes\n", (unsigned long long)t.rawSize());
    printf("  SizeOfZeroFill         0x%X bytes\n", t.zeroFill);
    printf("  total thread-local footprint  0x%llX bytes  (raw 0x%llX + zero fill 0x%X)\n",
           (unsigned long long)t.footprint(), (unsigned long long)t.rawSize(), t.zeroFill);
    {
        uint32_t align = TlsAlignBytes(t.characteristics);
        printf("  Characteristics        0x%08X", t.characteristics);
        if (align) printf("   (IMAGE_SCN_ALIGN_%uBYTES)", align);
        else       printf("   (no alignment field set)");
        printf("\n");
    }
    printf("\n");
    // AddressOfIndex — the slot number the CRT assigns at load time.
    {
        uint32_t irva = rvaOf(t.indexVA);
        printf("  AddressOfIndex         va 0x%llX   rva 0x%X   (%s)\n",
               (unsigned long long)t.indexVA, irva, secName(irva));
        uint64_t v = 0;
        bool haveRaw = TlsReadStatic(g, irva, 4, v);
        if (haveRaw) printf("    on-disk value        0x%08X\n", (uint32_t)v);
        else         printf("    on-disk value        <no raw bytes — BSS, reads as 0>\n");
        printf("    NOTE: the on-disk value is only the initializer. The loader writes the REAL slot\n"
               "          number here during module init, so `%s` is the variable to watch;\n"
               "          its VALUE is the one genuinely runtime-only piece of this whole chain.\n",
               "AddressOfIndex");
        printf("    reads/writes of this global:   tlsslot %s 0x%X\n", g.moduleName.c_str(), irva);
    }
    printf("\n");
    // Callback array walk.
    {
        uint32_t crva = rvaOf(t.callbackVA);
        printf("  AddressOfCallBacks     va 0x%llX   rva 0x%X   (%s)\n",
               (unsigned long long)t.callbackVA, crva, secName(crva));
        std::map<uint32_t, std::string> names; TlsBuildNameMap(g, names);
        long long fo = g.fileOffOf(crva);
        if (fo < 0) {
            printf("    <callback array has no raw bytes on disk — nothing to walk>\n");
        } else {
            uint32_t i = 0; bool terminated = false;
            for (; i < 256; ++i) {
                uint64_t q = 0;
                if (!TlsReadStatic(g, crva + i * 8, 8, q)) break;
                if (q == 0) { terminated = true; break; }
                if (q < g.base || q >= g.base + 0x100000000ULL) {
                    printf("    [%u] 0x%016llX   <not an in-image pointer — stopping>\n", i, (unsigned long long)q);
                    break;
                }
                uint32_t trva = (uint32_t)(q - g.base);
                auto it = names.find(trva);
                printf("    [%u] va 0x%llX  ->  %s+0x%X", i, (unsigned long long)q, g.moduleName.c_str(), trva);
                if (it != names.end() && !it->second.empty()) printf("   %s", it->second.c_str());
                const ExSec* cs = g.secOf(trva);
                if (cs && !(cs->ch & 0x20000000u)) printf("   [WARNING: not in an executable section]");
                printf("\n");
            }
            if (i == 0 && terminated)
                printf("    (array is empty — a single NULL terminator; no TLS callbacks registered)\n");
            else if (terminated)
                printf("    (%u callback(s), NULL-terminated)\n", i);
            else
                printf("    (stopped after %u entries without a NULL terminator)\n", i);
            if (i) printf("    decompile one:  func %s+0x<rva>\n", g.moduleName.c_str());
        }
    }
    printf("\n");
    printf("// WHAT THIS PINS STATICALLY\n");
    printf("//   * The static TLS block is 0x%llX bytes (raw) / 0x%llX total. Any object reached\n"
           "//     through [block + off] that is later indexed FAR beyond that size must be a\n"
           "//     POINTER stored in the block, not inline storage.\n",
           (unsigned long long)t.rawSize(), (unsigned long long)t.footprint());
    printf("//   * Code that reads its slot index from rva 0x%X is using THIS CRT static TLS block.\n",
           rvaOf(t.indexVA));
    printf("//     Code that reads it from any OTHER global is using a dynamically allocated slot\n"
           "//     (TlsAlloc/FlsAlloc/custom) whose block is unrelated to the sizes above.\n");
    printf("//   * Check which one a given access uses:  tlsslot %s <index-global-rva>\n",
           g.moduleName.c_str());
    return 0;
}

// ---------------------------------------------------------------------------
// tlsslot <module> <index-global-rva> [--dll <path>]
// ---------------------------------------------------------------------------
static int RunTlsSlot(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; size_t maxList = 64;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxList = (size_t)strtoul(argv[++i], nullptr, 0);
        else pos.push_back(a);
    }
    if (pos.size() < 2) { std::cerr << "usage: reverseme tlsslot <module> <index-global-rva|va> [--dll <path>] [--max N]\n"; return rmhelp::UsageHint("tlsslot"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    uint32_t idxRva = 0; if (!ResolveFnArg(g.moduleName, g.path, g.base, pos[1], idxRva)) return 1;   // address OR name

    TlsDirInfo t; ParseTlsDirectory(g, t);
    const ExSec* s = g.secOf(idxRva);
    printf("// tlsslot %s  index global rva 0x%X (va 0x%llX%s%s)\n",
           g.moduleName.c_str(), idxRva, (unsigned long long)(g.base + idxRva),
           s ? ", " : "", s ? s->name : "not in any section");

    // 1. Is it the PE AddressOfIndex?
    if (t.present) {
        uint32_t peIdxRva = (uint32_t)(t.indexVA - g.base);
        if (peIdxRva == idxRva) {
            printf("//   YES — this IS the PE IMAGE_TLS_DIRECTORY64.AddressOfIndex.\n");
            printf("//   => the slot is CRT-assigned STATIC TLS. The block it selects is the one the\n"
                   "//      PE declares: raw 0x%llX bytes, zero fill 0x%X, total 0x%llX.\n",
                   (unsigned long long)t.rawSize(), t.zeroFill, (unsigned long long)t.footprint());
            printf("//      Full directory:  tls %s\n", g.moduleName.c_str());
        } else {
            printf("//   NO — this is NOT the PE AddressOfIndex (that one is rva 0x%X, va 0x%llX).\n",
                   peIdxRva, (unsigned long long)t.indexVA);
            printf("//   => this is a SEPARATE slot-index global: a dynamically allocated TEB TLS slot\n"
                   "//      (TlsAlloc) or fiber-local slot (FlsAlloc), or a custom allocator's index.\n");
            printf("//      Its block is NOT the PE static TLS block, so the 0x%llX-byte static size\n"
                   "//      says nothing about it. The writers below are what assign it.\n",
                   (unsigned long long)t.rawSize());
        }
    } else {
        printf("//   The module has no IMAGE_TLS_DIRECTORY at all, so this cannot be a CRT static-TLS\n"
               "//   index; it must be a TlsAlloc/FlsAlloc-style dynamically allocated slot.\n");
    }

    // 2. On-disk value.
    {
        uint64_t val = 0;
        if (TlsReadStatic(g, idxRva, 4, val)) {
            printf("//   on-disk value (4 bytes): 0x%08X", (uint32_t)val);
            if (val == 0) printf("   <-- initializer only; the real index is stored at runtime");
            printf("\n");
        } else {
            printf("//   on-disk value: <no raw bytes — BSS; reads as 0, filled at runtime>\n");
        }
        long long fo = g.fileOffOf(idxRva);
        if (fo >= 0) printf("//   file offset 0x%llX\n", (unsigned long long)fo);
    }

    // 3/4. Writers + readers.
    std::map<uint32_t, std::string> names; TlsBuildNameMap(g, names);
    std::vector<TlsRef> refs;
    TlsScanRefs(g, { idxRva }, names, refs, maxList);
    std::vector<const TlsRef*> writes, reads;
    for (auto& r : refs) (r.isWrite ? writes : reads).push_back(&r);

    printf("\nWRITERS of +0x%X (%zu) — the assigning call is the allocator\n", idxRva, writes.size());
    if (writes.empty())
        printf("  (none found statically. The value is written by code outside this module, or through\n"
               "   a computed address — check imports for TlsAlloc/FlsAlloc.)\n");
    for (auto* r : writes) {
        printf("  %s+0x%-7X in %s+0x%-5X   %s\n", g.moduleName.c_str(), r->siteRva,
               r->fnName.c_str(), r->siteRva - r->fnRva, r->text.c_str());
        if (r->sourceCallRva)
            printf("      ^ stores the result of  call %s+0x%X  (%s)\n",
                   g.moduleName.c_str(), r->sourceCallRva, r->sourceCallName.c_str());
    }
    printf("\nREADERS of +0x%X (%zu) — every user of this same thread-local\n", idxRva, reads.size());
    if (reads.empty())
        printf("  (none found statically)\n");
    for (auto* r : reads)
        printf("  %s+0x%-7X in %s+0x%-5X   %s\n", g.moduleName.c_str(), r->siteRva,
               r->fnName.c_str(), r->siteRva - r->fnRva, r->text.c_str());

    printf("\n// NEXT\n");
    if (!writes.empty())
        printf("//   decompile the writer to see WHICH allocator assigns it:  func %s+0x%X\n",
               g.moduleName.c_str(), writes[0]->fnRva);
    printf("//   walk a full access chain:  ptrchain %s \"gs:[0x58][idx@0x%X]+0x<off>\"\n",
           g.moduleName.c_str(), idxRva);
    return 0;
}

// ---------------------------------------------------------------------------
// ptrchain <module> "<expr>" [--dll <path>]
//
// Resolve a symbolic pointer chain as far as the FILE allows, and say precisely
// where static knowledge ends and why.
//
//   gs:[0x58]          TEB->ThreadLocalStoragePointer
//   [idx@0xRVA]        index the TLS pointer array by the slot number in global RVA
//   [0xRVA]            load the qword stored at that global
//   +0xN               add a constant offset
//   [+0xN] / [0xN]     (after the first hop) dereference at that offset
// ---------------------------------------------------------------------------
struct ChainHop {
    std::string expr;         // the source token
    std::string what;         // human description
    bool  isStatic = false;   // fully determined by the file?
    uint64_t value = 0;       // meaningful only when isStatic
    std::string why;          // when runtime-only: why, and what would pin it
    uint32_t pinGlobalRva = 0;// global whose writers would pin this hop (0 = none)
};

static bool ChainParseHex(const std::string& s, uint64_t& v) {
    return ParseHex64(NormaliseHex(TrimCopy(s)), v);
}

static int RunPtrChain(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else pos.push_back(a);
    }
    if (pos.size() < 2) {
        std::cerr << "usage: reverseme ptrchain <module> \"<expr>\" [--dll <path>]\n"
                     "  expr grammar:  gs:[0x58] | [idx@0xRVA] | [0xRVA] | +0xN | [+0xN]\n"
                     "  e.g.  ptrchain mymod.dll \"gs:[0x58][idx@0xD72710]+0x60\"\n"
                     "        ptrchain mymod.dll \"[0x13B4778]+0x1EBC0\"\n";
        return rmhelp::UsageHint("ptrchain");
    }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    // Everything after the module is one expression (tolerate an unquoted, space-split expr).
    std::string expr; for (size_t i = 1; i < pos.size(); ++i) expr += pos[i];
    { std::string t; for (char c : expr) if (!isspace((unsigned char)c)) t += c; expr = t; }
    if (expr.empty()) { std::cerr << "[ERROR] empty expression\n"; return 1; }

    TlsDirInfo t; ParseTlsDirectory(g, t);
    std::vector<ChainHop> hops;
    std::set<uint32_t> pinWanted;

    // Running state: either a statically known VA/value, or "unknown".
    bool haveValue = false; uint64_t cur = 0;
    size_t p = 0; bool bad = false;

    auto lowerEq = [&](size_t at, const char* lit) {
        size_t n = strlen(lit);
        if (at + n > expr.size()) return false;
        for (size_t k = 0; k < n; ++k)
            if (tolower((unsigned char)expr[at + k]) != tolower((unsigned char)lit[k])) return false;
        return true;
    };

    while (p < expr.size() && !bad) {
        // gs:[0xNN]  — a TEB field.
        if (lowerEq(p, "gs:[")) {
            size_t close = expr.find(']', p);
            if (close == std::string::npos) { bad = true; break; }
            std::string inner = expr.substr(p + 4, close - (p + 4));
            uint64_t off = 0;
            if (!ChainParseHex(inner, off)) { bad = true; break; }
            ChainHop h; h.expr = expr.substr(p, close - p + 1);
            const char* nm = nullptr;
            switch (off) {
                case 0x30: nm = "TEB->NtTib.Self";                 break;
                case 0x58: nm = "TEB->ThreadLocalStoragePointer";  break;
                case 0x60: nm = "TEB->ProcessEnvironmentBlock";    break;
                case 0x68: nm = "TEB->LastErrorValue";             break;
                case 0x1480: nm = "TEB->TlsSlots[0]";              break;
                case 0x1780: nm = "TEB->TlsExpansionSlots";        break;
                default: break;
            }
            h.what = nm ? nm : ("TEB + 0x" + [&]{ char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)off); return std::string(b); }());
            h.isStatic = false;
            h.why = "per-thread structure created by the OS; its ADDRESS is only meaningful in a live "
                    "thread. Nothing in any file can give it a value. This is a genuine runtime hop, "
                    "but every hop AFTER it can still be pinned by the file.";
            haveValue = false;
            hops.push_back(h);
            p = close + 1;
            continue;
        }
        // [idx@0xRVA]  — index the TLS pointer array by a slot number held in a global.
        if (expr[p] == '[' && expr.find("@", p) != std::string::npos && lowerEq(p + 1, "idx@")) {
            size_t close = expr.find(']', p);
            if (close == std::string::npos) { bad = true; break; }
            std::string inner = expr.substr(p + 5, close - (p + 5));
            uint64_t a = 0;
            if (!ChainParseHex(inner, a)) { bad = true; break; }
            uint32_t idxRva = (a >= g.base && a < g.base + 0x100000000ULL) ? (uint32_t)(a - g.base) : (uint32_t)a;
            ChainHop h; h.expr = expr.substr(p, close - p + 1);
            uint64_t val = 0; bool haveRaw = TlsReadStatic(g, idxRva, 4, val);
            bool isPeIndex = t.present && ((uint32_t)(t.indexVA - g.base) == idxRva);
            char buf[320];
            snprintf(buf, sizeof buf,
                     "TlsPointer[ *(u32*)(+0x%X) ]  — slot index read from a global%s",
                     idxRva, isPeIndex ? " that IS the PE AddressOfIndex" : " that is NOT the PE AddressOfIndex");
            h.what = buf;
            h.isStatic = false;
            h.pinGlobalRva = idxRva;
            {
                std::string w;
                w  = "the slot NUMBER is assigned at module init, so the file only holds the initializer (";
                w += haveRaw ? "on-disk value 0x" + [&]{ char b[16]; snprintf(b, sizeof b, "%08X", (uint32_t)val); return std::string(b); }()
                             : std::string("no raw bytes: BSS, reads as 0");
                w += "). ";
                if (isPeIndex) {
                    char b2[512];
                    snprintf(b2, sizeof b2,
                             "It IS the PE AddressOfIndex, so the block it selects is the CRT static TLS block: "
                             "0x%llX raw + 0x%X zero fill = 0x%llX bytes. That SIZE is fully static.",
                             (unsigned long long)t.rawSize(), t.zeroFill, (unsigned long long)t.footprint());
                    w += b2;
                } else if (t.present) {
                    char b2[512];
                    snprintf(b2, sizeof b2,
                             "It is NOT the PE AddressOfIndex (rva 0x%X), so this is a dynamically allocated "
                             "slot (TlsAlloc/FlsAlloc/custom) whose block size the PE does NOT describe.",
                             (uint32_t)(t.indexVA - g.base));
                    w += b2;
                } else {
                    w += "The module has no TLS directory, so this must be a dynamically allocated slot.";
                }
                char b3[256];
                snprintf(b3, sizeof b3, " To pin it: tlsslot %s 0x%X  (lists every writer).",
                         g.moduleName.c_str(), idxRva);
                w += b3;
                h.why = w;
            }
            pinWanted.insert(idxRva);
            haveValue = false;
            hops.push_back(h);
            p = close + 1;
            continue;
        }
        // [0xRVA] or [+0xN]
        if (expr[p] == '[') {
            size_t close = expr.find(']', p);
            if (close == std::string::npos) { bad = true; break; }
            std::string inner = expr.substr(p + 1, close - (p + 1));
            bool rel = (!inner.empty() && inner[0] == '+');
            if (rel) inner = inner.substr(1);
            uint64_t a = 0;
            if (!ChainParseHex(inner, a)) { bad = true; break; }
            ChainHop h; h.expr = expr.substr(p, close - p + 1);
            if (!rel && !hops.empty() && !haveValue) {
                // A bracketed absolute after an unknown base is still a load of that global.
                rel = false;
            }
            if (rel || (haveValue && hops.size() && !hops.empty() && rel)) {
                // dereference at current + offset
                if (!haveValue) {
                    char b[200];
                    snprintf(b, sizeof b, "*(u64*)(<unknown base> + 0x%llX)", (unsigned long long)a);
                    h.what = b; h.isStatic = false;
                    h.why = "the base of this dereference is not statically known (see the hop above), so "
                            "the loaded value cannot be read from the file.";
                } else {
                    uint32_t r = (uint32_t)((cur + a) - g.base);
                    uint64_t q = 0;
                    if (TlsReadStatic(g, r, 8, q) && q) {
                        char b[200]; snprintf(b, sizeof b, "*(u64*)(+0x%X) = 0x%llX", r, (unsigned long long)q);
                        h.what = b; h.isStatic = true; h.value = q; cur = q; haveValue = true;
                    } else {
                        char b[200]; snprintf(b, sizeof b, "*(u64*)(+0x%X) = 0 on disk", r);
                        h.what = b; h.isStatic = false; h.pinGlobalRva = r; pinWanted.insert(r);
                        h.why = "the slot is zero/uninitialized in the file; it is filled at runtime.";
                        haveValue = false;
                    }
                }
            } else {
                // absolute global load
                uint32_t r = (a >= g.base && a < g.base + 0x100000000ULL) ? (uint32_t)(a - g.base) : (uint32_t)a;
                uint64_t q = 0;
                bool haveRaw = TlsReadStatic(g, r, 8, q);
                const ExSec* sec = g.secOf(r);
                if (haveRaw && q) {
                    char b[240];
                    snprintf(b, sizeof b, "*(u64*)(+0x%X)%s%s = 0x%llX", r,
                             sec ? " in " : "", sec ? sec->name : "", (unsigned long long)q);
                    h.what = b; h.isStatic = true; h.value = q; cur = q; haveValue = true;
                    if (q >= g.base && q < g.base + 0x100000000ULL) {
                        const ExSec* ts = g.secOf((uint32_t)(q - g.base));
                        if (ts) { h.what += "  -> "; h.what += ts->name; }
                    }
                } else {
                    char b[240];
                    snprintf(b, sizeof b, "*(u64*)(+0x%X)%s%s = 0 on disk", r,
                             sec ? " in " : "", sec ? sec->name : "");
                    h.what = b; h.isStatic = false; h.pinGlobalRva = r; pinWanted.insert(r);
                    h.why = haveRaw
                        ? "the global's initializer is zero: it is a pointer assigned at runtime."
                        : "the global has no raw bytes on disk (BSS): zero at rest, assigned at runtime.";
                    haveValue = false;
                }
            }
            hops.push_back(h);
            p = close + 1;
            continue;
        }
        // +0xN  — constant offset applied to the current value.
        if (expr[p] == '+') {
            size_t q2 = p + 1, e2 = q2;
            while (e2 < expr.size() && expr[e2] != '[' && expr[e2] != '+') ++e2;
            uint64_t a = 0;
            if (!ChainParseHex(expr.substr(q2, e2 - q2), a)) { bad = true; break; }
            ChainHop h; h.expr = expr.substr(p, e2 - p);
            char b[240];
            if (haveValue) {
                cur += a;
                snprintf(b, sizeof b, "+ 0x%llX  =>  0x%llX", (unsigned long long)a, (unsigned long long)cur);
                h.what = b; h.isStatic = true; h.value = cur;
            } else {
                snprintf(b, sizeof b, "+ 0x%llX  (offset applied to a runtime-only base)", (unsigned long long)a);
                h.what = b; h.isStatic = false;
                // The OFFSET itself is static and often the real answer: say so, and where the
                // static TLS block size lets you decide inline-vs-pointer.
                std::string w = "the OFFSET is statically known; only the base is not. ";
                if (t.present && a < t.footprint()) {
                    char b2[512];
                    snprintf(b2, sizeof b2,
                             "0x%llX is INSIDE the PE static TLS block (0x%llX bytes), so IF this chain uses the "
                             "CRT static slot the storage exists there. Anything read at a displacement larger "
                             "than 0x%llX from what this yields must therefore be reached through a POINTER "
                             "stored at this offset, not inline storage.",
                             (unsigned long long)a, (unsigned long long)t.footprint(),
                             (unsigned long long)t.footprint());
                    w += b2;
                } else if (t.present) {
                    char b2[512];
                    snprintf(b2, sizeof b2,
                             "0x%llX is BEYOND the PE static TLS block (0x%llX bytes), so this chain cannot be "
                             "using the CRT static slot: the base is a dynamically allocated block.",
                             (unsigned long long)a, (unsigned long long)t.footprint());
                    w += b2;
                }
                h.why = w;
            }
            hops.push_back(h);
            p = e2;
            continue;
        }
        bad = true;
    }
    if (bad) {
        std::cerr << "[ERROR] can't parse expression at offset " << p << ": '" << expr.substr(p) << "'\n"
                  << "        grammar: gs:[0x58] | [idx@0xRVA] | [0xRVA] | +0xN | [+0xN]\n";
        return 1;
    }

    printf("// ptrchain %s  \"%s\"\n", g.moduleName.c_str(), expr.c_str());
    if (t.present)
        printf("// (PE static TLS block: 0x%llX raw + 0x%X zero fill = 0x%llX bytes; AddressOfIndex rva 0x%X)\n",
               (unsigned long long)t.rawSize(), t.zeroFill, (unsigned long long)t.footprint(),
               (uint32_t)(t.indexVA - g.base));
    else
        printf("// (this module has no IMAGE_TLS_DIRECTORY)\n");
    printf("\n");
    size_t staticHops = 0;
    for (size_t i = 0; i < hops.size(); ++i) {
        const ChainHop& h = hops[i];
        printf("  hop %zu  %-22s  [%s]\n", i, h.expr.c_str(), h.isStatic ? "STATIC" : "RUNTIME-ONLY");
        printf("          %s\n", h.what.c_str());
        if (!h.why.empty()) {
            // wrap the reason at ~92 cols so it stays readable in a terminal
            const std::string& w = h.why; size_t col = 0;
            printf("          why:  ");
            for (size_t k = 0; k < w.size(); ) {
                size_t sp = w.find(' ', k); if (sp == std::string::npos) sp = w.size();
                if (col && col + (sp - k) > 82) { printf("\n                "); col = 0; }
                printf("%.*s ", (int)(sp - k), w.c_str() + k);
                col += (sp - k) + 1; k = sp + 1;
            }
            printf("\n");
        }
        if (h.isStatic) ++staticHops;
    }
    printf("\n// %zu of %zu hop(s) resolved statically.\n", staticHops, hops.size());

    // "How to pin this statically": writers of every global that blocked us.
    if (!pinWanted.empty()) {
        std::map<uint32_t, std::string> names; TlsBuildNameMap(g, names);
        std::vector<TlsRef> refs; TlsScanRefs(g, pinWanted, names, refs, 12);
        printf("\nHOW TO PIN THE RUNTIME-ONLY HOPS\n");
        for (uint32_t rva : pinWanted) {
            size_t nw = 0;
            for (auto& r : refs) if (r.targetRva == rva && r.isWrite) ++nw;
            printf("  +0x%X  — %zu writer(s):\n", rva, nw);
            if (!nw) printf("      (no static writer found; the value comes from outside this module)\n");
            for (auto& r : refs) {
                if (r.targetRva != rva || !r.isWrite) continue;
                printf("      writer at +0x%X in %s stores %s", r.siteRva, r.fnName.c_str(), r.text.c_str());
                if (r.sourceCallRva)
                    printf("  — the result of sub_%llX (+0x%X)",
                           (unsigned long long)(g.base + r.sourceCallRva), r.sourceCallRva);
                printf("\n");
            }
            printf("      full picture:  tlsslot %s 0x%X\n", g.moduleName.c_str(), rva);
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// TLS/TEB idiom annotation for `func --raw` listings.
//
// Recognises the canonical sequence and appends comment lines that state exactly
// what is and is not knowable from the file:
//
//   ; TLS: TEB->ThreadLocalStoragePointer
//   ; TLS: slot index from +0xD72710 (NOT the PE AddressOfIndex +0xD72730)
//   ; TLS: block is 0x650 bytes -> [blk+0x60] is a POINTER, not inline storage
//
// Operates on the finished listing text so it composes with the other passes.
// ---------------------------------------------------------------------------
static void AnnotateTlsIdiom(std::string& listing, const PeGeom& g, uint32_t fnStart) {
    if (listing.find("gs:[0x58]") == std::string::npos
        && listing.find("gs:[0x30]") == std::string::npos
        && listing.find("gs:[") == std::string::npos) return;

    TlsDirInfo t; ParseTlsDirectory(g, t);

    // Split into lines, remembering the function-relative offset of each.
    std::vector<std::string> lines;
    { size_t s = 0; for (;;) { size_t nl = listing.find('\n', s);
        lines.push_back(listing.substr(s, nl == std::string::npos ? std::string::npos : nl - s));
        if (nl == std::string::npos) break; s = nl + 1; } }
    // Parse "  +0xOFF  bytes  mnemonic ops"
    std::vector<long long> offs(lines.size(), -1);
    for (size_t i = 0; i < lines.size(); ++i) {
        const std::string& l = lines[i];
        size_t p = l.find("+0x");
        if (p == std::string::npos || p > 4) continue;
        size_t q = p + 3, e = q;
        while (e < l.size() && isxdigit((unsigned char)l[e])) ++e;
        if (e == q || e >= l.size() || l[e] != ' ') continue;
        offs[i] = (long long)strtoull(l.substr(q, e - q).c_str(), nullptr, 16);
    }
    // rva of the instruction after line i = fnStart + offs[next parsed line]
    auto nextOff = [&](size_t i) -> long long {
        for (size_t k = i + 1; k < lines.size(); ++k) if (offs[k] >= 0) return offs[k];
        return -1;
    };
    // Pull a RIP-relative target out of a line, given the instruction's end rva.
    auto ripTargetOf = [&](size_t i, uint32_t& tgt) -> bool {
        long long no = nextOff(i);
        if (offs[i] < 0 || no < 0) return false;
        size_t p = lines[i].find("[rip + 0x");
        long long sign = 1;
        if (p == std::string::npos) { p = lines[i].find("[rip - 0x"); sign = -1; }
        if (p == std::string::npos) return false;
        uint64_t d = strtoull(lines[i].c_str() + p + 9, nullptr, 16);
        long long v = (long long)(fnStart + no) + sign * (long long)d;
        if (v < 0) return false;
        tgt = (uint32_t)v; return true;
    };
    auto has = [](const std::string& l, const char* s) { return l.find(s) != std::string::npos; };
    // Canonical 64-bit name for any GPR spelling, so `ecx`/`rcx` and `r14d`/`r14` compare equal.
    // Register widths are the single biggest source of missed matches in this idiom: the slot index
    // is loaded as a dword (r14d) and consumed as a qword index (rcx), and the block offset is set
    // as a dword (r15d) but used as a 64-bit index register (r15).
    auto canon64 = [](std::string r) -> std::string {
        for (auto& c : r) c = (char)tolower((unsigned char)c);
        if (r.empty()) return r;
        static const char* lo8[]  = { "al","cl","dl","bl","spl","bpl","sil","dil" };
        static const char* r64[]  = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi" };
        for (int i = 0; i < 8; ++i) if (r == lo8[i]) return r64[i];
        static const char* w16[]  = { "ax","cx","dx","bx","sp","bp","si","di" };
        for (int i = 0; i < 8; ++i) if (r == w16[i]) return r64[i];
        if (r.size() == 3 && r[0] == 'e') {                       // eax..edi -> rax..rdi
            std::string t = "r" + r.substr(1);
            for (int i = 0; i < 8; ++i) if (t == r64[i]) return t;
        }
        if (r.size() >= 2 && r[0] == 'r' && isdigit((unsigned char)r[1])) {
            // r8 / r8d / r8w / r8b  -> r8   (and r10..r15)
            size_t e = 1; while (e < r.size() && isdigit((unsigned char)r[e])) ++e;
            return r.substr(0, e);
        }
        return r;
    };
    // destination register of "mov <reg>, ..."
    auto destReg = [&](const std::string& l) -> std::string {
        size_t m = l.find("mov ");
        if (m == std::string::npos) return "";
        size_t s = m + 4, e = l.find(',', s);
        if (e == std::string::npos) return "";
        return TrimCopy(l.substr(s, e - s));
    };

    std::vector<std::pair<size_t, std::vector<std::string>>> inserts;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (!has(lines[i], "gs:[")) continue;
        std::vector<std::string> note;
        // Which TEB field?
        uint64_t gsOff = 0;
        { size_t p = lines[i].find("gs:[");
          gsOff = strtoull(lines[i].c_str() + p + 4, nullptr, 16); }
        const char* fieldName = nullptr;
        switch (gsOff) {
            case 0x00: fieldName = "TEB->NtTib.ExceptionList"; break;
            case 0x08: fieldName = "TEB->NtTib.StackBase"; break;
            case 0x10: fieldName = "TEB->NtTib.StackLimit"; break;
            case 0x30: fieldName = "TEB->NtTib.Self (TEB base)"; break;
            case 0x40: fieldName = "TEB->ClientId.UniqueProcess"; break;
            case 0x48: fieldName = "TEB->ClientId.UniqueThread"; break;
            case 0x58: fieldName = "TEB->ThreadLocalStoragePointer"; break;
            case 0x60: fieldName = "TEB->ProcessEnvironmentBlock"; break;
            case 0x68: fieldName = "TEB->LastErrorValue"; break;
            case 0x1480: fieldName = "TEB->TlsSlots[0]"; break;
            case 0x1780: fieldName = "TEB->TlsExpansionSlots"; break;
            default: break;
        }
        if (fieldName) note.push_back(std::string("      ; TEB: ") + fieldName);
        else {
            char b[96]; snprintf(b, sizeof b, "      ; TEB: field at gs:[0x%llX] (no known name)", (unsigned long long)gsOff);
            note.push_back(b);
        }
        if (gsOff == 0x58) {
            // ---- the canonical static-TLS access idiom ----
            //   mov <tlsReg>, gs:[0x58]                  <- this line
            //   mov <blockReg>, [<tlsReg> + <idxReg>*8]  <- pick this thread's block for a slot
            //   mov <obj>,      [<blockReg> + <off>]     <- the thing actually used
            // <idxReg> traces back to a RIP-relative dword load: the SLOT INDEX global.
            // <off> is either a literal displacement or a register set to a constant earlier.
            std::string tlsReg = canon64(destReg(lines[i]));
            std::string blockReg, idxReg;
            for (size_t k = i + 1; k < lines.size() && k <= i + 12; ++k) {
                size_t st = lines[k].find("*8]");
                if (st == std::string::npos) continue;
                size_t br = lines[k].find('[');
                if (br == std::string::npos || br > st) continue;
                std::string inner = lines[k].substr(br + 1, st + 2 - br - 1);
                size_t plus = inner.find('+');
                if (plus == std::string::npos) continue;
                std::string b0 = canon64(TrimCopy(inner.substr(0, plus)));
                std::string ix = TrimCopy(inner.substr(plus + 1));
                { size_t star = ix.find('*'); if (star != std::string::npos) ix = TrimCopy(ix.substr(0, star)); }
                if (!tlsReg.empty() && b0 != tlsReg) continue;      // must index the TLS pointer we saw
                blockReg = canon64(destReg(lines[k]));
                idxReg   = canon64(ix);
                break;
            }
            // Walk back to where the index register was loaded. Follow plain register copies
            // (`mov ecx, r14d`) so the search reaches the original RIP-relative load.
            uint32_t idxGlobal = 0; bool haveIdxGlobal = false;
            if (!idxReg.empty()) {
                std::string want = idxReg;
                for (size_t k = i; k-- > 0 && i - k <= 400; ) {
                    const std::string& l = lines[k];
                    std::string dr = canon64(destReg(l));
                    if (dr.empty() || dr != want) continue;
                    if (has(l, "[rip")) {
                        uint32_t tgt = 0;
                        if (ripTargetOf(k, tgt)) { idxGlobal = tgt; haveIdxGlobal = true; }
                        break;
                    }
                    // register-to-register copy: keep going, now chasing the source register
                    if (has(l, "mov ") && !has(l, "ptr") && !has(l, "[")) {
                        size_t c = l.find(',');
                        if (c == std::string::npos) break;
                        std::string src = TrimCopy(l.substr(c + 1));
                        if (src.empty() || !(src[0] == 'r' || src[0] == 'e')) break;   // immediate: dead end
                        want = canon64(src);
                        continue;
                    }
                    break;      // some other definition of this register; stop guessing
                }
            }
            if (haveIdxGlobal) {
                char b[260];
                if (t.present) {
                    uint32_t peIdx = (uint32_t)(t.indexVA - g.base);
                    if (peIdx == idxGlobal)
                        snprintf(b, sizeof b,
                                 "      ; TLS: slot index from +0x%X (this IS the PE AddressOfIndex) -> CRT static TLS",
                                 idxGlobal);
                    else
                        snprintf(b, sizeof b,
                                 "      ; TLS: slot index from +0x%X (NOT the PE AddressOfIndex +0x%X) -> dynamically allocated slot (TlsAlloc/FlsAlloc/custom)",
                                 idxGlobal, peIdx);
                } else {
                    snprintf(b, sizeof b,
                             "      ; TLS: slot index from +0x%X (module has no TLS directory -> TlsAlloc/FlsAlloc slot)",
                             idxGlobal);
                }
                note.push_back(b);
                snprintf(b, sizeof b, "      ; TLS: pin the slot:  tlsslot %s 0x%X", g.moduleName.c_str(), idxGlobal);
                note.push_back(b);
            } else if (!idxReg.empty()) {
                char b[200];
                snprintf(b, sizeof b,
                         "      ; TLS: slot index held in %s; its defining load is outside this window (widen with --bytes/--full)",
                         idxReg.c_str());
                note.push_back(b);
            }
            // The offset taken out of the block, and whether it can be inline storage.
            if (!blockReg.empty()) {
                for (size_t k = i + 1; k < lines.size() && k <= i + 16; ++k) {
                    const std::string& l = lines[k];
                    size_t br = l.find('[');
                    if (br == std::string::npos) continue;
                    size_t cb = l.find(']', br);
                    if (cb == std::string::npos) continue;
                    std::string inner = l.substr(br + 1, cb - br - 1);
                    if (inner.find("*8") != std::string::npos) continue;      // that's the index step
                    size_t plus = inner.find('+');
                    if (plus == std::string::npos) continue;
                    // Either operand order: [block + off] or [off + block] (MSVC emits both,
                    // e.g. `mov rdi,[rax+r15]` where r15 holds the constant 0x60).
                    std::string lhs = canon64(TrimCopy(inner.substr(0, plus)));
                    std::string rhs = canon64(TrimCopy(inner.substr(plus + 1)));
                    std::string offTok;
                    if      (lhs == blockReg) offTok = TrimCopy(inner.substr(plus + 1));
                    else if (rhs == blockReg) offTok = TrimCopy(inner.substr(0, plus));
                    else continue;
                    long long blkOff = -1;
                    if (offTok.size() > 2 && offTok[0] == '0' && (offTok[1] == 'x' || offTok[1] == 'X'))
                        blkOff = (long long)strtoull(offTok.c_str() + 2, nullptr, 16);
                    else if (!offTok.empty() && isdigit((unsigned char)offTok[0]))
                        blkOff = (long long)strtoull(offTok.c_str(), nullptr, 0);
                    else {
                        // register-held offset, e.g. `mov r15d, 0x60` earlier in the listing.
                        std::string reg = canon64(offTok);
                        for (size_t q2 = k; q2-- > 0 && k - q2 <= 400; ) {
                            const std::string& pl = lines[q2];
                            if (canon64(destReg(pl)) != reg) continue;
                            size_t c = pl.find(',');
                            if (c == std::string::npos) break;
                            std::string src = TrimCopy(pl.substr(c + 1));
                            if (src.size() > 2 && src[0] == '0' && (src[1] == 'x' || src[1] == 'X'))
                                blkOff = (long long)strtoull(src.c_str() + 2, nullptr, 16);
                            else if (!src.empty() && isdigit((unsigned char)src[0]))
                                blkOff = (long long)strtoull(src.c_str(), nullptr, 0);
                            break;
                        }
                    }
                    if (blkOff < 0) break;
                    // Is the loaded value later dereferenced at a displacement bigger than the whole
                    // static block? If so it CANNOT be inline storage — it must be a pointer.
                    std::string loaded = canon64(destReg(l));
                    long long maxDisp = -1;
                    if (!loaded.empty())
                        for (size_t q2 = k + 1; q2 < lines.size() && q2 <= k + 40; ++q2) {
                            size_t b2 = lines[q2].find('[');
                            if (b2 == std::string::npos) continue;
                            size_t e2 = lines[q2].find(']', b2);
                            if (e2 == std::string::npos) continue;
                            std::string in2 = lines[q2].substr(b2 + 1, e2 - b2 - 1);
                            size_t pl2 = in2.find(" + 0x");
                            std::string b0 = canon64(TrimCopy(pl2 == std::string::npos ? in2 : in2.substr(0, pl2)));
                            if (b0 != loaded) continue;                       // must be the BASE register
                            long long dd = (pl2 == std::string::npos) ? 0
                                         : (long long)strtoull(in2.c_str() + pl2 + 5, nullptr, 16);
                            if (dd > maxDisp) maxDisp = dd;
                        }
                    char b[340];
                    if (t.present) {
                        snprintf(b, sizeof b,
                                 "      ; TLS: static TLS block is 0x%llX bytes (raw 0x%llX + zerofill 0x%X)",
                                 (unsigned long long)t.footprint(), (unsigned long long)t.rawSize(), t.zeroFill);
                        note.push_back(b);
                        if (maxDisp > 0 && (unsigned long long)maxDisp >= t.footprint())
                            snprintf(b, sizeof b,
                                     "      ; TLS: [blk+0x%llX] is a POINTER, not inline storage - what it yields is indexed at +0x%llX, far past the 0x%llX-byte block",
                                     (unsigned long long)blkOff, (unsigned long long)maxDisp,
                                     (unsigned long long)t.footprint());
                        else if ((unsigned long long)blkOff >= t.footprint())
                            snprintf(b, sizeof b,
                                     "      ; TLS: [blk+0x%llX] lies PAST the 0x%llX-byte static block - this slot is not the CRT static one",
                                     (unsigned long long)blkOff, (unsigned long long)t.footprint());
                        else
                            snprintf(b, sizeof b,
                                     "      ; TLS: [blk+0x%llX] is inside the 0x%llX-byte block (inline storage or a stored pointer)",
                                     (unsigned long long)blkOff, (unsigned long long)t.footprint());
                        note.push_back(b);
                    }
                    if (haveIdxGlobal)
                        snprintf(b, sizeof b, "      ; TLS: walk it:  ptrchain %s \"gs:[0x58][idx@0x%X]+0x%llX\"",
                                 g.moduleName.c_str(), idxGlobal, (unsigned long long)blkOff);
                    else
                        snprintf(b, sizeof b, "      ; TLS: object is at [block + 0x%llX]", (unsigned long long)blkOff);
                    note.push_back(b);
                    break;
                }
            }
        }
        if (!note.empty()) inserts.push_back({ i, note });
    }
    if (inserts.empty()) return;
    std::string out;
    size_t ip = 0;
    for (size_t i = 0; i < lines.size(); ++i) {
        out += lines[i];
        if (i + 1 < lines.size() || !lines[i].empty()) out += "\n";
        if (ip < inserts.size() && inserts[ip].first == i) {
            for (auto& s : inserts[ip].second) { out += s; out += "\n"; }
            ++ip;
        }
    }
    listing = out;
}

// ---------------------------------------------------------------------------
// "HOW TO PIN THIS STATICALLY" section for `explain`.
//
// Lists the globals a function READS whose on-disk value is zero (so they are
// assigned at runtime) together with every static writer, so the next step after
// "this value isn't in the file" is obvious rather than "attach a debugger".
// ---------------------------------------------------------------------------
static std::string TlsPinSectionFor(const PeGeom& g, uint32_t fnStart, uint32_t fnEnd,
                                    size_t maxGlobals = 8) {
    if (fnEnd <= fnStart) return "";
    const ExSec* s = g.secOf(fnStart);
    if (!s || !(s->ch & 0x20000000u)) return "";
    uint32_t off = fnStart - s->va;
    if (off >= s->rs) return "";
    size_t fo = (size_t)s->rp + off;
    size_t clen = (std::min)((size_t)(fnEnd - fnStart), (size_t)(s->rs - off));
    if (fo + clen > g.img.size()) clen = g.img.size() - fo;

    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return "";
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::set<uint32_t> unresolved;      // globals read here that are 0 on disk
    bool sawTeb = false; std::set<uint32_t> tlsIdxGlobals;
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, g.img.data() + fo, clen, g.base + fnStart, 0, &ins);
    for (size_t i = 0; i < n; ++i) {
        cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
        for (int k = 0; k < d.op_count; ++k) {
            cs_x86_op& op = d.operands[k];
            if (op.type == X86_OP_MEM && op.mem.segment == X86_REG_GS) sawTeb = true;
            if (op.type != X86_OP_MEM || op.mem.base != X86_REG_RIP || op.mem.index != X86_REG_INVALID) continue;
            if (!(op.access & CS_AC_READ)) continue;
            if (in.id == X86_INS_LEA) continue;                   // address-of, not a load
            uint32_t tgt = (uint32_t)((in.address + in.size + (uint64_t)op.mem.disp) - g.base);
            const ExSec* ts = g.secOf(tgt);
            if (!ts || (ts->ch & 0x20000000u)) continue;           // data only
            uint64_t v = 0;
            bool haveRaw = TlsReadStatic(g, tgt, (op.size >= 1 && op.size <= 8) ? op.size : 8, v);
            if (haveRaw && v) continue;                            // already pinned by the file
            if (unresolved.size() < maxGlobals * 4) unresolved.insert(tgt);
        }
    }
    if (n) cs_free(ins, n);
    cs_close(&h);
    if (unresolved.empty()) return "";

    // Keep the report small: the first N by address.
    std::set<uint32_t> want;
    for (uint32_t r : unresolved) { if (want.size() >= maxGlobals) break; want.insert(r); }
    std::map<uint32_t, std::string> names; TlsBuildNameMap(g, names);
    std::vector<TlsRef> refs; TlsScanRefs(g, want, names, refs, 6);

    std::ostringstream o;
    o << "HOW TO PIN THIS STATICALLY (" << want.size() << " global"
      << (want.size() == 1 ? "" : "s") << " this function reads that are 0 on disk";
    if (unresolved.size() > want.size()) o << ", of " << unresolved.size();
    o << ")\n";
    if (sawTeb)
        o << "  This function also reads the TEB (gs:[...]). If it indexes gs:[0x58], run\n"
             "  `tls " << g.moduleName << "` for the TLS directory and `tlsslot " << g.moduleName
          << " <index-global>`\n  to see whether the slot is CRT static TLS or a TlsAlloc/FlsAlloc slot.\n";
    for (uint32_t r : want) {
        size_t nw = 0; for (auto& x : refs) if (x.targetRva == r && x.isWrite) ++nw;
        char b[96]; snprintf(b, sizeof b, "  +0x%-8X", r);
        o << b << "assigned at runtime; " << nw << " static writer(s)\n";
        for (auto& x : refs) {
            if (x.targetRva != r || !x.isWrite) continue;
            char c[220];
            snprintf(c, sizeof c, "      +0x%X in %s   %s", x.siteRva, x.fnName.c_str(), x.text.c_str());
            o << c;
            if (x.sourceCallRva) {
                char e2[128]; snprintf(e2, sizeof e2, "   <- result of %s (+0x%X)", x.sourceCallName.c_str(), x.sourceCallRva);
                o << e2;
            }
            o << "\n";
        }
        if (!nw) o << "      (no static writer in this module — written by imported code or a computed address)\n";
        char d[160]; snprintf(d, sizeof d, "      who else uses it:  tlsslot %s 0x%X\n", g.moduleName.c_str(), r);
        o << d;
    }
    o << "\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// Wrappers used by `func` / `explain`, which are defined EARLIER in Cli.cpp than
// PeGeom is. They are forward-declared there with these PeGeom-free signatures.
// Both bail out cheaply before loading the PE when there is nothing to add.
// ---------------------------------------------------------------------------
static void TlsAnnotateListing(const std::string& moduleTok, const std::string& dllOverride,
                               uint32_t fnStart, std::string& listing) {
    if (listing.find("gs:[") == std::string::npos) return;      // cheap gate: no TEB access
    PeGeom g; if (!LoadPeGeom(moduleTok, dllOverride, g)) return;
    AnnotateTlsIdiom(listing, g, fnStart);
}

static std::string TlsPinSection(const std::string& moduleTok, const std::string& dllOverride,
                                 uint32_t fnStart, uint32_t fnEnd) {
    PeGeom g; if (!LoadPeGeom(moduleTok, dllOverride, g)) return "";
    return TlsPinSectionFor(g, fnStart, fnEnd);
}

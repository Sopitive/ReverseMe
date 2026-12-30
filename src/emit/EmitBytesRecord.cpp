// EmitBytesRecord.cpp — bytes.json (what is kept as original bytes and why) and the console report.
#include "EmitBytes.h"
#include "EmitUtil.h"
#include "dc/Image.h"
#include <algorithm>

namespace emitall {

namespace {

std::string HexS(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
const char* const kWhat[kWhatN] = { "call", "jmp", "jcc", "rip_data", "rip_code", "imgrel", "abs64", "unwind", "eh_table", "jump_table" };

std::vector<std::string> Split(const std::string& s) {
    std::vector<std::string> v; size_t a = 0, e;
    while ((e = s.find(';', a)) != std::string::npos) { v.push_back(s.substr(a, e - a)); a = e + 1; }
    v.push_back(s.substr(a));
    return v;
}

std::string EhKind(const EhCount& e) {
    std::string k;
    auto add = [&](const char* s) { k += (k.empty() ? "" : ",") + std::string(s); };
    if (e.cxxCatch) add("cxx-catch"); else if (e.cxxCleanup) add("cxx-cleanup"); else if (e.cxx) add("cxx");
    if (e.sehExcept) add("seh-except"); else if (e.sehFinally) add("seh-finally"); else if (e.seh) add("seh");
    if (e.gs) add("gs");
    if (e.unknown) add("unknown");
    return k.empty() ? "none" : k;
}

} // namespace

void WriteBytesRecord(Model& m, const Ctx& c, const Options& o, BytesPlan& plan) {
    std::string j = "{\n  \"schema\": 1,\n  \"module\": " + JsonStr(c.module) + ",\n  \"image_base\": \"0x" + HexS(c.base) + "\",\n  \"target\": \"" + (m.msvc ? "msvc" : "clang") +
                    "\",\n  \"eh_policy\": \"" + o.bytesEh + "\",\n  \"assemble\": \"clang -c --target=x86_64-pc-windows-msvc bytes.S -o bytes.obj\",\n  \"blobs\": [";
    size_t codeBytes = 0, dataPieces = 0, dataBytes = 0, pieces = 0;
    bool first = true;
    for (auto& [root, b] : plan.blobs) {
        size_t fx[kWhatN] = {};
        std::string ps;
        for (uint32_t pb : b.pieces) {
            auto it = plan.pieces.find(pb); if (it == plan.pieces.end()) continue;
            const Piece& p = it->second;
            for (auto& f : p.fix) ++fx[f.what];
            ++pieces;
            ps += std::string(ps.empty() ? "" : ", ") + "{\"rva\": \"0x" + HexS(p.rva) + "\", \"size\": " + std::to_string(p.size) + ", \"symbol\": " + JsonStr(p.rva == p.root ? BytesSymOf(m, p.rva) : "rmc_" + HexS(c.base + p.rva)) +
                  ", \"pdata\": " + (p.pdata ? "true" : "false") + ", \"unwind\": " + (p.pdata ? "\"0x" + HexS(p.unwind) + "\"" : "null") + ", \"raw_gaps\": " + std::to_string(p.raw.size()) + "}";
        }
        std::string why = "[";
        for (auto& w : Split(b.why)) why += std::string(why.size() > 1 ? ", " : "") + JsonStr(w);
        why += "]";
        std::string fs = "{";
        for (int k = 0; k < kWhatN; ++k) if (fx[k]) fs += std::string(fs.size() > 1 ? ", " : "") + "\"" + kWhat[k] + "\": " + std::to_string(fx[k]);
        fs += "}";
        auto e = plan.eh.find(root);
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"0x" + HexS(root) + "\", \"va\": \"0x" + HexS(c.base + root) + "\", \"symbol\": " + JsonStr(BytesSymOf(m, root)) +
             ", \"size\": " + std::to_string(b.bytes) + ", \"why\": " + why + ", \"eh\": " + JsonStr(e != plan.eh.end() ? EhKind(e->second) : "none") +
             ", \"fixups\": " + fs + ", \"pieces\": [" + ps + "]";
        if (!b.errors.empty()) { j += ", \"errors\": ["; for (size_t k = 0; k < b.errors.size() && k < 5; ++k) j += std::string(k ? ", " : "") + JsonStr(b.errors[k]); j += "]"; }
        j += "}";
        first = false; codeBytes += b.bytes;
    }
    j += "\n  ],\n  \"data_pieces\": [";
    first = true;
    for (auto& [rva, p] : plan.pieces) {
        if (p.code) continue;
        ++dataPieces; dataBytes += p.size;
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"0x" + HexS(rva) + "\", \"size\": " + std::to_string(p.size) + ", \"kind\": " + JsonStr(p.kind) + ", \"section\": " + JsonStr(p.section) + ", \"fixups\": " + std::to_string(p.fix.size()) + "}";
        first = false;
    }
    j += "\n  ],\n  \"c_unlinkable\": [";   // C functions that call a helper dc printed and nothing defines: they cannot link, keep them as bytes
    first = true;
    for (auto& [r, f] : m.fns) {
        std::string calls;
        for (auto& w : f.calledIds) if (m.undeclared.count(w)) calls += std::string(calls.empty() ? "" : ", ") + JsonStr(w);
        if (calls.empty()) continue;
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"0x" + HexS(r) + "\", \"calls\": [" + calls + "]}"; first = false;
    }
    j += "\n  ],\n  \"delay_stubs\": [";
    first = true;
    for (auto& [r, slot] : plan.delayStubs) {
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"0x" + HexS(r) + "\", \"symbol\": " + JsonStr(BytesSymOf(m, r)) + ", \"slot\": \"0x" + HexS(slot) + "\"}"; first = false;
    }
    j += "\n  ],\n  \"linker_made\": [";
    first = true;
    for (uint32_t r : plan.linkerMade) { j += std::string(first ? "" : ",") + "\"0x" + HexS(r) + "\""; first = false; }
    j += "],\n  \"stayed_c\": [";
    first = true;
    for (auto& [r, why] : plan.failed) {
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"0x" + HexS(r) + "\", \"reason\": " + JsonStr(why) + "}"; first = false;
    }
    j += "\n  ],\n  \"unresolved\": [";
    first = true;
    for (auto& u : plan.unresolved) { j += std::string(first ? "" : ",") + "\n    " + JsonStr(u); first = false; }
    j += "\n  ],\n  \"totals\": {\"blobs\": " + std::to_string(plan.blobs.size()) + ", \"code_pieces\": " + std::to_string(pieces) + ", \"code_bytes\": " + std::to_string(codeBytes) +
         ", \"data_pieces\": " + std::to_string(dataPieces) + ", \"data_bytes\": " + std::to_string(dataBytes) + ", \"fixups\": {";
    for (int k = 0; k < kWhatN; ++k) j += std::string(k ? ", " : "") + "\"" + kWhat[k] + "\": " + std::to_string(plan.fixes[k]);
    j += "}}\n}\n";
    WriteFile(o.out + "/bytes.json", j);
}

void PrintBytesReport(Model& m, const Ctx& c, const Options& o, BytesPlan& plan, bool ok) {
    std::map<std::string, std::pair<size_t, size_t>> byWhy;
    size_t total = 0;
    for (auto& [r, b] : plan.blobs) {
        total += b.bytes;
        for (auto& w : Split(b.why)) { std::string k = w.substr(0, w.find(':')); ++byWhy[k].first; byWhy[k].second += b.bytes; }
    }
    printf("  original bytes: %zu functions, %zu code bytes in bytes.S  (bytes.json, bytes_fixups.jsonl)\n", plan.blobs.size(), total);
    for (auto& [k, v] : byWhy) printf("    %-14s %6zu functions %10zu B\n", k.c_str(), v.first, v.second);
    printf("    fixups:");
    for (int k = 0; k < kWhatN; ++k) if (plan.fixes[k]) printf(" %s %zu", kWhat[k], plan.fixes[k]);
    size_t dp = 0, db = 0; for (auto& [r, p] : plan.pieces) if (!p.code) { ++dp; db += p.size; }
    printf("\n    data pieces: %zu (%zu B: unwind info, C++ EH tables, jump tables)\n", dp, db);
    size_t unl = 0;
    for (auto& [r, f] : m.fns) for (auto& w : f.calledIds) if (m.undeclared.count(w)) { ++unl; break; }
    if (unl) printf("    %zu C functions call helpers nothing defines (bytes.json \"c_unlinkable\"): add them to --bytes before linking\n", unl);
    if (!plan.delayStubs.empty() || !plan.linkerMade.empty())
        printf("    import thunks: %zu delay-load stubs written as `jmp [__imp_X]`; %zu left to the linker (import thunks, /DELAYLOAD helpers)\n", plan.delayStubs.size(), plan.linkerMade.size());
    if (!plan.failed.empty()) printf("    %zu selected functions stayed C or omitted (analysis refused them: bytes.json \"stayed_c\")\n", plan.failed.size());
    size_t dropped = 0;
    for (auto& [r, b] : plan.blobs) if (!b.errors.empty()) { if (dropped++ < 5) fprintf(stderr, "[bytes] 0x%llX dropped at write: %s\n", (unsigned long long)(c.base + r), b.errors.back().c_str()); }
    if (dropped) printf("    %zu blobs dropped at write (fixups without a symbol: bytes.json \"errors\"); their functions are missing from bytes.S\n", dropped);
    if (!ok) printf("    %zu fixups have no symbol (bytes.json \"unresolved\"; the link will fail on them)\n", plan.unresolved.size());
}

} // namespace emitall

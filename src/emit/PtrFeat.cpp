// PtrFeat.cpp -- `reverseme ptrfeat <module> [--out F.tsv] [--rebase B]`: one row per data-section pointer candidate (PtrCands.h)
// with its feature vector (PtrFeatures.h), the hand rule's decision, and -- when the module carries a .reloc table --
// the true label (the site is a DIR64 relocation). The training rows of the pointer classifier (tools/ptrmodel/train.py),
// and the hand rule's score on any relocated module.
#include "emit/EmitAll.h"
#include "emit/PeInfo.h"
#include "emit/PtrFeatures.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <string>
#include <unordered_set>

namespace emitall {

int RunPtrFeatVerb(const std::string& pePath, const std::string& module, int argc, char** argv) {
    std::string out; uint64_t rebase = 0;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out" && i + 1 < argc) out = argv[++i];
        else if (a == "--rebase" && i + 1 < argc) rebase = strtoull(argv[++i], nullptr, 0);
    }
    dc::Image im; std::string err;
    if (!im.load(pePath, err)) { fprintf(stderr, "[ERROR] ptrfeat: %s\n", err.c_str()); return 2; }
    PeInfo pe = ReadPeInfo(im);
    bool labelled = !(pe.fileChars & 0x1) && !pe.reloc64.empty();   // real relocations, not recovered ones
    // --rebase B: load the module as if at B, its DIR64 sites moved by the delta. A DLL at 0x180000000 has no qword that
    // only LOOKS like a pointer (10.0f beside an int 1 is 0x1_41200000: below the image); at an exe's 0x140000000 the
    // same data has them -- every in-range qword that is no relocation is a true negative, as in a /FIXED exe's data
    if (rebase) {
        if (!labelled) { fprintf(stderr, "[ERROR] ptrfeat: --rebase needs a module with a .reloc table\n"); return 2; }
        uint64_t delta = rebase - im.base;
        for (uint32_t r : pe.reloc64) if (im.valid(r, 8)) { uint64_t v = im.u64(r) + delta; memcpy(&im.img[r], &v, 8); }
        im.base = rebase;
    }
    std::unordered_set<uint32_t> rel(pe.reloc64.begin(), pe.reloc64.end());
    std::vector<PtrCand> cand = EnumeratePtrCandidates(im);
    PtrFeatCtx C(im, cand);
    FILE* f = out.empty() ? stdout : fopen(out.c_str(), "wb");
    if (!f) { fprintf(stderr, "[ERROR] ptrfeat: cannot write %s\n", out.c_str()); return 2; }
    fprintf(f, "module\tsite\ttarget\tlabel\theuristic");
    for (auto& n : PtrFeatNames()) fprintf(f, "\t%s", n.c_str());
    fputc('\n', f);
    size_t tp = 0, fp = 0, fn = 0, tn = 0, acc = 0, pos = 0;
    for (size_t i = 0; i < cand.size(); ++i) {
        const PtrCand& c = cand[i];
        bool h = PtrHeuristicAccept(im, c, C.sites);
        acc += h;
        int label = labelled ? (rel.count(c.site) ? 1 : 0) : -1;
        if (label == 1) ++pos;
        if (labelled) { if (h && label) ++tp; else if (h) ++fp; else if (label) ++fn; else ++tn; }
        fprintf(f, "%s\t0x%X\t0x%X\t%d\t%d", module.c_str(), c.site, c.target, label, h ? 1 : 0);
        for (float x : PtrFeatures(C, i)) { if (x == (float)(int)x) fprintf(f, "\t%d", (int)x); else fprintf(f, "\t%.4f", x); }
        fputc('\n', f);
    }
    if (f != stdout) fclose(f);
    // relocations no candidate covers: pointers the scan never sees (unaligned, or into no section)
    size_t uncovered = 0;
    if (labelled) { std::unordered_set<uint32_t> cs(C.sites.begin(), C.sites.end());
        for (uint32_t r : pe.reloc64) { const dc::Section* s = im.sectionOf(r); if (s && !s->exec() && s->name != ".pdata" && s->name != ".xdata" && s->name != ".rsrc" && !cs.count(r)) ++uncovered; } }
    fprintf(stderr, "ptrfeat %s: %zu candidates, hand rule accepts %zu (schema %d)\n", module.c_str(), cand.size(), acc, kPtrFeatSchema);
    if (labelled) {
        double P = tp + fp ? (double)tp / (tp + fp) : 0, R = tp + fn ? (double)tp / (tp + fn) : 0;
        fprintf(stderr, "  labelled by .reloc: %zu pointers among the candidates; hand rule TP %zu FP %zu FN %zu TN %zu  precision %.5f recall %.5f\n",
                pos, tp, fp, fn, tn, P, R);
        fprintf(stderr, "  data-section DIR64 relocations no candidate covers (unaligned / outside the scan): %zu\n", uncovered);
    } else fprintf(stderr, "  no .reloc table: label column is -1\n");
    return 0;
}

} // namespace emitall

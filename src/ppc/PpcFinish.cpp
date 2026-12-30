#include "PpcDiscover.h"
#include <algorithm>

namespace ppc {

void FinishAnalysis(Analysis& A, const std::vector<disc::RawBr>& raw) {
    const Image& im = *A.img;
    (void)im;
    std::set<uint32_t> called;
    for (auto& b : raw) {
        const Fn* o = A.ownerAt(b.site);
        if (!o) continue;
        Edge e; e.site = b.site; e.target = b.target;
        if (b.lk) e.kind = EK_CALL;
        else if (b.target >= o->b && b.target < o->e) continue;
        else e.kind = b.cond ? EK_COND : EK_TAIL;
        if (!A.fnAt(b.target)) continue;
        A.edges.push_back(e);
        called.insert(b.target);
    }
    std::sort(A.edges.begin(), A.edges.end(), [](const Edge& a, const Edge& b) { return a.site < b.site; });
    // funclets: exactly the unwind / catch / filter functions the exception tables name
    ParseEhRecords(A);
    for (auto& e : A.eh)
        for (uint32_t t : e.funclets) {
            size_t lo = 0, hi = A.fns.size();
            while (lo < hi) { size_t m = (lo + hi) / 2; if (A.fns[m].b < t) lo = m + 1; else hi = m; }
            if (lo < A.fns.size() && A.fns[lo].b == t && (A.fns[lo].how & DF_PDATA)) { A.fns[lo].how |= DF_FUNCLET; A.fns[lo].parent = e.fn; }
        }
    BuildRefs(A);
    ScanStrings(A);
    BuildVtables(A);
    FindIndirectCalls(A);
}

}  // namespace ppc

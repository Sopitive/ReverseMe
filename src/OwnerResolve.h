#pragma once
// ---------------------------------------------------------------------------
// OwnerResolve.h  --  WHICH FUNCTION does this address belong to?  (P0.2)
//
// A hit inside a function the analyzer never indexed used to print
// `in (no function)+0x0`, forcing the reader to map the address back to an owner
// by hand -- twice in one session, on the two addresses that mattered most.
//
// The analyzer's function list is not exhaustive: short leaves without unwind
// data are missing, and .pdata continuation records split one logical function
// into several ranges. So resolve in descending order of trust and ALWAYS report
// which method answered, because "nearest preceding start" is a guess and must
// never be mistaken for an indexed fact.
//
// Shared by fieldwrite, fieldread/fieldio and ripxref so they can never disagree
// about who owns an address.
//
// Include AFTER: RvaScope, decpp (DecompPostProcess.h), ExSec, capstone.
// ---------------------------------------------------------------------------

namespace fieldpp {

struct Owner {
    uint32_t begin = 0, end = 0;
    const char* how = "none";        // "analyzer" | "pdata" | "scope" | "nearest" | "none"
    std::pair<uint32_t, uint32_t> pair() const { return { begin, end }; }
};

inline const char* ownerSuffix(const char* how) {
    if (!how || !*how) return "";
    switch (how[0]) {
        case 'p': return " (via .pdata)";
        case 's': return " (via --in/--range)";
        case 'n': return how[1] == 'e' ? " (nearest preceding start - UNVERIFIED)" : "";  // nearest vs none
        default:  return "";                                                              // analyzer: the normal case
    }
}

// `fns` must be sorted by begin. `allowNearest` enables the last-resort guess.
inline Owner resolveOwner(const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& dsecs,
                          const std::vector<std::pair<uint32_t, uint32_t>>& fns,
                          const RvaScope& scope, uint32_t r, bool allowNearest) {
    Owner ow;
    size_t lo = 0, hi = fns.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].first <= r) lo = m + 1; else hi = m; }
    if (lo > 0 && r < fns[lo - 1].second) { ow.begin = fns[lo - 1].first; ow.end = fns[lo - 1].second; ow.how = "analyzer"; return ow; }
    { uint32_t a = 0, b = 0;
      if (decpp::pdataBounds(img, dsecs, r, a, b) && b > a) { ow.begin = a; ow.end = b; ow.how = "pdata"; return ow; } }
    for (auto& sr : scope.ranges) if (r >= sr.first && r < sr.second) { ow.begin = sr.first; ow.end = sr.second; ow.how = "scope"; return ow; }
    // Last resort, and only ever as a labelled guess: the closest function start
    // before the hit, and only when it is close enough to be plausible.
    if (allowNearest && lo > 0 && r - fns[lo - 1].first <= 0x2000) {
        ow.begin = fns[lo - 1].first; ow.end = r + 1; ow.how = "nearest";
    }
    return ow;
}


} // namespace fieldpp

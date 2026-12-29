#pragma once
#include "cls/Walk.h"
#include <map>
#include <unordered_set>

namespace rmcls {

struct WalkSt {
    int64_t th[16]; int64_t ob[16]; uint32_t vt[16]; bool edx[16]; std::map<int32_t, int64_t> stk, stkOb;
    void reset() { for (int i = 0; i < 16; ++i) { th[i] = kNoThis; ob[i] = 0; vt[i] = 0; edx[i] = false; } th[1] = 0; edx[2] = true; stk.clear(); stkOb.clear(); }
    void clear(int r) { if (r >= 0) { th[r] = kNoThis; ob[r] = 0; vt[r] = 0; edx[r] = false; } }
};

// csh is passed as void* so callers need not include capstone. One handle per thread (cs_open is not shared).
void* WalkOpen();
void WalkClose(void* h);
FnScan WalkFn(const dc::Image& im, void* h, uint32_t fn, uint32_t end, const std::unordered_set<uint32_t>& vtSet, bool wantAcc = false);

}  // namespace rmcls

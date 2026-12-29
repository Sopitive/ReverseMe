// driver/Dispatch.cpp -- DRIVER_OBJECT setup in DriverEntry: MajorFunction[], DriverUnload, DriverStartIo, AddDevice, FastIoDispatch.
//
// DRIVER_OBJECT (x64): +0x30 DriverExtension (+8 AddDevice), +0x50 FastIoDispatch, +0x60 DriverStartIo, +0x68 DriverUnload,
// +0x70 MajorFunction[28]. DriverEntry's first argument is followed through register copies and, one call at a time (to depth 4),
// into callees that receive it as their first argument; a store of a code address to one of those fields is a handler.
#include "driver/Analyze.h"

namespace drv {

namespace {
struct Found { std::map<int, Dispatch> mj; std::vector<Slot> slots; std::set<uint32_t> seen; };

class W : public pex::Walker {
public:
    W(Ctx& cx, Found& f, uint32_t fn, int depth) : pex::Walker(cx.ci), c(cx), F(f), fn_(fn), depth_(depth) {}
    void OnStore(const pex::Ins& x, const pex::Val& base, int64_t disp, bool indexed, const pex::Val& src) override {
        if (src.k != pex::Val::Addr || !c.IsCodeRva((uint32_t)src.v)) return;
        uint32_t h = (uint32_t)src.v;
        if (base.k == pex::Val::Arg && base.v == 0) {
            if (indexed) { if (disp == 0x70) for (int i = 0; i < 28; ++i) F.mj[i] = Mk(i, h, x, true); return; }
            if (disp >= 0x70 && disp < 0x70 + 28 * 8 && !((disp - 0x70) & 7)) { int i = (int)((disp - 0x70) / 8); F.mj[i] = Mk(i, h, x, false); }
            else if (disp == 0x68) Add("DriverUnload", h, x);
            else if (disp == 0x60) Add("DriverStartIo", h, x);
        } else if (base.k == pex::Val::ArgField && base.arg == 0 && base.v == 0x30 && disp == 8 && !indexed) Add("AddDevice", h, x);
    }
    void OnCall(const pex::Ins& x) override {
        if (depth_ >= 4 || !x.target || !c.IsFnStart(x.target) || reg[pex::RCX].k != pex::Val::Arg || reg[pex::RCX].v != 0) return;
        if (!F.seen.insert(x.target).second) return;
        W w(c, F, x.target, depth_ + 1); w.SetArg(pex::RCX, 0);
        if (reg[pex::RDX].k == pex::Val::Arg) w.SetArg(pex::RDX, (int)reg[pex::RDX].v);
        w.Run(c.Code(x.target));
    }
private:
    Dispatch Mk(int i, uint32_t h, const pex::Ins& x, bool def) { Dispatch d; d.mj = i; d.mjName = MjName(i) + std::string(def ? " (default for all)" : ""); d.handler = h; d.insn = x.rva; d.fn = fn_; return d; }
    void Add(const char* f, uint32_t h, const pex::Ins& x) { Slot s; s.field = f; s.handler = h; s.insn = x.rva; s.fn = fn_; F.slots.push_back(s); }
    Ctx& c; Found& F; uint32_t fn_; int depth_;
};
} // namespace

void FindDispatch(Ctx& c) {
    Report& R = *c.R; Found F; uint32_t e = R.realEntry; if (!e) return;
    const auto& code = c.Code(e);
    if (code.empty()) { R.notes.push_back("DriverEntry has no unwind data; dispatch table not recovered"); return; }
    F.seen.insert(e);
    W w(c, F, e, 0); w.SetArg(pex::RCX, 0); w.SetArg(pex::RDX, 1); w.Run(code);
    for (auto& kv : F.mj) { kv.second.mjName = std::string(MjName(kv.first)) + (kv.second.mjName.find("default") != std::string::npos ? " (default)" : ""); R.dispatch.push_back(kv.second); }
    R.slots.insert(R.slots.end(), F.slots.begin(), F.slots.end());
}

} // namespace drv

// driver/Wdf.cpp -- KMDF: the bind info, the WdfFunctions[] calls and the callback structures handed to WdfDriverCreate & co.
//
// WdfVersionBind receives a WDF_BIND_INFO {Size, Component -> L"KmdfLibrary", Version{Major,Minor,Build}, FuncCount, FuncTable, Module}.
// FuncTable is the address of the driver's `WdfFunctions_0xxxx` pointer variable; every framework call is
// `mov rax, [that variable]; call [rax + index*8]`, and the index is the position of the API in the public WDFFUNCENUM (WdfNames.h).
#include "driver/Analyze.h"
#include "driver/WdfNames.h"
#include <cstring>

namespace drv {

namespace {
struct Cfg { const char* api; int argReg; int stackArg; struct { int off; const char* role; } f[18]; };
const Cfg kCfgs[] = {
    { "WdfDriverCreate", -1, 0x20, { {8, "EvtDriverDeviceAdd"}, {0x10, "EvtDriverUnload"}, {0, nullptr} } },
    { "WdfIoQueueCreate", pex::R8, 0, { {0x10, "EvtIoDefault"}, {0x18, "EvtIoRead"}, {0x20, "EvtIoWrite"}, {0x28, "EvtIoDeviceControl"}, {0x30, "EvtIoInternalDeviceControl"},
        {0x38, "EvtIoStop"}, {0x40, "EvtIoResume"}, {0x48, "EvtIoCanceledOnQueue"}, {0, nullptr} } },
    { "WdfDeviceInitSetPnpPowerEventCallbacks", pex::R8, 0, { {8, "EvtDeviceD0Entry"}, {0x10, "EvtDeviceD0EntryPostInterruptsEnabled"}, {0x18, "EvtDeviceD0Exit"},
        {0x20, "EvtDeviceD0ExitPreInterruptsDisabled"}, {0x28, "EvtDevicePrepareHardware"}, {0x30, "EvtDeviceReleaseHardware"}, {0x38, "EvtDeviceSelfManagedIoCleanup"},
        {0x40, "EvtDeviceSelfManagedIoFlush"}, {0x48, "EvtDeviceSelfManagedIoInit"}, {0x50, "EvtDeviceSelfManagedIoSuspend"}, {0x58, "EvtDeviceSelfManagedIoRestart"},
        {0x60, "EvtDeviceSurpriseRemoval"}, {0x68, "EvtDeviceQueryRemove"}, {0x70, "EvtDeviceQueryStop"}, {0x78, "EvtDeviceUsageNotification"}, {0x80, "EvtDeviceRelationsQuery"}, {0, nullptr} } },
    { "WdfDeviceInitSetFileObjectConfig", pex::R8, 0, { {8, "EvtDeviceFileCreate"}, {0x10, "EvtFileClose"}, {0x18, "EvtFileCleanup"}, {0, nullptr} } },
    { "WdfTimerCreate", pex::R8, 0, { {8, "EvtTimerFunc"}, {0, nullptr} } },
    { "WdfWorkItemCreate", pex::R8, 0, { {8, "EvtWorkItemFunc"}, {0, nullptr} } },
    { "WdfDpcCreate", pex::R8, 0, { {8, "EvtDpcFunc"}, {0, nullptr} } },
};

class W : public pex::Walker {
public:
    W(Ctx& cx, uint32_t fn, uint32_t tv) : pex::Walker(cx.ci), c(cx), fn_(fn), tv_(tv) {}
    void OnCall(const pex::Ins& x) override {
        // the framework slot being called: `call [rax + index*8]` after `mov rax, [WdfFunctions]`, or (control flow guard) `mov rax, [rax + index*8]; call [__guard_dispatch_icall_fptr]` / `call rax`
        int64_t d = -1;
        if (!x.indirect || x.nops < 1) return;
        const pex::Op& o = x.op[0];
        if (o.k == pex::Op::Mem && o.index == pex::RNONE && o.reg >= 0 && o.reg < 16) { const pex::Val& t = reg[o.reg]; if (t.k == pex::Val::Global && t.v == tv_) d = o.imm; }
        else if (o.k == pex::Op::R && o.reg >= 0 && o.reg < 16) { const pex::Val& t = reg[o.reg]; if (t.k == pex::Val::GField && t.v == tv_) d = t.arg; }
        else if (o.k == pex::Op::Mem && o.reg == pex::RIP && !c.slotName.count(o.ripTarget)) { const pex::Val& t = reg[pex::RAX]; if (t.k == pex::Val::GField && t.v == tv_) d = t.arg; }
        if (d < 0 || (d & 7) || (d >> 3) >= (int64_t)kWdfFunctionCount) return;
        WdfCall w; w.insn = x.rva; w.fn = fn_; w.index = (unsigned)(d >> 3); w.name = kWdfNames[w.index]; c.R->wdf.push_back(w);
        for (auto& cf : kCfgs) if (w.name == cf.api) Config(cf, x);
    }
private:
    void Config(const Cfg& cf, const pex::Ins& x) {
        pex::Val p;
        if (cf.argReg >= 0) p = reg[cf.argReg]; else { auto it = slot.find(Key(pex::RSP, cf.stackArg)); if (it != slot.end()) p = it->second; }
        if (p.k != pex::Val::Stack) return;
        for (int i = 0; cf.f[i].role; ++i) {
            auto it = slot.find(Key(p.arg, p.v + cf.f[i].off)); if (it == slot.end() || it->second.k != pex::Val::Addr || !c.IsFnStart((uint32_t)it->second.v)) continue;
            Callback cb; cb.api = cf.api; cb.role = cf.f[i].role; cb.site = x.rva; cb.fn = fn_; cb.target = (uint32_t)it->second.v; c.R->callbacks.push_back(cb);
        }
    }
    Ctx& c; uint32_t fn_, tv_;
};

bool BindInfo(Ctx& c, uint32_t& tableVar) {
    static const uint8_t pat[22] = { 'K',0,'m',0,'d',0,'f',0,'L',0,'i',0,'b',0,'r',0,'a',0,'r',0,'y',0 };
    const auto& g = c.im.img; uint32_t strRva = 0;
    for (auto& s : c.im.secs) { uint64_t e = std::min<uint64_t>((uint64_t)s.va + s.vs, g.size());
        for (uint64_t i = s.va; i + 22 <= e && !strRva; ++i) if (g[i] == 'K' && !memcmp(&g[i], pat, 22)) strRva = (uint32_t)i; }
    if (!strRva) return false;
    uint64_t want = c.im.base + strRva;
    for (uint32_t loc : c.im.relocs) {
        if (loc < 8 || c.ci.U64(loc) != want) continue;
        uint32_t st = loc - 8, ft = (uint32_t)(c.ci.U64(st + 32) - c.im.base);
        c.R->wdfMajor = c.ci.U32(st + 16); c.R->wdfMinor = c.ci.U32(st + 20); c.R->wdfCount = c.ci.U32(st + 28); c.R->wdfTable = ft; tableVar = ft; return true;
    }
    return false;
}
} // namespace

void FindWdf(Ctx& c) {
    Report& R = *c.R; uint32_t tv = 0;
    if (!c.Imports("WdfVersionBind")) return;
    if (!BindInfo(c, tv)) { R.notes.push_back("KMDF: WdfVersionBind is imported but the WDF_BIND_INFO structure was not found"); return; }
    if (R.wdfCount > kWdfFunctionCount) R.notes.push_back("KMDF " + std::to_string(R.wdfMajor) + "." + std::to_string(R.wdfMinor) + " has more functions than the embedded name list; the extra slots are unnamed");
    for (auto& f : c.ci.fns) {
        if (f.head != f.begin) continue;
        const auto& code = c.Code(f.begin); if (code.empty()) continue;
        W w(c, f.begin, tv); w.Run(code);
    }
    std::set<uint32_t> seen;
    for (auto& w : R.wdf) if (w.name == "WdfDriverCreate" && seen.insert(w.fn).second) { Slot s; s.field = "DriverEntry (WDF user)"; s.handler = w.fn; s.insn = w.insn; s.fn = w.fn; R.slots.push_back(s); }
}

} // namespace drv

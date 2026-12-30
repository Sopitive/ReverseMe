// driver/Callbacks.cpp -- routines handed to kernel registration APIs (process / thread / image notify, registry and object callbacks,
// DPC / timer / work item / thread start routines, bug-check, PnP and power notification, WFP callouts, comm ports, completion).
// The argument is a code address loaded with lea just before the call (register or [rsp+0x20..] slot); structures built in the
// caller's frame (ObRegisterCallbacks, FwpsCalloutRegister) are read field by field from the spilled stores.
#include "driver/Analyze.h"
#include <cstring>

namespace drv {

namespace {
struct Field { int off; const char* role; };
struct Spec { const char* api; int arg; const char* role; int structArg; Field f[8]; };
// arg >= 0: that argument IS the routine;  structArg >= 0: that argument points to a structure with routine fields.
const Spec kSpecs[] = {
    { "PsSetCreateProcessNotifyRoutine", 0, "CreateProcessNotifyRoutine", -1, {} }, { "PsSetCreateProcessNotifyRoutineEx", 0, "CreateProcessNotifyRoutineEx", -1, {} },
    { "PsSetCreateProcessNotifyRoutineEx2", 1, "CreateProcessNotifyRoutineEx2", -1, {} }, { "PsSetCreateThreadNotifyRoutine", 0, "CreateThreadNotifyRoutine", -1, {} },
    { "PsSetCreateThreadNotifyRoutineEx", 1, "CreateThreadNotifyRoutineEx", -1, {} }, { "PsSetLoadImageNotifyRoutine", 0, "LoadImageNotifyRoutine", -1, {} },
    { "PsSetLoadImageNotifyRoutineEx", 0, "LoadImageNotifyRoutineEx", -1, {} }, { "CmRegisterCallback", 0, "CmCallback", -1, {} }, { "CmRegisterCallbackEx", 0, "CmCallbackEx", -1, {} },
    { "KeRegisterBugCheckCallback", 1, "BugCheckCallback", -1, {} }, { "KeRegisterBugCheckReasonCallback", 1, "BugCheckReasonCallback", -1, {} },
    { "IoRegisterPlugPlayNotification", 4, "PnpNotificationCallback", -1, {} }, { "IoRegisterFsRegistrationChange", 1, "FsRegistrationChange", -1, {} },
    { "IoRegisterFsRegistrationChangeEx", 1, "FsRegistrationChange", -1, {} }, { "PoRegisterPowerSettingCallback", 2, "PowerSettingCallback", -1, {} },
    { "ExRegisterCallback", 1, "ExCallback", -1, {} }, { "KeInitializeDpc", 1, "DeferredRoutine", -1, {} }, { "KeInitializeThreadedDpc", 1, "ThreadedDpcRoutine", -1, {} },
    { "IoInitializeDpcRequest", 1, "DpcRoutine", -1, {} }, { "IoInitializeTimer", 1, "IoTimerRoutine", -1, {} }, { "IoQueueWorkItem", 1, "WorkItemRoutine", -1, {} },
    { "IoQueueWorkItemEx", 1, "WorkItemRoutineEx", -1, {} }, { "PsCreateSystemThread", 5, "ThreadStartRoutine", -1, {} }, { "IoCreateSystemThread", 6, "ThreadStartRoutine", -1, {} },
    { "KeRegisterNmiCallback", 0, "NmiCallback", -1, {} }, { "IoSetCompletionRoutineEx", 2, "CompletionRoutine", -1, {} }, { "IoRegisterContainerNotification", 1, "ContainerNotification", -1, {} },
    { "IoCsqInitialize", 1, "CsqInsertIrp", -1, {} }, { "FltCreateCommunicationPort", 4, "ConnectNotifyCallback", -1, {} },
    { "FwpsCalloutRegister0", -1, nullptr, 1, { {0x18, "ClassifyFn"}, {0x20, "NotifyFn"}, {0x28, "FlowDeleteFn"}, {0, nullptr} } },
    { "FwpsCalloutRegister1", -1, nullptr, 1, { {0x18, "ClassifyFn"}, {0x20, "NotifyFn"}, {0x28, "FlowDeleteFn"}, {0, nullptr} } },
    { "FwpsCalloutRegister2", -1, nullptr, 1, { {0x18, "ClassifyFn"}, {0x20, "NotifyFn"}, {0x28, "FlowDeleteFn"}, {0, nullptr} } },
    { "FwpsCalloutRegister3", -1, nullptr, 1, { {0x18, "ClassifyFn"}, {0x20, "NotifyFn"}, {0x28, "FlowDeleteFn"}, {0, nullptr} } },
};

class W : public pex::Walker {
public:
    W(Ctx& cx, uint32_t f) : pex::Walker(cx.ci), c(cx), fn_(f) {}
    void OnCall(const pex::Ins& x) override {
        std::string n = c.CalleeName(x); if (n.empty()) return;
        for (auto& s : kSpecs) {
            if (n != s.api) continue;
            if (s.arg >= 0) Add(x, n, s.role, Arg(s.arg));
            if (n == "IoCsqInitialize") { static const char* const r[] = { "CsqInsertIrp", "CsqRemoveIrp", "CsqPeekNextIrp", "CsqAcquireLock", "CsqReleaseLock", "CsqCompleteCanceledIrp" };
                for (int i = 1; i < 6; ++i) Add(x, n, r[i], Arg(1 + i)); }
            if (n == "FltCreateCommunicationPort") { Add(x, n, "DisconnectNotifyCallback", Arg(5)); Add(x, n, "MessageNotifyCallback", Arg(6)); }
            if (s.structArg >= 0) for (int i = 0; s.f[i].role; ++i) Add(x, n, s.f[i].role, Field_(Arg(s.structArg), s.f[i].off));
        }
        if (n == "ObRegisterCallbacks") ObReg(x, n);
    }
private:
    pex::Val Arg(int i) { static const int rr[4] = { pex::RCX, pex::RDX, pex::R8, pex::R9 };
        if (i < 4) return reg[rr[i]]; auto it = slot.find(Key(pex::RSP, 0x20 + 8 * (i - 4))); return it == slot.end() ? pex::Val() : it->second; }
    pex::Val Field_(const pex::Val& p, int off) {                    // the pointer-sized field at p+off of a structure in the frame or in static data
        pex::Val v;
        if (p.k == pex::Val::Stack) { auto it = slot.find(Key((int)p.arg, p.v + off)); if (it != slot.end()) v = it->second; }
        else if (p.k == pex::Val::Addr) { uint64_t q = c.ci.U64((uint32_t)p.v + off); if (q >= c.im.base && q - c.im.base < c.im.img.size()) { v.k = pex::Val::Addr; v.v = (int64_t)(q - c.im.base); } }
        return v;
    }
    void Add(const pex::Ins& x, const std::string& api, const char* role, const pex::Val& v) {
        if (v.k != pex::Val::Addr || !c.IsFnStart((uint32_t)v.v)) return;
        Callback k; k.api = api; k.role = role; k.site = x.rva; k.fn = fn_; k.target = (uint32_t)v.v; c.R->callbacks.push_back(k);
    }
    void ObReg(const pex::Ins& x, const std::string& api) {          // OB_CALLBACK_REGISTRATION: +0x20 OperationRegistration -> {type, ops, Pre @0x10, Post @0x18} x count
        pex::Val ops = Field_(Arg(0), 0x20);
        for (int i = 0; i < 4; ++i) {
            pex::Val pre = Field_(ops, 0x20 * i + 0x10), post = Field_(ops, 0x20 * i + 0x18);
            Add(x, api, ("ObPreOperationCallback[" + std::to_string(i) + "]").c_str(), pre); Add(x, api, ("ObPostOperationCallback[" + std::to_string(i) + "]").c_str(), post);
        }
        // the operations array of a frame structure is itself reached through a spilled pointer (Stack value) or static data (Addr)
    }
    Ctx& c; uint32_t fn_;
};
} // namespace

void FindCallbacks(Ctx& c) {
    std::set<uint32_t> fns;
    for (auto& s : kSpecs) { auto it = c.callsOf.find(s.api); if (it != c.callsOf.end()) for (uint32_t site : it->second) fns.insert(c.ci.HeadAt(site)); }
    { auto it = c.callsOf.find("ObRegisterCallbacks"); if (it != c.callsOf.end()) for (uint32_t site : it->second) fns.insert(c.ci.HeadAt(site)); }
    for (uint32_t fn : fns) { if (!fn) continue; W w(c, fn); w.Run(c.Code(fn)); }
    // registration APIs seen but with nothing resolved are listed so the caller knows the call exists
    static const char* const bare[] = { "ObRegisterCallbacks", "CmRegisterCallbackEx", "IoRegisterShutdownNotification", "IoRegisterLastChanceShutdownNotification", "FltRegisterFilter",
        "NdisMRegisterMiniportDriver", "NdisFRegisterFilterDriver", "NdisRegisterProtocolDriver", "KeRegisterBugCheckCallback" };
    for (auto b : bare) { auto it = c.callsOf.find(b); if (it == c.callsOf.end()) continue;
        bool got = false; for (auto& k : c.R->callbacks) got |= k.api == b;
        if (!got) for (uint32_t site : it->second) { Callback k; k.api = b; k.role = "(call seen; routine not resolved)"; k.site = site; k.fn = c.ci.HeadAt(site); k.candidate = true; c.R->callbacks.push_back(k); } }
}

} // namespace drv

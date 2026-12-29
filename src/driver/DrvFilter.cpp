// driver/Filter.cpp -- minifilter registration: FltRegisterFilter(DriverObject, &FLT_REGISTRATION, &Filter).
//
// FLT_REGISTRATION (x64): u16 Size, u16 Version (0x200..0x203), u32 Flags, +8 ContextRegistration, +0x10 OperationRegistration,
// +0x18 FilterUnload, +0x20 InstanceSetup, +0x28 InstanceQueryTeardown, +0x30 InstanceTeardownStart, +0x38 InstanceTeardownComplete,
// +0x40 GenerateFileName, +0x48 NormalizeNameComponent, +0x50 NormalizeContextCleanup, +0x58 TransactionNotification,
// +0x60 NormalizeNameComponentEx, +0x68 SectionNotification. FLT_OPERATION_REGISTRATION (32 bytes): u8 MajorFunction, u32 Flags,
// +8 PreOperation, +0x10 PostOperation, ends with MajorFunction 0x80. FLT_CONTEXT_REGISTRATION (56 bytes): u16 ContextType, u16 Flags,
// +8 Cleanup, +0x10 Size, +0x18 PoolTag, +0x20 Allocate, +0x28 Free; ends with ContextType 0xFFFF.
#include "driver/Analyze.h"

namespace drv {

namespace {
class W : public pex::Walker {
public:
    W(Ctx& cx, uint32_t f) : pex::Walker(cx.ci), c(cx), fn_(f) {}
    void OnCall(const pex::Ins& x) override {
        if (c.CalleeName(x) != "FltRegisterFilter" || reg[pex::RDX].k != pex::Val::Addr || c.R->filter.found) return;
        Parse((uint32_t)reg[pex::RDX].v);
    }
private:
    uint32_t Ptr(uint32_t at) { uint64_t v = c.ci.U64(at); if (!v) return 0; uint32_t r = (uint32_t)(v - c.im.base); return v >= c.im.base && r < c.im.img.size() ? r : 0; }
    void Parse(uint32_t s) {
        Filter& F = c.R->filter; uint16_t size = (uint16_t)c.ci.U32(s), ver = (uint16_t)(c.ci.U32(s) >> 16);
        if (size < 0x38 || size > 0x80 || ver < 0x200 || ver > 0x2FF) return;
        F.found = true; F.reg = s; F.version = ver; F.flags = c.ci.U32(s + 4);
        static const struct { uint32_t off; const char* n; } cb[] = { {0x18, "FilterUnloadCallback"}, {0x20, "InstanceSetupCallback"}, {0x28, "InstanceQueryTeardownCallback"},
            {0x30, "InstanceTeardownStartCallback"}, {0x38, "InstanceTeardownCompleteCallback"}, {0x40, "GenerateFileNameCallback"}, {0x48, "NormalizeNameComponentCallback"},
            {0x50, "NormalizeContextCleanupCallback"}, {0x58, "TransactionNotificationCallback"}, {0x60, "NormalizeNameComponentExCallback"}, {0x68, "SectionNotificationCallback"} };
        for (auto& e : cb) { if (e.off + 8 > size) break; uint32_t t = Ptr(s + e.off); if (t && c.IsCodeRva(t)) {
            F.callbacks.push_back({ e.n, t }); Callback k; k.api = "FltRegisterFilter"; k.role = e.n; k.site = 0; k.fn = fn_; k.target = t; c.R->callbacks.push_back(k); } }
        uint32_t ops = Ptr(s + 0x10);
        for (int i = 0; ops && i < 64; ++i) {
            uint32_t e = ops + 32 * i; uint8_t mj = (uint8_t)c.ci.U32(e); if (mj == 0x80) break;
            FltOp o; o.mj = mj; o.mjName = MjName(mj); o.flags = c.ci.U32(e + 4); o.pre = Ptr(e + 8); o.post = Ptr(e + 16); F.ops.push_back(o);
            if (o.pre) { Callback k; k.api = "FltRegisterFilter"; k.role = "PreOperation " + o.mjName; k.fn = fn_; k.target = o.pre; c.R->callbacks.push_back(k); }
            if (o.post) { Callback k; k.api = "FltRegisterFilter"; k.role = "PostOperation " + o.mjName; k.fn = fn_; k.target = o.post; c.R->callbacks.push_back(k); }
        }
        uint32_t cx = Ptr(s + 8);
        for (int i = 0; cx && i < 16; ++i) {
            uint32_t e = cx + 56 * i; uint16_t ty = (uint16_t)c.ci.U32(e); if (ty == 0xFFFF) break;
            FltCtx t; t.type = ty; t.size = c.ci.U32(e + 0x10); t.poolTag = c.ci.U32(e + 0x18); t.cleanup = Ptr(e + 8); t.alloc = Ptr(e + 0x20); t.free = Ptr(e + 0x28);
            static const char* const nm[] = { "?", "volume", "instance", "?", "file", "?", "?", "?", "stream", "?", "?", "?", "?", "?", "?", "?", "stream handle" };
            t.typeName = ty == 0x20 ? "transaction" : ty == 0x40 ? "section" : ty < 17 ? nm[ty] : "?"; F.ctxs.push_back(t);
        }
    }
    Ctx& c; uint32_t fn_;
};
} // namespace

void FindFilter(Ctx& c) {
    auto it = c.callsOf.find("FltRegisterFilter"); if (it == c.callsOf.end()) return;
    std::set<uint32_t> fns; for (uint32_t site : it->second) fns.insert(c.ci.HeadAt(site));
    for (uint32_t fn : fns) { if (!fn) continue; W w(c, fn); w.Run(c.Code(fn)); }
    if (!c.R->filter.found) c.R->notes.push_back("FltRegisterFilter is called but the FLT_REGISTRATION structure was not recovered (built at run time?)");
}

} // namespace drv

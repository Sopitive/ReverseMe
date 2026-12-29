// rpc/Ndr64.cpp -- the NDR64 procedure format, used to cross-check the NDR32 decoding of the same procedure.
#include "rpc/ProcDec.h"

namespace rpcx {

// NDR64_PROC_FORMAT: Flags u32, StackSize u32, ConstantClientBufferSize u32, ConstantServerBufferSize u32, RpcFlags u16,
// FloatDoubleMask u16, NumberOfParams u16, ExtensionSize u16; then the extension, then NumberOfParams x 16-byte parameters
// { Type (a VA), Attributes u16, Reserved u16, StackOffset u32 }. The attribute bits are those of the NDR32 Oif parameter attributes.
void CrossCheckNdr64(const Img& m, uint32_t rva, Proc& p) {
    p.ndr64State = 0; if (!rva || !m.at(rva, 24)) return;
    uint16_t np = m.u16(rva + 20), ext = m.u16(rva + 22); p.ndr64Params = np;
    uint32_t q = rva + 24 + ext; bool agree = true;
    if (np != p.params.size()) { agree = false; p.ndr64Note = wa::Fmt("NDR64 has %u parameters, NDR32 %zu", np, p.params.size()); }
    else if (m.u32(rva + 4) != p.stackSize) { agree = false; p.ndr64Note = wa::Fmt("stack size NDR64 0x%X, NDR32 0x%X", m.u32(rva + 4), p.stackSize); }
    for (size_t i = 0; agree && i < p.params.size(); ++i, q += 16) {
        if (!m.at(q, 16)) { agree = false; p.ndr64Note = "NDR64 parameter list truncated"; break; }
        const uint16_t kMask = 0x138;                                         // in, out, return, simple-ref (by-value differs for basetypes)
        if ((m.u16(q + 8) & kMask) != (p.params[i].flags & kMask)) { agree = false; p.ndr64Note = wa::Fmt("parameter %zu attributes NDR64 0x%X, NDR32 0x%X", i + 1, m.u16(q + 8), p.params[i].flags); }
        else if (m.u32(q + 12) != p.params[i].stackOff) { agree = false; p.ndr64Note = wa::Fmt("parameter %zu stack offset NDR64 0x%X, NDR32 0x%X", i + 1, m.u32(q + 12), p.params[i].stackOff); }
    }
    p.ndr64State = agree ? 1 : 2;
}

} // namespace rpcx

// driver/Ioctl.cpp -- the IoControlCode switch of IRP_MJ_DEVICE_CONTROL / INTERNAL_DEVICE_CONTROL handlers and of KMDF
// EvtIoDeviceControl callbacks, decoded into CTL_CODE(DeviceType, Function, Method, Access).
//
// Taint: Irp (rdx of a dispatch routine) -> Irp->Tail.Overlay.CurrentStackLocation (+0xB8) -> IoStackLocation.Parameters.
// DeviceIoControl.IoControlCode (+0x18); for KMDF the code is the fifth argument ([entry rsp + 0x28]). A register holding
// "IoControlCode + delta" is followed through copies, add/sub/lea and spills; `cmp reg, imm` + je/jne, `sub reg, imm` + je and
// the MSVC jump table (`mov ecx, [base + idx*4 + table]; add rcx, base; jmp rcx`) give one IOCTL each.
#include "driver/IoctlImpl.h"

namespace drv {

void FindIoctls(Ctx& c) {
    Report& R = *c.R; IoctlScan S(c);
    std::set<uint32_t> done;
    for (auto& d : R.dispatch) if ((d.mj == 14 || d.mj == 15) && done.insert(d.handler).second) { IoT t[16]; t[pex::RDX].k = IoT::Irp; S.Scan(d.handler, t, 0, false); }
    for (auto& cb : R.callbacks) if ((cb.role == "EvtIoDeviceControl" || cb.role == "EvtIoInternalDeviceControl") && done.insert(cb.target).second) { IoT t[16]; S.Scan(cb.target, t, 0, true); }
    std::sort(R.ioctls.begin(), R.ioctls.end(), [](const Ioctl& a, const Ioctl& b) { return a.code < b.code; });
    bool any = false; for (auto& d : R.dispatch) any |= d.mj == 14 || d.mj == 15;
    if (!R.ioctls.size() && (any || !done.empty())) R.notes.push_back("a device-control handler was found but no IoControlCode comparison was recognised in it");
}

} // namespace drv

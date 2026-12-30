// driver/Kind.cpp -- what kind of driver this is, from its imports, its framework tables and what DriverEntry set up.
#include "driver/Analyze.h"
#include "driver/WdfNames.h"
#include <algorithm>
#include <cstring>

namespace drv {

static bool AnyPrefix(const Ctx& c, const char* pre) {
    size_t l = strlen(pre); for (auto& m : c.R->imports) if (!m.name.compare(0, l, pre)) return true; return false;
}
static bool FromDll(const Ctx& c, const char* dll) {
    std::string want = dll; for (auto& ch : want) ch = (char)tolower((unsigned char)ch);
    for (auto& m : c.R->imports) { std::string d = m.dll; for (auto& ch : d) ch = (char)tolower((unsigned char)ch); if (d == want) return true; }
    return false;
}
static bool WdfUses(const Ctx& c, const char* api) { for (auto& w : c.R->wdf) if (w.name == api) return true; return false; }

void DetectKind(Ctx& c) {
    Report& R = *c.R; std::vector<std::string>& k = R.kinds;
    auto add = [&](const char* s) { if (std::find(k.begin(), k.end(), s) == k.end()) k.push_back(s); };
    if (c.Imports("FltRegisterFilter")) add("minifilter");
    if (c.Imports("WdfVersionBind")) add("KMDF");
    if (FromDll(c, "ndis.sys") || c.Imports("NdisMRegisterMiniportDriver") || c.Imports("NdisFRegisterFilterDriver") || c.Imports("NdisRegisterProtocolDriver")) add("NDIS");
    if (c.Imports("StorPortInitialize")) add("storport");
    if (c.Imports("ScsiPortInitialize")) add("scsiport");
    if (c.Imports("DxgkInitialize") || FromDll(c, "dxgkrnl.sys")) add("display miniport");
    if (c.Imports("PcInitializeAdapterDriver") || FromDll(c, "portcls.sys")) add("audio (portcls)");
    if (c.Imports("HidRegisterMinidriver") || FromDll(c, "hidclass.sys")) add("HID");
    if (c.Imports("KsInitializeDriver") || FromDll(c, "ks.sys")) add("kernel streaming");
    if (AnyPrefix(c, "FwpsCalloutRegister") || AnyPrefix(c, "FwpmCalloutAdd")) add("WFP callout");
    if (FromDll(c, "usbd.sys") || c.Imports("USBD_CreateHandle")) add("USB client");
    if (c.Imports("IoInvalidateDeviceRelations") || c.Imports("IoReportDetectedDevice") || WdfUses(c, "WdfPdoInitAllocate") || WdfUses(c, "WdfChildListCreate")) add("bus");
    bool wdm = !R.dispatch.empty() || c.Imports("IoCreateDevice") || c.Imports("IoCreateDeviceSecure") || c.Imports("IoAttachDeviceToDeviceStack") || c.Imports("IoRegisterDeviceInterface");
    if (wdm && !c.Imports("WdfVersionBind")) add("WDM");
    else if (wdm && !R.dispatch.empty()) add("WDM");
    static const char* order[] = { "minifilter", "KMDF", "NDIS", "storport", "scsiport", "display miniport", "audio (portcls)", "HID", "kernel streaming", "WFP callout", "USB client", "WDM", "bus" };
    R.primaryKind.clear();
    for (auto o : order) if (std::find(k.begin(), k.end(), o) != k.end()) { R.primaryKind = o; break; }
    if (R.primaryKind.empty()) R.primaryKind = c.ci.subsystem == 1 ? "native image (no recognised driver model)" : "not a driver";
    if (R.primaryKind == "bus" && k.size() > 1) R.primaryKind = k[0];
}

} // namespace drv

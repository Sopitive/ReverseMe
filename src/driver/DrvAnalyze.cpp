// driver/Analyze.cpp -- Ctx helpers and the driver that runs every pass.
#include "driver/Analyze.h"

namespace drv {

const char* MjName(int mj) {
    static const char* const n[] = { "IRP_MJ_CREATE", "IRP_MJ_CREATE_NAMED_PIPE", "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_QUERY_INFORMATION",
        "IRP_MJ_SET_INFORMATION", "IRP_MJ_QUERY_EA", "IRP_MJ_SET_EA", "IRP_MJ_FLUSH_BUFFERS", "IRP_MJ_QUERY_VOLUME_INFORMATION", "IRP_MJ_SET_VOLUME_INFORMATION",
        "IRP_MJ_DIRECTORY_CONTROL", "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CONTROL", "IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_SHUTDOWN", "IRP_MJ_LOCK_CONTROL",
        "IRP_MJ_CLEANUP", "IRP_MJ_CREATE_MAILSLOT", "IRP_MJ_QUERY_SECURITY", "IRP_MJ_SET_SECURITY", "IRP_MJ_POWER", "IRP_MJ_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CHANGE",
        "IRP_MJ_QUERY_QUOTA", "IRP_MJ_SET_QUOTA", "IRP_MJ_PNP" };
    if (mj >= 0 && mj < 28) return n[mj];
    switch ((uint8_t)mj) {                                           // filter-manager pseudo operations (negative codes)
    case 0xFF: return "IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION"; case 0xFE: return "IRP_MJ_RELEASE_FOR_SECTION_SYNCHRONIZATION";
    case 0xFD: return "IRP_MJ_ACQUIRE_FOR_MOD_WRITE"; case 0xFC: return "IRP_MJ_RELEASE_FOR_MOD_WRITE";
    case 0xFB: return "IRP_MJ_ACQUIRE_FOR_CC_FLUSH"; case 0xFA: return "IRP_MJ_RELEASE_FOR_CC_FLUSH"; case 0xF9: return "IRP_MJ_QUERY_OPEN";
    case 0xF3: return "IRP_MJ_FAST_IO_CHECK_IF_POSSIBLE"; case 0xF2: return "IRP_MJ_NETWORK_QUERY_OPEN"; case 0xF1: return "IRP_MJ_MDL_READ";
    case 0xF0: return "IRP_MJ_MDL_READ_COMPLETE"; case 0xEF: return "IRP_MJ_PREPARE_MDL_WRITE"; case 0xEE: return "IRP_MJ_MDL_WRITE_COMPLETE";
    case 0xED: return "IRP_MJ_VOLUME_MOUNT"; case 0xEC: return "IRP_MJ_VOLUME_DISMOUNT"; case 0x80: return "IRP_MJ_OPERATION_END"; }
    return "IRP_MJ_?";
}

const std::vector<pex::Ins>& Ctx::Code(uint32_t head) {
    auto it = cache.find(head); if (it != cache.end()) return it->second;
    std::vector<pex::Ins>& v = cache[head];
    const pex::Fn* f = ci.FnAt(head);
    if (!f && im.IsCode(head)) {                                                      // no unwind data: decode to the first return / jump
        std::vector<pex::Ins> w; pex::Decode(ci, head, std::min<uint32_t>(head + 0x200, (uint32_t)im.img.size()), w);
        for (auto& x : w) { v.push_back(x); if (x.mn == pex::M_RET || x.mn == pex::M_JMP || x.mn == pex::M_INT3 || x.mn == pex::M_UD2) break; }
        return v;
    }
    if (!f || f->begin != head) return v;
    for (auto& r : ci.RangesOf(head)) pex::Decode(ci, r.first, r.second, v);        // the body plus its chained fragments (cold blocks, split bodies)
    std::sort(v.begin(), v.end(), [](const pex::Ins& a, const pex::Ins& b) { return a.rva < b.rva; });
    return v;
}

std::string Ctx::CalleeName(const pex::Ins& x) const {
    if (!x.indirect || x.nops < 1 || x.op[0].k != pex::Op::Mem || x.op[0].reg != pex::RIP) return "";
    auto it = slotName.find(x.op[0].ripTarget); return it == slotName.end() ? "" : it->second;
}

bool Analyze(const std::string& path, Report& R, std::string& err) {
    Ctx c; c.R = &R; R.path = path; size_t sl = path.find_last_of("/\\"); R.module = path.substr(sl == std::string::npos ? 0 : sl + 1);
    if (!c.im.Load(path, err)) return false;
    if (!c.ci.Build(c.im)) { err = "cannot index the image"; return false; }
    R.imageBase = c.im.base; R.imports = ReadImports(c.im);
    for (auto& m : R.imports) { c.slotName[m.slot] = m.name; c.importedNames.insert(m.name); }
    pex::ForEachIatCall(c.ci, [&](uint32_t insn, const std::string& n) { c.callsOf[n].push_back(insn); });
    FindEntry(c); FindDispatch(c); FindNames(c); FindWdf(c); FindIoctls(c); FindFilter(c); FindCallbacks(c); DetectKind(c);
    R.fnSize = c.ci.HeadSizes();
    return true;
}

} // namespace drv

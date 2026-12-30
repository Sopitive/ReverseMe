// driver/Propose.cpp -- names and notes for the routines the driver analysis identified (by=driver).
// A routine with exactly one role is named after it; a routine shared by several roles (one handler for all IRP_MJ_*) gets a
// joined name only for dispatch routines and otherwise a note. An existing name always wins (pex::Apply).
#include "driver/Propose.h"
#include "driver/Analyze.h"
#include "driver/Out.h"
#include <algorithm>

namespace drv {

static std::string Camel(std::string s) {                       // IRP_MJ_DEVICE_CONTROL -> DeviceControl
    if (s.compare(0, 7, "IRP_MJ_") == 0) s = s.substr(7);
    std::string o; bool up = true;
    for (char c : s) { if (c == '_' || c == ' ' || c == '[' || c == ']') { up = true; continue; } o += up ? (char)toupper((unsigned char)c) : (char)tolower((unsigned char)c); up = false; }
    return o;
}
static std::string Ident(const std::string& s) { std::string o; for (unsigned char c : s) o += isalnum(c) ? (char)c : '_'; return o; }

std::vector<pex::Proposal> BuildProposals(const Report& R) {
    std::map<uint32_t, pex::Proposal> by; std::map<uint32_t, std::vector<std::string>> roles;
    auto get = [&](uint32_t rva) -> pex::Proposal& { pex::Proposal& p = by[rva]; p.rva = rva; p.evidence = "driver: " + R.module; return p; };
    auto role = [&](uint32_t rva, const std::string& nm, const std::string& note, const char* tag) {
        if (!rva) return; pex::Proposal& p = get(rva); p.tags.push_back("driver"); p.tags.push_back(tag);
        p.note += (p.note.empty() ? "" : "\n") + note; roles[rva].push_back(nm); };
    if (R.gsEntry) { role(R.entry, "GsDriverEntry", "driver: image entry point (GsDriverEntry): security cookie init, then DriverEntry", "driver-entry"); role(R.cookieInit, "__security_init_cookie", "driver: security cookie initialisation", "driver-entry"); }
    bool wdfUser = false; for (auto& sl : R.slots) wdfUser |= sl.field.compare(0, 11, "DriverEntry") == 0 && sl.handler != R.realEntry;
    role(R.realEntry, wdfUser ? "FxDriverEntry" : "DriverEntry", wdfUser ? "driver: framework DriverEntry stub (WdfVersionBind); the driver's own DriverEntry is the function that calls WdfDriverCreate" : "driver: DriverEntry", "driver-entry");
    for (auto& s : R.slots) role(s.handler, s.field.compare(0, 11, "DriverEntry") == 0 ? "DriverEntry" : s.field, "driver: " + s.field, "driver-slot");
    std::map<uint32_t, std::vector<int>> mj; for (auto& d : R.dispatch) mj[d.handler].push_back(d.mj);
    for (auto& kv : mj) { std::string nm, list; for (int m : kv.second) list += (list.empty() ? "" : ", ") + std::string(MjName(m));
        if (kv.second.size() > 3) nm = "DispatchDefault"; else { nm = "Dispatch"; for (int m : kv.second) nm += Camel(MjName(m)); }
        role(kv.first, nm, "driver: IRP dispatch routine for " + list, "driver-dispatch"); }
    for (auto& cb : R.callbacks) { if (!cb.target) continue; std::string n = cb.role; if (n.compare(0, 13, "PreOperation ") == 0) n = "FltPre" + Camel(n.substr(13)); else if (n.compare(0, 14, "PostOperation ") == 0) n = "FltPost" + Camel(n.substr(14));
        role(cb.target, Ident(n), "driver: " + cb.role + " (registered with " + cb.api + ")", "driver-callback"); }
    std::set<uint32_t> ioFns;
    for (auto& i : R.ioctls) ioFns.insert(i.fn);
    for (uint32_t f : ioFns) { std::string list; int n = 0; for (auto& i : R.ioctls) if (i.fn == f) { if (++n <= 16) { char b[16]; snprintf(b, sizeof b, "0x%X", i.code); list += (list.empty() ? "" : ", ") + std::string(b); } }
        pex::Proposal& p = get(f); p.tags.push_back("driver"); p.tags.push_back("driver-ioctl"); p.note += (p.note.empty() ? "" : "\n") + std::string("driver: IOCTL switch, ") + std::to_string(n) + " code(s): " + list; }
    std::map<uint32_t, int> uses; for (auto& i : R.ioctls) for (uint32_t c : i.callees) ++uses[c];
    for (auto& i : R.ioctls) if (i.callees.size() == 1 && uses[i.callees[0]] == 1 && !roles.count(i.callees[0])) { pex::Proposal& p = get(i.callees[0]); char b[24]; snprintf(b, sizeof b, "Ioctl_%08X", i.code);
        p.name = b; p.confidence = "low"; p.tags.push_back("driver"); p.tags.push_back("driver-ioctl"); p.note = std::string("driver: runs for ") + CtlCodeText(i.code); }
    std::map<uint32_t, std::set<std::string>> wdf; for (auto& w : R.wdf) wdf[w.fn].insert(w.name);
    for (auto& kv : wdf) { pex::Proposal& p = get(kv.first); p.tags.push_back("driver"); p.tags.push_back("kmdf"); std::string l; int n = 0; for (auto& a : kv.second) if (++n <= 10) l += (l.empty() ? "" : ", ") + a;
        p.note += (p.note.empty() ? "" : "\n") + std::string("driver: calls ") + l + (kv.second.size() > 10 ? ", ..." : ""); }
    for (auto& kv : roles) { std::set<std::string> u(kv.second.begin(), kv.second.end()); if (u.size() != 1 && !mj.count(kv.first)) continue; pex::Proposal& p = by[kv.first]; if (p.name.empty()) p.name = kv.second[0]; }
    std::vector<pex::Proposal> out; for (auto& kv : by) { auto& t = kv.second.tags; std::vector<std::string> u; for (auto& x : t) if (std::find(u.begin(), u.end(), x) == u.end()) u.push_back(x); t = u; out.push_back(kv.second); }
    return out;
}

} // namespace drv

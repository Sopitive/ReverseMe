// winapp/Services.cpp -- LoadServices.
#include "winapp/Services.h"

namespace wa {

std::string Service::typeName() const {
    std::string s;
    if (type & 1) s = "kernel-driver"; else if (type & 2) s = "fs-driver"; else if (type & 4) s = "adapter"; else if (type & 8) s = "recognizer-driver";
    else if ((type & 0xF0) == 0x10) s = "own-process"; else if ((type & 0xF0) == 0x20) s = "share-process";
    else if ((type & 0xF0) == 0x50) s = "user-own-process"; else if ((type & 0xF0) == 0x60) s = "user-share-process"; else s = type == 0 ? "none" : Fmt("0x%X", type);
    if (type & 0x100) s += "+interactive"; if (type & 0x200) s += "+package-service"; if (type & 0x80) s += "+userservice-instance"; return s;
}
std::string Service::startName() const {
    switch (start) { case 0: return "boot"; case 1: return "system"; case 2: return delayed ? "auto-delayed" : "auto"; case 3: return "manual"; case 4: return "disabled"; default: return Fmt("%u", start); }
}
const Service* ServiceSet::find(const std::string& n) const { for (auto& s : list) if (IEq(s.name, n)) return &s; return nullptr; }

std::string ExeOfCommandLine(const std::string& cmd0, const WinRoot& wr, std::string& args) {
    std::string cmd = Trim(cmd0);
    if (cmd.empty()) return "";
    if (cmd[0] == '"') { size_t q = cmd.find('"', 1); args = Trim(q == std::string::npos ? "" : cmd.substr(q + 1)); return cmd.substr(1, q == std::string::npos ? std::string::npos : q - 1); }
    std::vector<size_t> sp; for (size_t i = 0; i < cmd.size(); ++i) if (cmd[i] == ' ') sp.push_back(i);
    for (size_t cut : sp) {                                  // longest prefix that is a file wins (unquoted path with spaces)
        std::string cand = cmd.substr(0, cut);
        if (wr.ok() && IEnds(cand, ".exe") && !wr.MapPath(cand).empty()) { args = Trim(cmd.substr(cut)); return cand; }
    }
    size_t e = cmd.find(' '); args = e == std::string::npos ? "" : Trim(cmd.substr(e)); return cmd.substr(0, e);
}

static void Fill(const Hive& h, Hive::Key k, Service& s, const WinRoot& wr) {
    s.name = h.name(k); s.lastWrite = h.lastWrite(k);
    s.display = h.getStr(k, "DisplayName"); s.description = h.getStr(k, "Description"); s.imagePath = h.getStr(k, "ImagePath");
    s.objectName = h.getStr(k, "ObjectName"); s.loadGroup = h.getStr(k, "Group");
    uint64_t v = 0;
    if (h.getNum(k, "Type", v)) s.type = (uint32_t)v; if (h.getNum(k, "Start", v)) s.start = (uint32_t)v; if (h.getNum(k, "ErrorControl", v)) s.errorControl = (uint32_t)v;
    if (h.getNum(k, "DelayedAutostart", v)) s.delayed = (uint32_t)v; if (h.getNum(k, "ServiceSidType", v)) s.sidType = (uint32_t)v;
    RegValue rv;
    if (h.value(k, "DependOnService", rv)) s.dependOn = rv.multi();
    if (h.value(k, "RequiredPrivileges", rv)) s.privileges = rv.multi();
    s.exe = ExeOfCommandLine(s.imagePath, wr, s.args);
    size_t kp = s.args.find("-k "); if (kp != std::string::npos) { size_t e = s.args.find(' ', kp + 3); s.svchostGroup = Trim(s.args.substr(kp + 3, e == std::string::npos ? std::string::npos : e - kp - 3)); }
    Hive::Key pk = h.child(k, "Parameters");
    if (pk != Hive::kNone) { s.serviceDll = h.getStr(pk, "ServiceDll"); s.serviceMain = h.getStr(pk, "ServiceMain"); if (h.getNum(pk, "SvcHostSplitDisable", v)) s.splitDisable = (uint32_t)v; }
    Hive::Key tk = h.child(k, "TriggerInfo");
    if (tk != Hive::kNone) for (Hive::Key t : h.subkeys(tk)) {
        uint64_t ty = 0, ac = 0; h.getNum(t, "Type", ty); h.getNum(t, "Action", ac);
        static const char* tn[] = { "?", "device-interface", "ip-address", "domain-join", "firewall-port", "group-policy", "network-endpoint" };
        s.triggers.push_back(std::string(ty < 7 ? tn[ty] : ty == 20 ? "custom-etw" : Fmt("type%llu", (unsigned long long)ty).c_str()) + (ac == 1 ? ":start" : ac == 2 ? ":stop" : ""));
    }
    if (wr.ok()) {
        if (!s.exe.empty()) s.exeHost = wr.MapPath(s.exe);
        if (!s.serviceDll.empty()) s.dllHost = wr.MapPath(s.serviceDll);
    }
}

bool LoadServices(const WinRoot& wr, const std::string& sysPath, const std::string& swPath, ServiceSet& out, std::string& err) {
    std::string sp = sysPath.empty() ? wr.Hive("SYSTEM") : sysPath;
    if (sp.empty()) { err = "no SYSTEM hive (pass --win DIR or --hive FILE)"; return false; }
    Hive h; if (!h.open(sp, err)) return false;
    out.systemHive = sp; out.dirty = h.dirty;
    uint64_t cur = 1; Hive::Key sel = h.find("Select"); if (sel != Hive::kNone) h.getNum(sel, "Current", cur);
    out.controlSet = Fmt("ControlSet%03llu", (unsigned long long)cur);
    Hive::Key svc = h.find(out.controlSet + "\\Services");
    if (svc == Hive::kNone) { err = "no " + out.controlSet + "\\Services in " + sp; return false; }
    for (Hive::Key k : h.subkeys(svc)) { Service s; Fill(h, k, s, wr); out.list.push_back(std::move(s)); }
    std::string swp = swPath.empty() ? wr.Hive("SOFTWARE") : swPath;
    if (!swp.empty()) {
        Hive sw; std::string e2;
        if (sw.open(swp, e2)) {
            out.softwareHive = swp; Hive::Key g = sw.find("Microsoft\\Windows NT\\CurrentVersion\\Svchost");
            if (g != Hive::kNone) for (auto& s : out.list) { RegValue v; if (!s.svchostGroup.empty() && sw.value(g, s.svchostGroup, v)) s.groupMembers = v.multi(); }
        }
    }
    return true;
}

} // namespace wa

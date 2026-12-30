// winapp/WinmdBuild.cpp -- types, kinds, interfaces, generic parameters and the attribute-derived facts.
#include "winapp/WinmdBuild.h"

namespace wa {

std::string WmContract::text() const { return present ? Fmt("%s v%u.%u", name.c_str(), version >> 16, version & 0xFFFF) : ""; }

std::vector<std::string> WmModule::namespaces() const {
    std::vector<std::string> r; for (auto& t : types) if (std::find(r.begin(), r.end(), t.ns) == r.end()) r.push_back(t.ns); std::sort(r.begin(), r.end()); return r;
}
const WmType* WmModule::find(const std::string& n) const {
    for (auto& t : types) if (IEq(t.full(), n)) return &t;
    for (auto& t : types) if (IEq(t.name, n) || IEq(t.display, n)) return &t;
    return nullptr;
}

static std::string Ty(const std::string& s) { size_t c = s.find(','); return Trim(c == std::string::npos ? s : s.substr(0, c)); }
static std::string Unq(const std::string& s) { return s.size() >= 2 && s[0] == '"' ? s.substr(1, s.size() - 2) : s; }
static std::string Short(const std::string& t) { size_t d = t.rfind('.'); std::string s = d == std::string::npos ? t : t.substr(d + 1); size_t b = s.find("Attribute"); return b != std::string::npos && b + 9 == s.size() ? s.substr(0, b) : s; }

std::string FormatGuid(const std::vector<std::string>& a) {
    if (a.size() < 11) return "";
    auto n = [&](size_t i) { return (unsigned long long)strtoull(a[i].c_str(), nullptr, 10); };
    return Fmt("%08llX-%04llX-%04llX-%02llX%02llX-%02llX%02llX%02llX%02llX%02llX%02llX", n(0), n(1), n(2), n(3), n(4), n(5), n(6), n(7), n(8), n(9), n(10));
}

static void Attrs(const Metadata& md, int tb, uint32_t row, WmType& t) {
    for (auto& a : md.attrs(tb, row)) {
        std::string s = Short(a.type);
        if (s == "Guid" && a.args.size() >= 11) t.iid = FormatGuid(a.args);
        else if (s == "Guid" && a.args.size() == 1) t.iid = Unq(a.args[0]);
        else if (s == "ContractVersion" && a.args.size() == 2) { WmContract c; c.name = Ty(Unq(a.args[0])); c.version = (uint32_t)strtoul(a.args[1].c_str(), nullptr, 10); c.present = true; if (!t.contract.present) t.contract = c; }
        else if (s == "PreviousContractVersion" && a.args.size() >= 3) { WmContract c; c.name = Ty(Unq(a.args[1])); c.version = (uint32_t)strtoul(a.args[2].c_str(), nullptr, 10); c.present = true; t.previous.push_back(c); }
        else if (s == "Version" && a.args.size() == 1) { t.version = (uint32_t)strtoul(a.args[0].c_str(), nullptr, 10); t.hasVersion = true; }
        else if (s == "Activatable") { if (a.args.size() >= 2 && a.args[0] != "null" && !isdigit((unsigned char)a.args[0][0])) t.factories.push_back(Ty(a.args[0])); else t.defaultActivatable = true; }
        else if (s == "Static" && !a.args.empty()) t.statics.push_back(Ty(a.args[0]));
        else if (s == "Composable" && !a.args.empty()) t.composable.push_back(Ty(a.args[0]));
        else if (s == "ExclusiveTo" && !a.args.empty()) t.exclusiveTo = Ty(a.args[0]);
        else if (s == "Threading" && !a.args.empty()) t.threading = a.args[0] == "1" ? "sta" : a.args[0] == "2" ? "mta" : a.args[0] == "3" ? "both" : a.args[0];
        else if (s == "MarshalingBehavior" && !a.args.empty()) t.marshaling = a.args[0] == "1" ? "none" : a.args[0] == "2" ? "agile" : a.args[0] == "3" ? "standard" : a.args[0];
        else if (s != "Attribute" && !s.empty()) t.attrs.push_back(a.args.empty() ? s : s + "(" + Join(a.args, ", ") + ")");
    }
}

static std::string Kind(const Metadata& md, uint32_t flags, const std::string& ext, const WmType& t) {
    if (flags & 0x20) return "interface";
    if (ext == "System.Enum") return "enum"; if (ext == "System.MulticastDelegate" || ext == "System.Delegate") return "delegate";
    if (ext == "System.ValueType") return t.attrs.empty() ? "struct" : "struct";
    if (ext == "System.Attribute") return "attribute";
    (void)md; return "class";
}

void BuildType(const Metadata& md, uint32_t row, const BuildCtx& cx, WmType& t) {
    t.flags = md.cell(T_TypeDef, row, 0); t.name = md.str(md.cell(T_TypeDef, row, 1)); t.ns = md.str(md.cell(T_TypeDef, row, 2));
    int et; uint32_t er; md.decode(0, md.cell(T_TypeDef, row, 3), et, er); t.extends = er ? md.typeDisplay(et, er) : "";
    t.isSealed = (t.flags & 0x100) != 0; t.isAbstract = (t.flags & 0x80) != 0;
    auto gp = cx.genericParams.find(row); if (gp != cx.genericParams.end()) t.genericParams = gp->second;
    std::string base = t.name; size_t bt = base.find('`'); if (bt != std::string::npos) base = base.substr(0, bt);
    t.display = t.genericParams.empty() ? base : base + "<" + Join(t.genericParams, ", ") + ">";
    Attrs(md, T_TypeDef, row, t);
    t.kind = Kind(md, t.flags, t.extends, t);
    if (t.kind == "struct" && !t.contract.present) for (auto& a : t.attrs) if (a.compare(0, 11, "ApiContract") == 0) t.kind = "contract";
    for (uint32_t ii : cx.ifaces.count(row) ? cx.ifaces.at(row) : std::vector<uint32_t>()) {
        int it; uint32_t ir; md.decode(0, md.cell(T_InterfaceImpl, ii, 1), it, ir); std::string n = md.typeDisplay(it, ir);
        bool def = false; for (auto& a : md.attrs(T_InterfaceImpl, ii)) if (Short(a.type) == "Default") def = true;
        if (def) t.defaultInterface = n; t.interfaces.push_back(def ? n + " [default]" : n);
    }
    BuildMembers(md, row, cx, t);
}

} // namespace wa

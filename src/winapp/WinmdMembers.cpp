// winapp/WinmdMembers.cpp -- methods, parameters, fields, properties and events of one TypeDef.
#include "winapp/WinmdBuild.h"

namespace wa {

static uint32_t End(const Metadata& md, int tbl, uint32_t row, int col, int childTbl) {
    return row < md.rows(tbl) ? md.cell(tbl, row + 1, col) : md.rows(childTbl) + 1;
}

static std::string MethodName(const Metadata& md, uint32_t m) { return m ? md.str(md.cell(T_MethodDef, m, 3)) : ""; }

void BuildMembers(const Metadata& md, uint32_t row, const BuildCtx& cx, WmType& t) {
    const std::vector<std::string>* gen = t.genericParams.empty() ? nullptr : &t.genericParams;
    int slotNo = 0; uint32_t m0 = md.cell(T_TypeDef, row, 5), m1 = End(md, T_TypeDef, row, 5, T_MethodDef);
    for (uint32_t m = m0; m < m1; ++m) {
        WmMethod w; uint32_t fl = md.cell(T_MethodDef, m, 2); w.name = md.str(md.cell(T_MethodDef, m, 3)); w.rva = md.cell(T_MethodDef, m, 0);
        w.isStatic = (fl & 0x10) != 0; w.isAbstract = (fl & 0x400) != 0; w.isVirtual = (fl & 0x40) != 0; w.special = (fl & 0x800) != 0; w.isCtor = w.name == ".ctor" || w.name == ".cctor";
        auto sig = md.methodSig(md.blob(md.cell(T_MethodDef, m, 4)), gen); w.ret = sig.ret; uint32_t p0 = md.cell(T_MethodDef, m, 5), p1 = End(md, T_MethodDef, m, 5, T_Param);
        size_t k = 0;
        for (uint32_t pr = p0; pr < p1; ++pr) {
            if (md.cell(T_Param, pr, 1) == 0) continue;               // sequence 0 = the return value
            WmParam pp; pp.name = md.str(md.cell(T_Param, pr, 2)); uint32_t pf = md.cell(T_Param, pr, 0);
            pp.type = k < sig.params.size() ? sig.params[k] : "?"; ++k;
            bool byref = !pp.type.empty() && pp.type[0] == '&'; if (byref) pp.type = pp.type.substr(1);
            pp.dir = (pf & 2) ? "out" : byref ? "ref" : (pf & 1) ? "in" : ""; w.params.push_back(pp);
        }
        for (; k < sig.params.size(); ++k) w.params.push_back({ Fmt("arg%zu", k), sig.params[k], "" });
        std::string ps; for (size_t i = 0; i < w.params.size(); ++i) ps += (i ? ", " : "") + (w.params[i].dir.empty() ? "" : w.params[i].dir + " ") + w.params[i].type + " " + w.params[i].name;
        w.sig = w.ret + " " + w.name + "(" + ps + ")";
        for (auto& a : md.attrs(T_MethodDef, m)) { size_t d = a.type.rfind('.'); std::string s = d == std::string::npos ? a.type : a.type.substr(d + 1); if (s.size() > 9 && s.compare(s.size() - 9, 9, "Attribute") == 0) s.resize(s.size() - 9);
            w.attrs.push_back(a.args.empty() ? s : s + "(" + Join(a.args, ", ") + ")"); }
        auto so = cx.semOwner.find(m);
        if (so != cx.semOwner.end()) { int f = so->second.first; w.accessor = f == 1 ? "put" : f == 2 ? "get" : f == 8 ? "add" : f == 0x10 ? "remove" : f == 0x20 ? "fire" : "other"; }
        if (t.kind == "interface" && !w.isStatic && !w.isCtor) w.slot = 6 + slotNo++; else if (t.kind == "delegate" && w.name == "Invoke") w.slot = 3;
        t.methods.push_back(std::move(w));
    }
    uint32_t f0 = md.cell(T_TypeDef, row, 4), f1 = End(md, T_TypeDef, row, 4, T_Field);
    for (uint32_t f = f0; f < f1; ++f) {
        WmField w; uint32_t fl = md.cell(T_Field, f, 0); w.name = md.str(md.cell(T_Field, f, 1)); w.type = md.fieldSig(md.blob(md.cell(T_Field, f, 2)), gen); w.isStatic = (fl & 0x10) != 0;
        if (w.name == "value__" && t.kind == "enum") { t.enumBase = w.type; continue; }
        auto c = cx.fieldConst.find(f);
        if (c != cx.fieldConst.end()) { auto b = md.blob(md.cell(T_Constant, c->second, 2)); uint64_t v = 0; for (size_t i = 0; i < b.size() && i < 8; ++i) v |= (uint64_t)b[i] << (8 * i);
                                         int ty = md.cell(T_Constant, c->second, 0) & 0xFF; bool sg = ty == 4 || ty == 6 || ty == 8 || ty == 10;
                                         w.value = sg && b.size() && b.size() < 8 && (v >> (b.size() * 8 - 1)) ? std::to_string((long long)v - (1LL << (b.size() * 8))) : std::to_string((unsigned long long)v); }
        t.fields.push_back(std::move(w));
    }
    for (uint32_t em = 1; em <= md.rows(T_PropertyMap); ++em) if (md.cell(T_PropertyMap, em, 0) == row) {
        uint32_t a = md.cell(T_PropertyMap, em, 1), b = End(md, T_PropertyMap, em, 1, T_Property);
        for (uint32_t pr = a; pr < b; ++pr) { WmProp w; w.name = md.str(md.cell(T_Property, pr, 1)); auto bl = md.blob(md.cell(T_Property, pr, 2));
            if (bl.size() > 2) { const uint8_t* p = bl.data() + 1; uint8_t n = *p++; (void)n; w.type = md.typeSig(p, bl.data() + bl.size(), gen); }
            for (uint32_t s = 1; s <= md.rows(T_MethodSemantics); ++s) { int at; uint32_t ar; md.decode(6, md.cell(T_MethodSemantics, s, 2), at, ar); if (at != T_Property || ar != pr) continue;
                uint32_t sf = md.cell(T_MethodSemantics, s, 0), mm = md.cell(T_MethodSemantics, s, 1); if (sf == 2) w.getter = MethodName(md, mm); else if (sf == 1) w.setter = MethodName(md, mm); }
            t.props.push_back(w); } }
    for (uint32_t em = 1; em <= md.rows(T_EventMap); ++em) if (md.cell(T_EventMap, em, 0) == row) {
        uint32_t a = md.cell(T_EventMap, em, 1), b = End(md, T_EventMap, em, 1, T_Event);
        for (uint32_t ev = a; ev < b; ++ev) { WmEvent w; w.name = md.str(md.cell(T_Event, ev, 1)); int tt; uint32_t tr; md.decode(0, md.cell(T_Event, ev, 2), tt, tr); w.type = md.typeDisplay(tt, tr);
            for (uint32_t s = 1; s <= md.rows(T_MethodSemantics); ++s) { int at; uint32_t ar; md.decode(6, md.cell(T_MethodSemantics, s, 2), at, ar); if (at != T_Event || ar != ev) continue;
                uint32_t sf = md.cell(T_MethodSemantics, s, 0), mm = md.cell(T_MethodSemantics, s, 1); if (sf == 8) w.add = MethodName(md, mm); else if (sf == 0x10) w.remove = MethodName(md, mm); }
            t.events.push_back(w); } }
}

} // namespace wa

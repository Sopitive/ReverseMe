// delphi/Form.cpp -- what the resources hold: the forms (DFM / LFM in binary form) as text, the method behind each event, the unit list.
#include "Layout.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>

namespace delphi {

namespace {

const size_t kMaxText = 64u << 20, kMaxAll = 256u << 20; const int kMaxDepth = 100;

struct Reader {                                                    // a component stream ("TPF0")
    const uint8_t* p; size_t n, at = 0; Form& f; std::vector<Event>& ev; std::string err; std::string& out; const bool lazarus;      // lazarus: its texts are UTF-8
    Reader(const uint8_t* d, size_t size, Form& form, std::vector<Event>& e, bool fpc) : p(d), n(size), f(form), ev(e), out(form.text), lazarus(fpc) {}
    bool fail(const char* why) { if (err.empty()) err = std::string(why) + " at byte " + Hex(at); return false; }
    bool need(size_t k) { return k <= n - at || fail("ends in the middle of a value"); }
    uint64_t num(int k) { uint64_t v = Image::rd(p + at, k); at += k; return v; }
    bool ident(std::string& s) { if (!need(1)) return false; size_t k = p[at++]; if (!need(k)) return false; s.assign((const char*)p + at, k); for (unsigned char c : s) if (c < 0x20 || c == 0x7f) return fail("has a damaged name"); at += k; return true; }
    bool put(const std::string& s) { if (out.size() + s.size() > kMaxText) return fail("is longer than 64 MB as text"); out += s; return true; }
    bool line(int d, const std::string& s) { return put(std::string((size_t)d * 2, ' ') + s); }

    // text as the form editor writes it: 'quoted'#13#10'quoted'
    template <class Next> bool text(size_t count, Next next) {
        std::string s; bool in = false; if (!count) return put("''");
        for (size_t i = 0; i < count; ++i) { uint32_t c = next(); if (c >= 0x20 && c < 0x7f) { if (!in) { s += '\''; in = true; } if (c == '\'') s += '\''; s += (char)c; } else { if (in) { s += '\''; in = false; } s += "#" + std::to_string(c); } if (s.size() > 65536) { if (!put(s)) return false; s.clear(); } }
        return put(in ? s + "'" : s); }
    bool bytes(size_t k) { if (lazarus) return utf8(k); return need(k) && text(k, [&] { return (uint32_t)p[at++]; }); }
    bool wide(size_t k) { return k <= (n - at) / 2 ? text(k, [&] { return (uint32_t)num(2); }) : fail("ends in the middle of a text"); }
    bool utf8(size_t k) {                                          // as UTF-16 units, like the editor
        if (!need(k)) return false; std::vector<uint16_t> u; size_t e = at + k;
        while (at < e) { uint32_t c = p[at++]; int more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0; if (c >= 0x80) { if (!more) c = 0xfffd; else { c &= 0x3f >> more; for (; more && at < e && (p[at] & 0xc0) == 0x80; --more) c = c << 6 | (p[at++] & 0x3f); if (more) c = 0xfffd; } } if (c > 0xffff) { c -= 0x10000; u.push_back((uint16_t)(0xd800 + (c >> 10 & 0x3ff))); u.push_back((uint16_t)(0xdc00 + (c & 0x3ff))); } else u.push_back((uint16_t)c); }
        size_t i = 0; return text(u.size(), [&] { return (uint32_t)u[i++]; }); }
    bool real(double v, const char* tail) { char b[48]; for (int k = 15; k < 18; ++k) { snprintf(b, sizeof b, "%.*g", k, v); if (strtod(b, nullptr) == v) break; } std::string s = b; if (std::isfinite(v) && s.find_first_of(".e") == std::string::npos) s += ".0"; return put(s + tail); }

    bool value(int d, int depth, int comp, const std::string& prop) {
        if (depth > kMaxDepth) return fail("is nested more than 100 deep"); if (!need(1)) return false; const int t = p[at++]; std::string s;
        auto integer = [&](int k) { if (!need(k)) return false; uint64_t v = num(k); return put(std::to_string(k == 1 ? (int64_t)(int8_t)v : k == 2 ? (int64_t)(int16_t)v : k == 4 ? (int64_t)(int32_t)v : (int64_t)v)); };
        switch (t) {
            case 0: return put("Null"); case 8: return put("False"); case 9: return put("True"); case 13: return put("nil");
            case 2: return integer(1); case 3: return integer(2); case 4: return integer(4); case 19: return integer(8); case 22: if (!need(8)) return false; return put(std::to_string(num(8)));
            case 7: if (!ident(s)) return false; if (comp >= 0 && !prop.empty()) { Event e; e.component = comp; e.property = prop; e.handler = s; ev.push_back(e); } return put(s);
            case 6: if (!need(1)) return false; return bytes((size_t)num(1)); case 12: if (!need(4)) return false; return bytes((size_t)num(4));
            case 18: case 21: if (!need(4)) return false; return wide((size_t)num(4)); case 20: if (!need(4)) return false; return utf8((size_t)num(4));
            case 5: { if (!need(10)) return false; uint64_t m = num(8); unsigned x = (unsigned)num(2); return real(std::ldexp((double)m, (int)(x & 0x7fff) - 16383 - 63) * (x & 0x8000 ? -1 : 1), ""); }
            case 15: { if (!need(4)) return false; uint32_t v = (uint32_t)num(4); float g; memcpy(&g, &v, 4); return real(g, "s"); }
            case 16: { if (!need(8)) return false; return real((double)(int64_t)num(8) / 10000, "c"); }
            case 17: case 23: { if (!need(8)) return false; uint64_t v = num(8); double g; memcpy(&g, &v, 8); return real(g, t == 17 ? "d" : ""); }
            case 11: { if (!put("[")) return false; for (bool first = true;; first = false) { if (!ident(s)) return false; if (s.empty()) return put("]"); if (!put((first ? "" : ", ") + s)) return false; } }
            case 10: { if (!need(4)) return false; size_t k = (size_t)num(4); if (!need(k)) return false; if (!put("{")) return false; static const char h[] = "0123456789ABCDEF"; for (size_t i = 0; i < k;) { s = "\n" + std::string((size_t)(d + 1) * 2, ' '); for (int j = 0; j < 32 && i < k; ++j, ++i) { s += h[p[at] >> 4]; s += h[p[at++] & 15]; } if (!put(s)) return false; } return put("}"); }
            case 1: { if (!put("(")) return false; while (need(1) && p[at]) if (!put("\n") || !line(d + 1, "") || !value(d + 1, depth + 1, -1, "")) return false; if (!err.empty()) return false; ++at; return put(")"); }
            case 14: { if (!put("<")) return false; for (int i = 0; need(1) && p[at]; ++i) { if (!put("\n") || !line(d + 1, "item")) return false; if (p[at] >= 2 && p[at] <= 4) { if (!put(" [") || !value(d, depth + 1, -1, "") || !put("]")) return false; if (!need(1)) return false; } if (p[at] != 1) return fail("has a damaged collection"); ++at;
                         if (!put("\n") || !props(d + 2, depth + 1, comp, prop + "[" + std::to_string(i) + "].") || !line(d + 1, "end")) return false; } if (!err.empty()) return false; ++at; return put(">"); }
            default: --at; return fail(("has a value of unknown kind " + std::to_string(t)).c_str()); }
    }
    bool props(int d, int depth, int comp, const std::string& prefix) {
        for (;;) { if (!need(1)) return false; if (!p[at]) { ++at; return true; } std::string s; if (!ident(s) || !line(d, s + " = ") || !value(d, depth + 1, comp, prefix + s) || !put("\n")) return false; } }
    bool object(int d, int parent) {
        if (d > kMaxDepth) return fail("is nested more than 100 deep"); if (!need(1)) return false; unsigned flags = 0; std::string pos; if ((p[at] & 0xf0) == 0xf0) { flags = p[at++] & 15; if (flags & 2) { size_t keep = out.size(); if (!value(d, 0, -1, "")) return false; pos = " [" + out.substr(keep) + "]"; out.resize(keep); } }
        Component c; c.parent = parent; c.frame = flags & 4; if (!ident(c.cls) || !ident(c.name)) return false; if (c.cls.empty()) return fail("has a component without a class"); const int me = (int)f.components.size(); f.components.push_back(c);
        if (!line(d, std::string(flags & 1 ? "inherited " : flags & 4 ? "inline " : "object ") + (c.name.empty() ? "" : c.name + ": ") + c.cls + pos + "\n") || !props(d + 1, 0, me, "")) return false;
        for (;;) { if (!need(1)) return false; if (!p[at]) { ++at; break; } if (!object(d + 1, me)) return false; } return line(d, "end\n"); }
    bool run() { if (n < 4 || memcmp(p, "TPF0", 4)) return fail("is not a form"); at = 4; return object(0, -1); }
};

} // namespace

// every resource of one type: name and data
template <class Each> static void Resources(const Image& img, uint32_t type, std::vector<std::string>& notes, Each each) {
    const uint64_t root = img.base + img.rsrc; if (!img.pe || !img.rsrc) return; std::set<uint32_t> seen; size_t left = 20000;
    auto dir = [&](uint64_t at, auto fn) { auto h = img.at(at, 16); if (!h) return; unsigned n = (unsigned)Image::rd(h + 12, 2) + (unsigned)Image::rd(h + 14, 2); for (unsigned i = 0; i < n && left; ++i, --left) { auto e = img.at(at + 16 + 8ull * i, 8); if (!e) return; fn((uint32_t)Image::rd(e, 4), (uint32_t)Image::rd(e + 4, 4)); } };
    dir(root, [&](uint32_t id, uint32_t to) { if (id != type || !(to >> 31)) return;
        dir(root + (to & 0x7fffffff), [&](uint32_t nm, uint32_t to2) { std::string s; if (nm >> 31) { uint64_t q = root + (nm & 0x7fffffff); unsigned k = (unsigned)img.num(q, 2); for (unsigned i = 0; i < k && i < 256; ++i) { unsigned c = (unsigned)img.num(q + 2 + 2 * i, 2); s += c >= 0x20 && c < 0x7f ? (char)c : '?'; } } else s = "#" + std::to_string(nm); if (!(to2 >> 31)) return;
            dir(root + (to2 & 0x7fffffff), [&](uint32_t, uint32_t to3) { if (to3 >> 31) return; auto d = img.at(root + to3, 16); if (!d) return; uint32_t rva = (uint32_t)Image::rd(d, 4), size = (uint32_t)Image::rd(d + 4, 4); if (!seen.insert(rva).second) return; each(s, img.base + rva, size); }); }); });
    if (!left) notes.push_back("the resource directory has more than 20000 entries; the rest were not read");
}

void Program::readUnits() {
    std::unordered_map<std::string, int> at; auto unit = [&](const std::string& n) -> Unit& { auto r = at.insert({ Lower(n), (int)units.size() }); if (r.second) { Unit u; u.name = n; units.push_back(u); } return units[r.first->second]; };
    Resources(img, 10, notes, [&](const std::string& name, uint64_t va, uint32_t size) { if (name != "PACKAGEINFO" || fpc) return; auto d = img.at(va, size); if (!d || size < 12) return; size_t p = 8; std::vector<std::pair<std::string, bool>> got;      // the compiler's list of units
        auto text = [&](std::string& s) { while (p < size && d[p]) s += (char)d[p++]; return p++ < size && !s.empty(); }; uint64_t n = Image::rd(d + 4, 4); for (; n && p < size; --n) { ++p; std::string s; if (!text(s)) return; } if (n || p + 4 > size) return;
        n = Image::rd(d + p, 4); p += 4; for (; n && p + 2 < size; --n) { bool main = d[p] & 1; p += 2; std::string s; if (!text(s)) return; for (unsigned char c : s) if (c < 0x21) return; got.push_back({ s, main }); } if (n) return; for (auto& [s, main] : got) { auto& u = unit(s); u.listed = true; u.main |= main; } });
    for (auto& c : classes) if (!c.unit.empty()) {                     // a unit in a namespace is listed by its full name, older ones by the short one
        ++unit(c.unit).classes; }
}

int Program::findClass(const std::string& n, const Form* f) const {
    auto i = byName.find(Lower(n)); if (i == byName.end()) return -1; if (i->second.size() == 1) return i->second[0]; if (!f) return -1;      // two classes of one name: the one that has the form's components
    int best = -1, most = 0; bool tie = false; for (int k : i->second) { int hits = 0; std::set<std::string> own; for (auto& x : classes[k].fields) own.insert(Lower(x.name)); for (auto& c : f->components) hits += own.count(Lower(c.name)) != 0; if (hits > most) { most = hits; best = k; tie = false; } else if (hits == most) tie = true; } return tie ? -1 : best;
}

void Program::bind(Form& f, std::vector<Event>& ev) {
    f.ci = findClass(f.cls, &f);
    // what a class and its parents have, by lower-case name; the nearest class wins
    std::unordered_map<int, std::unordered_map<std::string, std::pair<int, int>>> methodsOf, propsOf; std::unordered_map<std::string, uint64_t> own;
    auto chain = [&](int c, auto fn) { for (; c >= 0; c = classes[c].parent) fn(c); };
    auto methodsIn = [&](int c) -> auto& { auto r = methodsOf.try_emplace(c); if (r.second) chain(c, [&](int k) { for (size_t m = 0; m < classes[k].methods.size(); ++m) if (classes[k].methods[m].vis == Published) r.first->second.insert({ Lower(classes[k].methods[m].name), { k, (int)m } }); }); return r.first->second; };
    auto propsIn = [&](int c) -> auto& { auto r = propsOf.try_emplace(c); if (r.second) chain(c, [&](int k) { for (size_t m = 0; m < classes[k].props.size(); ++m) r.first->second.insert({ Lower(classes[k].props[m].name), { k, (int)m } }); }); return r.first->second; };
    chain(f.ci, [&](int k) { for (auto& x : classes[k].fields) if (x.from == FromPublished) own.insert({ Lower(x.name + ":" + x.type), x.cls }); });
    for (size_t i = 0; i < f.components.size(); ++i) { auto& c = f.components[i]; c.ci = i ? findClass(c.cls) : f.ci; if (auto o = own.find(Lower(c.name + ":" + c.cls)); i && !c.name.empty() && o != own.end()) { c.field = true; if (c.ci < 0) c.ci = classAt(o->second); } }
    auto method = [&](int c, const std::string& n, Event& e) { if (c < 0) return false; auto& m = methodsIn(c); auto i = m.find(Lower(n)); if (i == m.end()) return false; e.cls = i->second.first; e.method = i->second.second; e.va = classes[e.cls].methods[e.method].va; return true; };
    for (auto& e : ev) {
        // what kind of property is it? the component's class knows, unless it is not in this program or the property is inside a collection
        int c = f.components[e.component].ci; bool known = false, event = false; size_t at = 0;
        while (c >= 0 && e.property.find('[') == std::string::npos) { size_t dot = e.property.find('.', at); std::string part = Lower(e.property.substr(at, dot == std::string::npos ? dot : dot - at)); auto& in = propsIn(c); auto i = in.find(part); const Property* p = i == in.end() ? nullptr : &classes[i->second.first].props[i->second.second];
            if (!p || p->ty < 0) break; if (dot == std::string::npos) { known = true; event = types[p->ty].kind == KMethod; if (event) e.type = p->ty; break; } c = types[p->ty].kind == KClass ? classAt(types[p->ty].cls) : -1; at = dot + 1; }
        if (known && !event) continue; size_t last = e.property.find_last_of("."); std::string leaf = e.property.substr(last == std::string::npos ? 0 : last + 1); const bool on = leaf.size() > 2 && !leaf.compare(0, 2, "On") && isupper((unsigned char)leaf[2]); if (!known && !on) continue;
        e.proven = known; if (f.ci < 0) e.why = byName.count(Lower(f.cls)) ? "several classes are named " + f.cls + " and none fits better" : "the class " + f.cls + " is not in the program: the form is never used";
        else if (!method(f.ci, e.handler, e)) { int k = e.component; while (k > 0 && !f.components[k].frame) k = f.components[k].parent; if (k > 0 && method(f.components[k].ci, e.handler, e)) e.why = "found in the frame's class " + f.components[k].cls + ", not the form's"; else e.why = "no published method of that name in " + f.cls + " or its parents"; }
        f.events.push_back(e); }
}

void Program::readForms() {
    size_t all = 0, skipped = 0;
    Resources(img, 10, notes, [&](const std::string& name, uint64_t va, uint32_t size) { auto d = img.at(va, size); auto head = img.at(va, 4); if (!head || memcmp(head, "TPF0", 4)) return; if (forms.size() >= 10000 || all > kMaxAll) { ++skipped; return; }
        Form f; f.resource = name; if (!d) { f.err = "ends outside the file"; forms.push_back(std::move(f)); return; } std::vector<Event> ev; Reader r(d, size, f, ev, fpc); if (!r.run()) { f.err = r.err; f.text.clear(); } all += f.text.size() + size; if (!f.components.empty()) { f.name = f.components[0].name; f.cls = f.components[0].cls; } if (f.err.empty()) bind(f, ev); else f.components.clear(); forms.push_back(std::move(f)); });
    if (skipped) notes.push_back(std::to_string(skipped) + " form(s) were not read: more than 10000 forms or 256 MB of text");
}

std::string MessageName(int id) {
    static const std::map<int, const char*> n = { { 1, "WM_CREATE" }, { 2, "WM_DESTROY" }, { 3, "WM_MOVE" }, { 5, "WM_SIZE" }, { 6, "WM_ACTIVATE" }, { 7, "WM_SETFOCUS" }, { 8, "WM_KILLFOCUS" }, { 0xa, "WM_ENABLE" }, { 0xb, "WM_SETREDRAW" }, { 0xc, "WM_SETTEXT" }, { 0xd, "WM_GETTEXT" }, { 0xe, "WM_GETTEXTLENGTH" }, { 0xf, "WM_PAINT" },
        { 0x10, "WM_CLOSE" }, { 0x11, "WM_QUERYENDSESSION" }, { 0x14, "WM_ERASEBKGND" }, { 0x15, "WM_SYSCOLORCHANGE" }, { 0x16, "WM_ENDSESSION" }, { 0x18, "WM_SHOWWINDOW" }, { 0x1a, "WM_SETTINGCHANGE" }, { 0x1c, "WM_ACTIVATEAPP" }, { 0x1d, "WM_FONTCHANGE" }, { 0x1f, "WM_CANCELMODE" }, { 0x20, "WM_SETCURSOR" }, { 0x21, "WM_MOUSEACTIVATE" },
        { 0x24, "WM_GETMINMAXINFO" }, { 0x2b, "WM_DRAWITEM" }, { 0x2c, "WM_MEASUREITEM" }, { 0x2d, "WM_DELETEITEM" }, { 0x30, "WM_SETFONT" }, { 0x31, "WM_GETFONT" }, { 0x46, "WM_WINDOWPOSCHANGING" }, { 0x47, "WM_WINDOWPOSCHANGED" }, { 0x4a, "WM_COPYDATA" }, { 0x4e, "WM_NOTIFY" }, { 0x53, "WM_HELP" }, { 0x7b, "WM_CONTEXTMENU" },
        { 0x81, "WM_NCCREATE" }, { 0x82, "WM_NCDESTROY" }, { 0x83, "WM_NCCALCSIZE" }, { 0x84, "WM_NCHITTEST" }, { 0x85, "WM_NCPAINT" }, { 0x86, "WM_NCACTIVATE" }, { 0x87, "WM_GETDLGCODE" }, { 0xa0, "WM_NCMOUSEMOVE" }, { 0xa1, "WM_NCLBUTTONDOWN" }, { 0xa2, "WM_NCLBUTTONUP" }, { 0x100, "WM_KEYDOWN" }, { 0x101, "WM_KEYUP" }, { 0x102, "WM_CHAR" }, { 0x104, "WM_SYSKEYDOWN" },
        { 0x105, "WM_SYSKEYUP" }, { 0x110, "WM_INITDIALOG" }, { 0x111, "WM_COMMAND" }, { 0x112, "WM_SYSCOMMAND" }, { 0x113, "WM_TIMER" }, { 0x114, "WM_HSCROLL" }, { 0x115, "WM_VSCROLL" }, { 0x200, "WM_MOUSEMOVE" }, { 0x201, "WM_LBUTTONDOWN" }, { 0x202, "WM_LBUTTONUP" }, { 0x203, "WM_LBUTTONDBLCLK" }, { 0x204, "WM_RBUTTONDOWN" }, { 0x205, "WM_RBUTTONUP" },
        { 0x206, "WM_RBUTTONDBLCLK" }, { 0x207, "WM_MBUTTONDOWN" }, { 0x208, "WM_MBUTTONUP" }, { 0x20a, "WM_MOUSEWHEEL" }, { 0x219, "WM_DEVICECHANGE" }, { 0x233, "WM_DROPFILES" }, { 0x2a3, "WM_MOUSELEAVE" }, { 0x300, "WM_CUT" }, { 0x301, "WM_COPY" }, { 0x302, "WM_PASTE" }, { 0x303, "WM_CLEAR" }, { 0x304, "WM_UNDO" }, { 0x31a, "WM_THEMECHANGED" } };
    auto f = n.find(id); return f == n.end() ? "" : f->second;
}

} // namespace delphi

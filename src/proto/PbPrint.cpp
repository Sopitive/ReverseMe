// proto/PbPrint.cpp -- a file description as .proto source that compiles back to it. Names are written as short as protoc's own
// scope rules allow; a custom option is written only when the program also holds the extension that defines it.
#include "PbDesc.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace pbd {

namespace {
// The option messages of descriptor.proto: "message: field number type; ..." (`*` repeated, `.` message, `=` enum), then the enums.
const char kOptions[] =
    "FileOptions: java_package 1 string; java_outer_classname 8 string; java_multiple_files 10 bool; java_generate_equals_and_hash 20 bool; java_string_check_utf8 27 bool; optimize_for 9 =FileOptions.OptimizeMode; go_package 11 string; cc_generic_services 16 bool; java_generic_services 17 bool; py_generic_services 18 bool; deprecated 23 bool; cc_enable_arenas 31 bool; objc_class_prefix 36 string; csharp_namespace 37 string; swift_prefix 39 string; php_class_prefix 40 string; php_namespace 41 string; php_metadata_namespace 44 string; ruby_package 45 string; features 50 .FeatureSet\n"
    "MessageOptions: message_set_wire_format 1 bool; no_standard_descriptor_accessor 2 bool; deprecated 3 bool; map_entry 7 bool; deprecated_legacy_json_field_conflicts 11 bool; features 12 .FeatureSet\n"
    "FieldOptions: ctype 1 =FieldOptions.CType; packed 2 bool; jstype 6 =FieldOptions.JSType; lazy 5 bool; unverified_lazy 15 bool; deprecated 3 bool; weak 10 bool; debug_redact 16 bool; retention 17 =FieldOptions.OptionRetention; targets 19 *=FieldOptions.OptionTargetType; edition_defaults 20 *.FieldOptions.EditionDefault; features 21 .FeatureSet; feature_support 22 .FieldOptions.FeatureSupport\n"
    "OneofOptions: features 1 .FeatureSet\n"
    "ExtensionRangeOptions: declaration 2 *.ExtensionRangeOptions.Declaration; features 50 .FeatureSet; verification 3 =ExtensionRangeOptions.VerificationState\n"
    "EnumOptions: allow_alias 2 bool; deprecated 3 bool; deprecated_legacy_json_field_conflicts 6 bool; features 7 .FeatureSet\n"
    "EnumValueOptions: deprecated 1 bool; features 2 .FeatureSet; debug_redact 3 bool; feature_support 4 .FieldOptions.FeatureSupport\n"
    "ServiceOptions: features 34 .FeatureSet; deprecated 33 bool\n"
    "MethodOptions: deprecated 33 bool; idempotency_level 34 =MethodOptions.IdempotencyLevel; features 35 .FeatureSet\n"
    "FeatureSet: field_presence 1 =FeatureSet.FieldPresence; enum_type 2 =FeatureSet.EnumType; repeated_field_encoding 3 =FeatureSet.RepeatedFieldEncoding; utf8_validation 4 =FeatureSet.Utf8Validation; message_encoding 5 =FeatureSet.MessageEncoding; json_format 6 =FeatureSet.JsonFormat; enforce_naming_style 7 =FeatureSet.EnforceNamingStyle; default_symbol_visibility 8 =FeatureSet.VisibilityFeature.DefaultSymbolVisibility; enforce_proto_limits 9 =FeatureSet.ProtoLimitsFeature.EnforceProtoLimits\n"
    "FieldOptions.EditionDefault: edition 3 =Edition; value 2 string\n"
    "FieldOptions.FeatureSupport: edition_introduced 1 =Edition; edition_deprecated 2 =Edition; deprecation_warning 3 string; edition_removed 4 =Edition; removal_error 5 string\n"
    "ExtensionRangeOptions.Declaration: number 1 int32; full_name 2 string; type 3 string; reserved 5 bool; repeated 6 bool\n"
    "=FileOptions.OptimizeMode: SPEED 1; CODE_SIZE 2; LITE_RUNTIME 3\n"
    "=FieldOptions.CType: STRING 0; CORD 1; STRING_PIECE 2\n"
    "=FieldOptions.JSType: JS_NORMAL 0; JS_STRING 1; JS_NUMBER 2\n"
    "=FieldOptions.OptionRetention: RETENTION_UNKNOWN 0; RETENTION_RUNTIME 1; RETENTION_SOURCE 2\n"
    "=FieldOptions.OptionTargetType: TARGET_TYPE_UNKNOWN 0; TARGET_TYPE_FILE 1; TARGET_TYPE_EXTENSION_RANGE 2; TARGET_TYPE_MESSAGE 3; TARGET_TYPE_FIELD 4; TARGET_TYPE_ONEOF 5; TARGET_TYPE_ENUM 6; TARGET_TYPE_ENUM_ENTRY 7; TARGET_TYPE_SERVICE 8; TARGET_TYPE_METHOD 9\n"
    "=ExtensionRangeOptions.VerificationState: DECLARATION 0; UNVERIFIED 1\n"
    "=MethodOptions.IdempotencyLevel: IDEMPOTENCY_UNKNOWN 0; NO_SIDE_EFFECTS 1; IDEMPOTENT 2\n"
    "=FeatureSet.FieldPresence: FIELD_PRESENCE_UNKNOWN 0; EXPLICIT 1; IMPLICIT 2; LEGACY_REQUIRED 3\n"
    "=FeatureSet.EnumType: ENUM_TYPE_UNKNOWN 0; OPEN 1; CLOSED 2\n"
    "=FeatureSet.RepeatedFieldEncoding: REPEATED_FIELD_ENCODING_UNKNOWN 0; PACKED 1; EXPANDED 2\n"
    "=FeatureSet.Utf8Validation: UTF8_VALIDATION_UNKNOWN 0; VERIFY 2; NONE 3\n"
    "=FeatureSet.MessageEncoding: MESSAGE_ENCODING_UNKNOWN 0; LENGTH_PREFIXED 1; DELIMITED 2\n"
    "=FeatureSet.JsonFormat: JSON_FORMAT_UNKNOWN 0; ALLOW 1; LEGACY_BEST_EFFORT 2\n"
    "=FeatureSet.EnforceNamingStyle: ENFORCE_NAMING_STYLE_UNKNOWN 0; STYLE2024 1; STYLE_LEGACY 2; STYLE2026 3\n"
    "=FeatureSet.VisibilityFeature.DefaultSymbolVisibility: DEFAULT_SYMBOL_VISIBILITY_UNKNOWN 0; EXPORT_ALL 1; EXPORT_TOP_LEVEL 2; LOCAL_ALL 3; STRICT 4\n"
    "=FeatureSet.ProtoLimitsFeature.EnforceProtoLimits: PROTO_LIMITS_UNKNOWN 0; LEGACY_NO_EXPLICIT_LIMITS 1; PROTO_LIMITS2026 2\n"
    "=Edition: EDITION_UNKNOWN 0; EDITION_LEGACY 900; EDITION_PROTO2 998; EDITION_PROTO3 999; EDITION_2023 1000; EDITION_2024 1001; EDITION_2026 1002; EDITION_UNSTABLE 9999; EDITION_1_TEST_ONLY 1; EDITION_2_TEST_ONLY 2; EDITION_99997_TEST_ONLY 99997; EDITION_99998_TEST_ONLY 99998; EDITION_99999_TEST_ONLY 99999; EDITION_MAX 2147483647\n";

struct SField { std::string name, tn; bool rep = false, ext = false; int type = 0; };     // tn: the type's full name; for an extension, name is the full one
struct TypeAt { const Message* m = nullptr; const Enum* e = nullptr; };
struct ExtAt { const Field* x = nullptr; std::string full; const File* f = nullptr; };
const char* const kTypeWord[] = { "", "double", "float", "int64", "uint64", "int32", "fixed64", "fixed32", "bool", "string", "group", "", "bytes", "uint32", "", "sfixed32", "sfixed64", "sint32", "sint64" };
const std::string kG = "google.protobuf.";
std::string Join(const std::string& a, const std::string& b) { return a.empty() ? b : a + "." + b; }
std::string Bare(const std::string& t) { return t.empty() ? t : t.substr(1); }              // stored type names start with a dot
std::string Quote(const uint8_t* p, size_t n, bool text) {
    std::string o = "\""; char h[8];
    for (size_t i = 0; i < n; ++i) { const uint8_t c = p[i]; if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c == '\n') o += "\\n"; else if (c < 0x20 || c == 0x7F || (c >= 0x80 && !text)) { snprintf(h, sizeof h, "\\%03o", c); o += h; } else o += (char)c; }
    return o + "\""; }
std::string Quote(const std::string& s) { return Quote((const uint8_t*)s.data(), s.size(), true); }
std::string Number(double v, bool single) {
    if (std::isnan(v)) return "nan"; if (std::isinf(v)) return v < 0 ? "-inf" : "inf";
    char b[40]; for (int k = single ? 6 : 15; k <= (single ? 9 : 17); ++k) { snprintf(b, sizeof b, "%.*g", k, v); if (single ? (float)strtod(b, nullptr) == (float)v : strtod(b, nullptr) == v) break; }
    return b; }
std::string HexOf(const uint8_t* p, size_t n) { std::string o; char h[4]; for (size_t i = 0; i < n && i < 48; ++i) { snprintf(h, sizeof h, i ? " %02X" : "%02X", p[i]); o += h; } return n > 48 ? o + " ..." : o; }
std::string JsonName(const std::string& s) { std::string o; bool up = false; for (char c : s) if (c == '_') up = true; else { o += up && c >= 'a' && c <= 'z' ? (char)(c - 32) : c; up = false; } return o; }
std::string Lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32); return s; }
}

struct Pool::Impl {
    std::map<std::string, TypeAt> types; std::map<std::pair<std::string, uint32_t>, std::vector<ExtAt>> exts; std::map<std::string, const File*> files; std::set<std::string> symbols;
    std::map<std::string, std::map<uint32_t, SField>> known; std::map<std::string, std::map<int64_t, std::string>> knownEnums;
    std::map<const File*, std::pair<bool, std::set<const File*>>> reach;                     // every import found?, and all files reached through imports

    void builtin() {
        std::map<std::string, int> word; for (int i = 1; i <= 18; ++i) if (*kTypeWord[i]) word[kTypeWord[i]] = i;
        for (const char* p = kOptions; *p;) { const char* e = strchr(p, '\n'); std::string l(p, e); p = e + 1; const bool en = l[0] == '='; if (en) l.erase(0, 1);
            const size_t c = l.find(": "); const std::string of = kG + l.substr(0, c); l = l.substr(c + 2) + "; ";
            for (size_t i = 0, k; (k = l.find("; ", i)) != std::string::npos; i = k + 2) { const std::string q = l.substr(i, k - i); const size_t a = q.find(' '), b = q.find(' ', a + 1); const int no = atoi(q.c_str() + a + 1);
                if (en) { knownEnums[of][no] = q.substr(0, a); continue; }
                SField s; s.name = q.substr(0, a); std::string t = q.substr(b + 1); if (t[0] == '*') { s.rep = true; t.erase(0, 1); }
                if (t[0] == '.' || t[0] == '=') { s.type = t[0] == '.' ? Msg : EnumT; s.tn = kG + t.substr(1); } else s.type = word[t];
                known[of][(uint32_t)no] = s; } } }
    void ext(const Field& x, const std::string& in, const File* f) { const std::string n = Join(in, x.name); symbols.insert(n); exts[{ Bare(x.extendee), (uint32_t)x.number }].push_back({ &x, n, f }); }
    void en(const Enum& e, const std::string& in) { const std::string n = Join(in, e.name); symbols.insert(n); types.emplace(n, TypeAt{ nullptr, &e }); for (auto& v : e.values) symbols.insert(Join(in, v.name)); }
    void msg(const Message& m, const std::string& in, const File* f) {
        const std::string n = Join(in, m.name); symbols.insert(n); types.emplace(n, TypeAt{ &m, nullptr });
        for (auto& x : m.fields) symbols.insert(n + "." + x.name); for (auto& x : m.oneofs) symbols.insert(n + "." + x.name);
        for (auto& x : m.nested) msg(x, n, f); for (auto& x : m.enums) en(x, n); for (auto& x : m.extensions) ext(x, n, f); }
    void add(const File* f) {
        if (!files.emplace(f->name, f).second) return;                                      // another version of the same file: the first one counts
        for (size_t i = 0; i != std::string::npos && !f->package.empty();) { i = f->package.find('.', i + 1); symbols.insert(f->package.substr(0, i)); }
        for (auto& m : f->messages) msg(m, f->package, f); for (auto& e : f->enums) en(e, f->package); for (auto& x : f->extensions) ext(x, f->package, f); for (auto& s : f->services) symbols.insert(Join(f->package, s.name)); }
    const std::pair<bool, std::set<const File*>>& imports(const File* f) {
        auto it = reach.find(f); if (it != reach.end()) return it->second;
        std::pair<bool, std::set<const File*>> r{ true, { f } }; std::vector<const File*> todo{ f };
        while (!todo.empty()) { const File* x = todo.back(); todo.pop_back(); for (auto* l : { &x->deps, &x->optionDeps }) for (auto& d : *l) { auto k = files.find(d); if (k == files.end()) r.first = false; else if (r.second.insert(k->second).second) todo.push_back(k->second); } }
        return reach[f] = std::move(r); }
    bool fieldOf(const std::string& msg, uint32_t no, const File* f, SField& s) {
        auto k = known.find(msg); if (k != known.end()) { auto i = k->second.find(no); if (i != k->second.end()) { s = i->second; return true; } }
        auto set = [&](const Field& x) { s.type = x.type; s.rep = x.label == 3; s.tn = Bare(x.typeName); };
        auto t = types.find(msg); if (t != types.end() && t->second.m) for (auto& x : t->second.m->fields) if (x.number == no) { s.name = x.name; s.ext = false; set(x); return true; }
        auto e = exts.find({ msg, no }); if (e == exts.end()) return false;
        auto& in = imports(f).second; for (auto& x : e->second) if (in.count(x.f)) { s.name = x.full; s.ext = true; set(*x.x); return true; }   // the number alone proves nothing: the file has to import the definition
        return false; }
    bool enumName(const std::string& en, int64_t v, std::string& o) {
        auto k = knownEnums.find(en); if (k != knownEnums.end()) { auto i = k->second.find(v); if (i == k->second.end()) return false; o = i->second; return true; }
        auto t = types.find(en); if (t != types.end() && t->second.e) for (auto& x : t->second.e->values) if (x.number == v) { o = x.name; return true; }
        return false; }
};

struct Writer {
    Pool::Impl& d; const File& f; std::vector<std::string>& notes; std::string o; int in = 0;
    void line(const std::string& s) { if (!s.empty()) o.append((size_t)in * 2, ' '); o += s; o += '\n'; }

    // `full` as seen from `scope`. protoc takes the innermost scope that has the first part of a name, so a short form is right only if no inner scope has it.
    std::string ref(const std::string& full, const std::string& scope) {
        static const std::set<std::string> word = { "double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes", "group", "map", "optional", "required", "repeated",
            "message", "enum", "extend", "extensions", "reserved", "option", "oneof", "stream", "service", "export", "local", "returns", "rpc" };
        const bool own = f.package.empty() || !full.compare(0, f.package.size() + 1, f.package + "."); if (!own && !d.imports(&f).first) return "." + full;
        for (std::string s = scope;;) {
            const bool at = s.empty() || !full.compare(0, s.size() + 1, s + "."); const std::string rel = !at ? "" : s.empty() ? full : full.substr(s.size() + 1);
            if (at && (own || s.empty())) return word.count(rel.substr(0, rel.find('.'))) || (s.empty() && !f.package.empty() && rel.find('.') == std::string::npos) || clash(rel, scope, s) ? "." + full : rel;
            if (s.empty()) return "." + full;
            const size_t k = s.rfind('.'); s = k == std::string::npos ? "" : s.substr(0, k); } }
    bool clash(const std::string& rel, const std::string& from, const std::string& to) {
        const std::string first = rel.substr(0, rel.find('.')); for (std::string s = from; s != to;) { if (d.symbols.count(s + "." + first)) return true; const size_t k = s.rfind('.'); s = k == std::string::npos ? "" : s.substr(0, k); } return false; }

    // ---- options ----
    static int wireOf(int t) { switch (t) { case Double: case Fixed64: case SFixed64: return 1; case Float: case Fixed32: case SFixed32: return 5; case String: case Bytes: case Msg: return 2; case Group: return 3; } return 0; }
    bool scalar(const SField& s, const Item& i, std::string& v) {
        switch (s.type) {
            case Double: { double x; memcpy(&x, &i.v, 8); v = Number(x, false); return true; } case Float: { uint32_t u = (uint32_t)i.v; float x; memcpy(&x, &u, 4); v = Number(x, true); return true; }
            case UInt64: case Fixed64: v = std::to_string(i.v); return true; case Int64: case SFixed64: v = std::to_string((int64_t)i.v); return true;
            case Int32: case SFixed32: v = std::to_string((int32_t)i.v); return true; case UInt32: case Fixed32: v = std::to_string((uint32_t)i.v); return true;
            case SInt32: case SInt64: v = std::to_string((int64_t)(i.v >> 1) ^ -(int64_t)(i.v & 1)); return true;
            case Bool: v = i.v ? "true" : "false"; return true; case EnumT: return d.enumName(s.tn, (int32_t)i.v, v);
            case String: if (!IsUtf8(i.p, i.n)) return false; v = Quote(i.p, i.n, true); return true; case Bytes: v = Quote(i.p, i.n, false); return true; }
        return false; }
    bool values(const SField& s, const Item& i, std::vector<std::string>& v, int depth) {       // the values one field on the wire holds
        std::string x; const int w = wireOf(s.type);
        if (s.type == Msg || s.type == Group) { if (i.wt != w || !aggregate(s.tn, i.p, i.n, x, depth + 1)) return false; v.push_back(x); return true; }
        if (i.wt == w) { if (!scalar(s, i, x)) return false; v.push_back(x); return true; }
        if (i.wt != 2 || !s.rep || w == 2) return false;                                     // packed
        Reader r(i.p, i.n); while (!r.end()) { Item k; if (w == 0) { if (!r.varint(k.v)) return false; } else { const size_t n = w == 1 ? 8 : 4; if (r.n - r.at < n) return false; for (size_t b = 0; b < n; ++b) k.v |= (uint64_t)r.p[r.at + b] << (8 * b); r.at += n; }
            if (!scalar(s, k, x)) return false; v.push_back(x); }
        return true; }
    bool aggregate(const std::string& msg, const uint8_t* p, size_t n, std::string& out, int depth) {   // a message in text format
        if (depth > 50) return false; out = "{"; Reader r(p, n); Item i;
        while (!r.end()) { SField s; std::vector<std::string> v; if (!r.next(i) || !d.fieldOf(msg, i.no, &f, s) || !values(s, i, v, depth)) return false;
            std::string name = s.ext ? "[" + s.name + "]" : s.type == Group ? s.tn.substr(s.tn.rfind('.') + 1) : s.name; for (auto& x : v) out += " " + name + (s.type == Msg || s.type == Group ? " " : ": ") + x; }
        out += out == "{" ? "}" : " }"; return true; }
    struct Opts { std::vector<std::string> set, lost; };
    void lose(Opts& r, const std::string& what, uint32_t no, const std::string& path, const std::string& why, const uint8_t* p, size_t n) {
        r.lost.push_back("// option " + path + std::to_string(no) + " is not written: " + why + "; its bytes: " + HexOf(p, n)); notes.push_back("option " + path + std::to_string(no) + " of " + what + " is not written: " + why); }
    void options(const std::string& msg, const uint8_t* p, size_t n, const std::string& scope, const std::string& what, Opts& r, const std::string& prefix = "", int depth = 0) {
        Reader q(p, n); Item i;
        while (!q.end() && q.next(i)) {
            if (prefix.empty() && ((msg == kG + "MessageOptions" && i.no == 7) || i.no == 999)) continue;     // map_entry is what `map<>` means
            SField s; const uint8_t* at = p + i.at; const size_t len = q.at - i.at; if (!d.fieldOf(msg, i.no, &f, s)) { lose(r, what, i.no, prefix, "no definition of it is in the files this one imports here", at, len); continue; }
            const std::string name = prefix + (s.ext ? "(" + ref(s.name, scope) + ")" : s.name);
            if (s.type == Msg && i.wt == 2 && depth < 4 && (s.tn == kG + "FeatureSet" || !prefix.empty())) { options(s.tn, i.p, i.n, scope, what, r, name + ".", depth + 1); continue; }     // features are set one by one
            std::vector<std::string> v; if (!values(s, i, v, 0)) { lose(r, what, i.no, prefix, "its value does not fit the definition found", at, len); continue; }
            for (auto& x : v) r.set.push_back(name + " = " + x); } }
    Opts opts(const char* msg, const std::string& b, const std::string& scope, const std::string& what) { Opts r; options(kG + msg, (const uint8_t*)b.data(), b.size(), scope, what, r); return r; }
    void statements(const Opts& r) { for (auto& x : r.lost) line(x); for (auto& x : r.set) line("option " + x + ";"); }
    std::string brackets(const Opts& r) { for (auto& x : r.lost) line(x); std::string s; for (auto& x : r.set) s += (s.empty() ? " [" : ", ") + x; return s.empty() ? s : s + "]"; }

    // ---- declarations ----
    std::string typeText(const Field& x, const std::string& scope) { return *kTypeWord[x.type] ? kTypeWord[x.type] : ref(Bare(x.typeName), scope); }
    static std::string mapName(const std::string& s) { std::string o; bool up = true; for (char c : s) if (c == '_') up = true; else { o += up && c >= 'a' && c <= 'z' ? (char)(c - 32) : c; up = false; } return o + "Entry"; }
    // the nested message that `map<>` or `group` declares by itself, or -1
    static int ownNested(const Field& x, const std::string& scope, const std::vector<Message>& v) {
        if (x.type != Msg && x.type != Group) return -1;
        for (size_t i = 0; i < v.size(); ++i) if (x.typeName == "." + Join(scope, v[i].name)) return x.type == Group ? (Lower(v[i].name) == x.name ? (int)i : -1) : v[i].mapEntry && x.label == 3 && v[i].name == mapName(x.name) ? (int)i : -1;
        return -1; }
    void field(const Field& x, const std::string& scope, const std::vector<Message>& nested, bool ext) {
        const std::string what = (ext ? "extension " : "field ") + Join(scope, x.name); const int own = ownNested(x, scope, nested);
        Opts r = opts("FieldOptions", x.opts, scope, what), all; all.lost = r.lost;
        if (x.hasDef) all.set.push_back("default = " + (x.type == String ? Quote(x.def) : x.type == Bytes ? "\"" + x.def + "\"" : x.def == "-nan" ? "nan" : x.def));
        if (x.hasJson && !ext && x.json != JsonName(x.name)) all.set.push_back("json_name = " + Quote(x.json));
        all.set.insert(all.set.end(), r.set.begin(), r.set.end()); const std::string b = brackets(all), no = " = " + std::to_string(x.number) + b;
        const bool old = !f.proto3() && !f.editions(); std::string label = x.label == 3 ? "repeated " : x.oneof >= 0 && !x.optional3 ? "" : old ? (x.label == 2 ? "required " : "optional ") : x.optional3 ? "optional " : "";
        if (x.type == Group) { if (own < 0) { line("// group " + x.name + " = " + std::to_string(x.number) + " is not written: its message is not declared beside it"); notes.push_back(what + " is a group that cannot be written"); return; }
            line(label + "group " + nested[(size_t)own].name + no + " {"); ++in; body(nested[(size_t)own], scope); --in; line("}"); return; }
        if (own >= 0) { auto& e = nested[(size_t)own]; line("map<" + typeText(e.fields[0], scope) + ", " + typeText(e.fields[1], scope) + "> " + x.name + no + ";"); return; }
        line(label + typeText(x, scope) + " " + x.name + no + ";"); }
    void extends(const std::vector<Field>& v, const std::string& scope, const std::vector<Message>& nested) {
        for (size_t i = 0; i < v.size();) { const std::string& to = v[i].extendee; line("extend " + ref(Bare(to), scope) + " {"); ++in; for (; i < v.size() && v[i].extendee == to; ++i) field(v[i], scope, nested, true); --in; line("}"); } }
    static std::string span(int64_t a, int64_t z, int64_t max) { return std::to_string(a) + (z == a ? "" : z >= max ? " to max" : " to " + std::to_string(z)); }
    void reserved(const std::vector<Range>& v, const std::vector<std::string>& names, int64_t less, int64_t max) {
        std::string s; for (auto& r : v) s += (s.empty() ? "reserved " : ", ") + span(r.start, r.end - less, max); if (!s.empty()) line(s + ";");
        s.clear(); for (auto& n : names) s += (s.empty() ? "reserved " : ", ") + (f.editions() ? n : Quote(n)); if (!s.empty()) line(s + ";"); }
    static const char* seen(int v) { return v == 1 ? "local " : v == 2 ? "export " : ""; }
    void enumeration(const Enum& e, const std::string& scope) {
        const std::string n = Join(scope, e.name); line(std::string(seen(e.visibility)) + "enum " + e.name + " {"); ++in; statements(opts("EnumOptions", e.opts, scope, "enum " + n));
        for (auto& v : e.values) { const std::string b = brackets(opts("EnumValueOptions", v.opts, scope, "enum value " + Join(scope, v.name))); line(v.name + " = " + std::to_string(v.number) + b + ";"); }
        reserved(e.reserved, e.reservedNames, 0, 0x7FFFFFFF); --in; line("}"); }
    void message(const Message& m, const std::string& scope) { line(std::string(seen(m.visibility)) + "message " + m.name + " {"); ++in; body(m, scope); --in; line("}"); }
    void body(const Message& m, const std::string& scope) {
        const std::string n = Join(scope, m.name); Opts r = opts("MessageOptions", m.opts, n, "message " + n); statements(r); bool set = false; for (auto& x : r.set) set |= x == "message_set_wire_format = true";
        for (auto& e : m.enums) enumeration(e, n);
        // maps and groups declare a nested message where they stand: the others keep their places around those
        std::vector<char> made(m.nested.size()); for (auto* l : { &m.fields, &m.extensions }) for (auto& x : *l) { const int k = ownNested(x, n, m.nested); if (k >= 0) made[(size_t)k] = 1; }
        size_t at = 0; auto upTo = [&](size_t k) { for (; at < k; ++at) if (!made[at]) message(m.nested[at], n); };
        auto before = [&](const Field& x) { const int k = ownNested(x, n, m.nested); if (k >= 0) upTo((size_t)k); };
        while (at < m.nested.size() && !made[at]) upTo(at + 1);
        std::vector<char> done(m.oneofs.size());
        for (auto& x : m.fields) {
            if (x.oneof < 0 || x.optional3) { before(x); field(x, n, m.nested, false); continue; }
            auto& seenOne = done[(size_t)x.oneof]; if (seenOne) continue; seenOne = 1; auto& q = m.oneofs[(size_t)x.oneof];
            for (auto& y : m.fields) if (y.oneof == x.oneof) before(y);
            line("oneof " + q.name + " {"); ++in; statements(opts("OneofOptions", q.opts, n, "oneof " + n + "." + q.name)); for (auto& y : m.fields) if (y.oneof == x.oneof) field(y, n, m.nested, false); --in; line("}"); }
        const int64_t max = set ? 0x7FFFFFFE : 0x1FFFFFFF;
        for (auto& x : m.extRanges) { const std::string b = brackets(opts("ExtensionRangeOptions", x.opts, n, "an extension range of " + n)); line("extensions " + span(x.start, x.end - 1, max) + b + ";"); }
        reserved(m.reserved, m.reservedNames, 1, max);
        for (auto& x : m.extensions) before(x);
        upTo(m.nested.size()); extends(m.extensions, n, m.nested); }
    void service(const Service& s) {
        const std::string n = Join(f.package, s.name); line("service " + s.name + " {"); ++in; statements(opts("ServiceOptions", s.opts, n, "service " + n));
        for (auto& m : s.methods) { Opts r = opts("MethodOptions", m.opts, n, "method " + n + "." + m.name); const std::string t = "rpc " + m.name + "(" + (m.clientStream ? "stream " : "") + ref(Bare(m.in), n) + ") returns (" + (m.serverStream ? "stream " : "") + ref(Bare(m.out), n) + ")";
            if (r.set.empty() && r.lost.empty()) line(t + (m.block ? " {}" : ";")); else { line(t + " {"); ++in; statements(r); --in; line("}"); } }
        --in; line("}"); }
    void file(const std::string& head) {
        o = head; std::string ed; if (f.editions() && !d.enumName(kG + "Edition", f.edition, ed)) notes.push_back("edition number " + std::to_string(f.edition) + " is newer than this program knows");
        if (f.editions()) line(ed.empty() ? "// edition number " + std::to_string(f.edition) + ": its name is not known" : "edition = \"" + ed.substr(8) + "\";"); else line(f.proto3() ? "syntax = \"proto3\";" : "syntax = \"proto2\";");
        if (!f.package.empty()) { line(""); line("package " + f.package + ";"); }
        if (!f.deps.empty() || !f.optionDeps.empty()) line("");
        auto has = [](const std::vector<int>& v, size_t i) { for (int k : v) if ((size_t)k == i) return true; return false; };
        for (size_t i = 0; i < f.deps.size(); ++i) line(std::string("import ") + (has(f.publicDeps, i) ? "public " : has(f.weakDeps, i) ? "weak " : "") + Quote(f.deps[i]) + ";"); for (auto& x : f.optionDeps) line("import option " + Quote(x) + ";");
        Opts r = opts("FileOptions", f.opts, f.package, "the file"); if (!r.set.empty() || !r.lost.empty()) { line(""); statements(r); }
        for (auto& e : f.enums) { line(""); enumeration(e, f.package); }
        std::vector<char> made(f.messages.size()); for (auto& x : f.extensions) { const int k = ownNested(x, f.package, f.messages); if (k >= 0) made[(size_t)k] = 1; }
        for (size_t i = 0; i < f.messages.size(); ++i) if (!made[i]) { line(""); message(f.messages[i], f.package); }
        if (!f.extensions.empty()) { line(""); extends(f.extensions, f.package, f.messages); }
        for (auto& s : f.services) { line(""); service(s); }
        if (f.unknown) notes.push_back(std::to_string(f.unknown) + " field(s) of a newer description format are left out"); }
};

Pool::Pool(const std::vector<const File*>& files) : d(new Impl) { d->builtin(); for (auto* f : files) d->add(f); }
Pool::~Pool() = default;
std::string Pool::source(const File& f, const std::string& head, std::vector<std::string>& notes) const { Writer w{ *d, f, notes }; w.file(head); return std::move(w.o); }
std::vector<std::string> Pool::missing(const File& f) const {
    std::set<std::string> r; if (!d->imports(&f).first) return {};
    auto use = [&](const std::string& t) { if (!t.empty() && !d->types.count(Bare(t))) r.insert(Bare(t)); }; auto fields = [&](const std::vector<Field>& v) { for (auto& x : v) { use(x.typeName); use(x.extendee); } };
    std::function<void(const Message&)> msg = [&](const Message& m) { fields(m.fields); fields(m.extensions); for (auto& x : m.nested) msg(x); };
    for (auto& m : f.messages) msg(m); fields(f.extensions); for (auto& s : f.services) for (auto& m : s.methods) { use(m.in); use(m.out); }
    return { r.begin(), r.end() }; }

} // namespace pbd

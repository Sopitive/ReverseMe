// proto/PbRun.cpp -- `protobuf <module>`: the .proto files a program was built from.
#include "PbDesc.h"
#include "help/Help.h"
#include "sdk/Builtins.h"
#include "winapp/WaJson.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace pbd {

namespace {
namespace fs = std::filesystem;
fs::path U8(const std::string& s) { return fs::path(std::u8string((const char8_t*)s.data(), s.size())); }
bool Load(const std::string& path, std::vector<uint8_t>& b, std::string& err) {
    std::ifstream f(path, std::ios::binary); if (!f) { err = "cannot read " + path; return false; }
    f.seekg(0, std::ios::end); const auto n = (int64_t)f.tellg(); f.seekg(0); if (n < 0) { err = "cannot read " + path; return false; } if (n > (4ll << 30)) { err = path + " is larger than 4 GB"; return false; }
    b.resize((size_t)n); if (n && !f.read((char*)b.data(), n)) { err = "cannot read all of " + path; return false; } return true; }

// A path from the file under a folder of ours, or why not: it must not lead out of the folder, nor mean something else on Windows.
std::string Inside(const std::string& name, std::string& why) {
    if (name.empty() || name[0] == '/' || name.find_first_of("\\:*?\"<>|") != std::string::npos) { why = "it is not a plain relative path"; return ""; }
    std::string o; for (auto& part : wa::Split(name, '/')) {
        if (part.empty() || part == ".") continue; if (part == "..") { why = "it leads out of the folder"; return ""; }
        const std::string stem = wa::Lower(part.substr(0, part.find('.'))); const bool dev = stem == "con" || stem == "prn" || stem == "aux" || stem == "nul" || (stem.size() == 4 && (!stem.compare(0, 3, "com") || !stem.compare(0, 3, "lpt")) && isdigit((unsigned char)stem[3]));
        if (dev || part.back() == '.' || part.back() == ' ' || part.size() > 200) { why = "Windows cannot store it"; return ""; } o += (o.empty() ? "" : "/") + part; }
    if (o.empty()) why = "it is empty"; return o; }

struct Lib { bool present = false, lite = false, full = false; std::string evidence; };
// the same markers `sdk` uses for the library, on the program's own texts
Lib Library(const std::vector<uint8_t>& b) {
    Lib r; sdk::Profile p; for (auto& x : sdk::BuiltinProfiles()) if (x.name == "protobuf") p = x; std::string s;
    for (size_t i = 0; i <= b.size(); ++i) { const uint8_t c = i < b.size() ? b[i] : 0; if (c >= 0x20 && c < 0x7F) { if (s.size() < 4096) s += (char)c; continue; }
        if (s.size() >= 6 && (sdk::Score(p.str, s) >= 0.5 || sdk::Score(p.path, s) >= 0.5)) { if (r.evidence.empty() || s.find("message_lite") != std::string::npos) r.evidence = s.substr(0, 120); r.present = true;
            if (s.find("lite") != std::string::npos || s.find("Lite") != std::string::npos) r.lite = true;
            if (s.find("descriptor.cc") != std::string::npos || s.find("generated_message_reflection") != std::string::npos || s.find("DescriptorPool") != std::string::npos) r.full = true; }
        s.clear(); }
    return r; }
void CountOf(const Message& m, size_t& ms, size_t& es) { ++ms; es += m.enums.size(); for (auto& x : m.nested) if (!x.mapEntry) CountOf(x, ms, es); }
std::string Where(const Place& p) { return p.hasVa ? wa::Hex(p.va) + " (file offset " + wa::Hex(p.off) + ")" : "file offset " + wa::Hex(p.off); }
std::string Printable(std::string s) { if (!IsUtf8((const uint8_t*)s.data(), s.size())) for (char& c : s) if ((unsigned char)c >= 0x80) c = '?'; for (char& c : s) if ((unsigned char)c < 0x20 || c == 0x7F) c = '?'; return s; }
}

int Run(int argc, char** argv, const Resolver& resolve) {
    std::string tok, out, match, dll; bool json = false, list = false, force = false;
    for (int i = 2; i < argc; ++i) { const std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--list") list = true; else if (a == "--force") force = true;
        else if (a == "--out" && i + 1 < argc) out = argv[++i]; else if (a == "--match" && i + 1 < argc) match = argv[++i]; else if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] protobuf: unknown option or missing value: " << a << "\n"; return rmhelp::UsageHint("protobuf"); }
        else if (tok.empty()) tok = a; else { std::cerr << "[ERROR] protobuf: one program at a time\n"; return rmhelp::UsageHint("protobuf"); } }
    if (tok.empty() && dll.empty()) { std::cerr << "usage: reverseme protobuf <module> [--out <folder> [--force]] [--list] [--match TEXT] [--json] [--dll <path>]\n"; return rmhelp::UsageHint("protobuf"); }
    std::string path = dll.empty() ? tok : dll, err; std::error_code ec;
    if (!fs::is_regular_file(fs::path(path), ec) && !(dll.empty() && resolve && resolve(tok, path))) { std::cerr << "[ERROR] protobuf: no file or module " << path << "\n"; return 1; }
    std::vector<uint8_t> b; if (!Load(path, b, err)) { std::cerr << "[ERROR] protobuf: " << err << "\n"; return 1; }
    Found r = Scan(b);

    // the files that read completely, best first when two share a name: that one is what imports of the name mean
    std::vector<const File*> good; for (auto& k : r.blocks) if (k.complete) good.push_back(&k.f); Pool pool(good);
    for (auto& k : r.blocks) if (k.complete) { auto m = pool.missing(k.f); if (!m.empty()) { k.complete = false; k.why = "it uses " + m[0] + ", which none of its imports declares (all of them are in this program)"; } }
    std::vector<size_t> show, hurt; for (size_t i = 0; i < r.blocks.size(); ++i) { auto& k = r.blocks[i]; if (!match.empty() && !wa::IContains(k.f.name + " " + k.f.package, match)) continue; (k.complete ? show : hurt).push_back(i); }
    size_t complete = 0; for (auto& k : r.blocks) complete += k.complete;
    const std::string base = fs::path(path).filename().string(); std::map<size_t, std::string> text, written, problem; std::map<size_t, std::vector<std::string>> notes; std::map<std::string, size_t> names; bool failed = false;
    for (size_t i : show) { auto& k = r.blocks[i]; auto& nt = notes[i];
        std::string src = pool.source(k.f, "// " + k.f.name + ", recovered from " + Printable(base) + " at " + Where(k.at) + "\n", nt);
        if (!*k.sized && k.f.syntax.empty()) nt.push_back("nothing but its own structure says where this description ends, and it names no syntax: proto2 is what that means if it is whole");
        if (k.f.sourceInfo) nt.push_back("it also carries source positions, which are not used here"); text[i] = std::move(src);
        auto first = names.emplace(wa::Lower(k.f.name), i); if (!first.second) nt.push_back("another description of the same name is at " + Where(r.blocks[first.first->second].at) + "; imports of the name mean that one"); }
    if (!out.empty()) for (size_t i : show) { auto& k = r.blocks[i]; std::string why, rel = Inside(k.f.name, why); const bool second = names[wa::Lower(k.f.name)] != i;
        if (rel.empty() || second) { char h[40]; snprintf(h, sizeof h, "_renamed/%llX.proto", (unsigned long long)k.at.off); rel = h; notes[i].push_back("not written under its own path: " + (second ? std::string("that is taken by the other description of this name") : why)); }
        const fs::path to = fs::path(out) / U8(rel); fs::create_directories(to.parent_path(), ec);
        const fs::path root = fs::weakly_canonical(fs::path(out), ec), real = fs::weakly_canonical(to, ec); const auto lead = std::mismatch(root.begin(), root.end(), real.begin(), real.end());   // a link inside the folder may still lead out
        if (ec || (lead.first != root.end() && !lead.first->empty())) { problem[i] = "its path leads out of the folder"; failed = true; continue; }
        if (!force && fs::exists(to, ec)) { std::ifstream f(to, std::ios::binary); std::ostringstream s; s << f.rdbuf(); if (s.str() != text[i]) { problem[i] = rel + " exists with other content (--force replaces it)"; failed = true; continue; } }
        std::ofstream f(to, std::ios::binary | std::ios::trunc); f << text[i]; f.close(); if (!f) { problem[i] = "cannot write " + rel; failed = true; continue; } written[i] = rel; }

    Lib lib; if (!complete) lib = Library(b);
    std::string none; if (!complete) none = !r.blocks.empty() ? "only damaged descriptions were found" : !lib.present ? "no Protocol Buffers description and no sign of the library" :
        lib.lite && !lib.full ? "the Protocol Buffers library is here, but no description. Its texts name only the lite runtime, and lite builds leave the descriptions out" :
        "texts of or about the Protocol Buffers library are here, but no description. Lite builds leave them out; they may also be packed or made at run time";
    const int code = failed ? 1 : complete ? 0 : 3;
    if (json) {
        wa::W w; auto at = [&](const Place& p) { if (p.hasVa) w.kv("va", wa::Hex(p.va)); w.kv("offset", wa::Hex(p.off)); };
        auto head = [&](const Block& k) { at(k.at); w.kv("form", k.form).kv("bytes", k.size).kv("stored_bytes", k.stored).kv("end_confirmed_by", *k.sized ? k.sized : "structure"); };
        w.obj().kv("file", Printable(path)).kv("format", r.map.kind).key("files").arr();
        for (size_t i : show) { auto& k = r.blocks[i]; auto& f = k.f; w.obj().kv("path", f.name); head(k); w.kv("syntax", f.syntax.empty() ? std::string("proto2") : f.syntax); if (f.edition) w.kv("edition", f.edition); w.kv("package", f.package);
            w.key("imports").arr(); for (auto& d : f.deps) w.val(d); w.end(); w.key("messages").arr(); for (auto& m : f.messages) w.val(m.name); w.end(); w.key("enums").arr(); for (auto& m : f.enums) w.val(m.name); w.end(); w.key("services").arr(); for (auto& m : f.services) w.val(m.name); w.end();
            if (!k.copies.empty()) { w.key("copies").arr(); for (auto& c : k.copies) { w.obj(); at(c); w.end(); } w.end(); }
            w.key("notes").arr(); for (auto& n : notes[i]) w.val(Printable(n)); w.end(); if (written.count(i)) w.kv("written", written[i]); if (problem.count(i)) w.kv("error", problem[i]); if (!list) w.kv("proto", text[i]); w.end(); }
        w.end().key("damaged").arr(); for (size_t i : hurt) { auto& k = r.blocks[i]; w.obj().kv("path", Printable(k.f.name)); head(k); w.kv("why", Printable(k.why)).end(); } w.end();
        if (!none.empty()) { w.kv("note", none).key("library").obj().kv("present", lib.present).kv("only_lite_texts", lib.lite && !lib.full).kv("evidence", lib.evidence).end(); }
        w.key("limits").arr(); for (auto& l : r.limits) w.val(l); w.end().end(); std::cout << w.s << "\n"; return code; }

    for (size_t i : show) { auto& k = r.blocks[i]; size_t ms = 0, es = k.f.enums.size(); for (auto& m : k.f.messages) CountOf(m, ms, es);
        if (!list && out.empty()) std::cout << "// ==== " << k.f.name << "\n" << text[i];
        else { std::cout << k.f.name << "\n    " << Where(k.at) << ", " << k.size << " bytes, " << k.form << ": " << ms << " message(s), " << es << " enum(s), " << k.f.services.size() << " service(s)\n"; }
        for (auto& c : k.copies) std::cout << (list || !out.empty() ? "    " : "// ") << "again at " << Where(c) << "\n"; for (auto& n : notes[i]) std::cout << (list || !out.empty() ? "    " : "// ") << "note: " << Printable(n) << "\n"; if (problem.count(i)) std::cout << "    NOT WRITTEN: " << problem[i] << "\n";
        if (!list && out.empty()) std::cout << "\n"; }
    for (size_t i : hurt) { auto& k = r.blocks[i]; std::cout << "// DAMAGED " << Printable(k.f.name) << " at " << Where(k.at) << ", " << k.form << ": " << Printable(k.why) << "\n"; }
    for (auto& l : r.limits) std::cout << "// limit: " << l << "\n";
    std::cout << "// " << show.size() << " .proto file(s)" << (out.empty() ? "" : ", " + std::to_string(written.size()) + " written to " + out) << (hurt.empty() ? "" : ", " + std::to_string(hurt.size()) + " damaged and not printed") << "\n";
    if (!none.empty()) { std::cout << "// " << none << ".\n"; if (lib.present) std::cout << "// seen: \"" << lib.evidence << "\"\n"; }
    return code; }

} // namespace pbd

// tests/delphi.cpp -- the `delphi` reader without the rest of the engine, for tests/delphi.sh: the same arguments and output, and
// `--doc`, which writes what `--apply` would import as a file `import --from file` takes.
#include "delphi/Delphi.h"
#include "import/Doc.h"
#include <cstdio>
#include <iostream>

static std::string J(const std::string& s) { std::string o = "\""; for (char c : s) { if (c == '"' || c == '\\') o += '\\'; if ((unsigned char)c >= 0x20) o += c; } return o + "\""; }

int main(int argc, char** argv) {
    std::vector<std::string> a(argv + 1, argv + argc); bool doc = false; for (size_t i = 0; i < a.size(); ++i) if (a[i] == "--doc") { doc = true; a.erase(a.begin() + i--); } if (!a.empty() && a[0] == "delphi") a.erase(a.begin());
    delphi::Options o; std::string err; if (!delphi::ParseArgs(a, o, err)) { std::cerr << "[ERROR] delphi: " << err << "\n"; return 1; }
    delphi::Program p; if (!p.load(o.file, err)) { std::cerr << "[ERROR] delphi: " << err << "\n"; return 2; }
    if (!doc) { std::cout << delphi::Report(p, o.file, o.file, o); return 0; }
    rmimport::Doc d; delphi::ToDoc(p, d); auto& out = std::cout; const char* sep = "";
    out << "{\"format\":\"rm-import-v1\",\"tool\":" << J(d.tool) << ",\"names\":["; for (auto& n : d.names) { out << sep << "{\"rva\":" << n.rva << ",\"name\":" << J(n.name) << ",\"kind\":" << J(n.kind) << ",\"user\":true}"; sep = ","; }
    out << "],\"functions\":["; sep = ""; for (auto& f : d.funcs) { out << sep << "{\"start\":" << f.start << ",\"name\":" << J(f.name) << ",\"user_name\":true"; sep = ",";
        if (f.hasProto) { out << ",\"prototype\":" << J(f.prototype) << ",\"user_proto\":true,\"usercall\":" << (f.usercall ? "true" : "false") << ",\"ret\":" << J(f.ret) << ",\"params\":["; const char* s2 = ""; for (auto& x : f.params) { out << s2 << "{\"name\":" << J(x.name) << ",\"type\":" << J(x.type); if (!x.loc.kind.empty()) out << ",\"location\":{\"kind\":" << J(x.loc.kind) << ",\"reg\":" << J(x.loc.reg) << "}"; out << "}"; s2 = ","; } out << "]"; } out << "}"; }
    out << "],\"comments\":["; sep = ""; for (auto& c : d.comments) { out << sep << "{\"rva\":" << c.rva << ",\"function\":" << c.fn << ",\"kind\":" << J(c.kind) << ",\"text\":" << J(c.text) << "}"; sep = ","; }
    out << "],\"types\":{\"structs\":["; sep = ""; for (auto& s : d.structs) { out << sep << "{\"name\":" << J(s.name) << ",\"size\":" << s.size << ",\"members\":["; sep = ","; const char* s2 = ""; for (auto& m : s.members) { out << s2 << "{\"name\":" << J(m.name) << ",\"type\":" << J(m.type) << ",\"offset\":" << m.off << ",\"size\":" << m.size; if (!m.dims.empty()) out << ",\"dims\":[" << m.dims[0] << "]"; out << "}"; s2 = ","; } out << "]}"; }
    out << "]}}\n"; return 0;
}

// dwarf/SymFetch.cpp -- `symstore fetch <file>`: the PDB of a Windows program from Microsoft's symbol server, or the debug file of an ELF
// program from a debuginfod server, into the local symbol store. Without --yes it prints what would be asked and sends nothing. No
// other command calls this. What comes back is stored only when its identifier is the program's.
#include "dwarf/SymFetch.h"
#include "dwarf/DwFile.h"
#include "SymStore.h"
#include "sdk/RefBuildIo.h"
#include <iostream>
#include <sstream>
namespace fs = std::filesystem;

namespace rmdwarf {
namespace {
constexpr const char* kMs = "https://msdl.microsoft.com/download/symbols";
constexpr const char* kMsTerms = "https://learn.microsoft.com/en-us/legal/windows-sdk/microsoft-symbol-server-license-terms";
constexpr uint64_t kMaxBytes = 2ull << 30;

std::string UrlPart(const std::string& s) {
    std::string o; char b[4];
    for (unsigned char c : s) if (isalnum(c) || strchr("-._~", c)) o += (char)c; else { snprintf(b, sizeof b, "%%%02X", c); o += b; }
    return o;
}
bool GoodServer(const std::string& s) {
    const size_t h = s.compare(0, 8, "https://") == 0 ? 8 : s.compare(0, 7, "http://") == 0 ? 7 : 0;
    if (!h || s.size() == h || s[h] == '/' || s.size() > 500) return false;
    for (unsigned char c : s) if (c <= 0x20 || c >= 0x7F || strchr("@?#\"'\\<>", c)) return false;
    return true;
}
void Split(const std::string& s, std::vector<std::string>& out) { std::istringstream in(s); for (std::string w; in >> w;) out.push_back(w); }
std::vector<std::string> DebuginfodServers(std::string& from) {
    std::vector<std::string> v;
    if (const char* e = getenv("DEBUGINFOD_URLS"); e && *e) { Split(e, v); from = "DEBUGINFOD_URLS"; }
#ifdef __linux__
    if (v.empty()) { std::error_code ec; std::vector<fs::path> f; for (auto& e : fs::directory_iterator("/etc/debuginfod", ec)) if (e.path().extension() == ".urls") f.push_back(e.path());
        std::sort(f.begin(), f.end()); for (auto& p : f) { std::ifstream in(p); std::string w; while (in >> w) v.push_back(w); } from = "/etc/debuginfod"; }
#endif
    if (v.empty()) { v.push_back("https://debuginfod.elfutils.org"); from = "the public default"; }
    return v;
}
std::string HostOf(const std::string& u) { const size_t h = u.find("://") + 3; return u.substr(h, u.find('/', h) - h); }
}  // namespace

int RunSymFetch(int argc, char** argv) {
    std::string path; std::vector<std::string> servers; bool yes = false;
    for (int i = 3; i < argc; ++i) { const std::string a = argv[i];
        if (a == "--yes") yes = true;
        else if (a == "--server" && i + 1 < argc) servers.push_back(argv[++i]);
        else if (path.empty() && a[0] != '-') path = a;
        else { std::cerr << "[ERROR] symstore fetch: unexpected '" << a << "'\n"; path.clear(); break; } }
    if (path.empty()) { std::cerr << "usage: reverseme symstore fetch <program> [--server URL]... [--yes]\n       without --yes it prints what would be asked and sends nothing\n"; return 1; }

    auto prog = std::make_shared<DwFile>(); std::string err;
    if (!prog->open(path, err)) { std::cerr << "[ERROR] " << path << ": " << err << "\n"; return 2; }
    const bool pe = prog->kind == DwFile::Pe; symstore::Rsds rsds; std::string rel, tail, told, from;
    if (prog->kind == DwFile::MachO) { std::cerr << "[ERROR] there is no public server for Mach-O debug files; a dSYM bundle beside the program is used when there is one\n"; return 3; }
    if (pe) {
        rsds = symstore::ParseFile(path).rsds; const std::string n = symstore::BaseOf(rsds.pdbPath);
        if (!rsds.ok || rsds.pdbPath.empty()) { std::cerr << "[ERROR] " << path << " names no PDB (no CodeView debug record), so there is nothing to ask for\n"; return 3; }
        if (!safepath::IsPlainName(n)) { std::cerr << "[ERROR] the PDB name inside " << path << " is not a plain file name; nothing is asked\n"; return 3; }
        if (const std::string have = symstore::FindPdb(rsds); !have.empty()) { printf("already stored: %s\nNothing was sent.\n", have.c_str()); return 0; }
        const std::string key = symstore::PdbKey(rsds); rel = n + "/" + key + "/" + n; tail = UrlPart(n) + "/" + key + "/" + UrlPart(n);
        told = "the PDB's file name (" + n + ") and its identifier (" + key + "), both read from the program";
        if (servers.empty()) { servers.push_back(kMs); from = "Microsoft's public symbol server"; }
    } else {
        if (prog->id.empty()) { std::cerr << "[ERROR] " << path << " has no build-id, so no server can be asked for its debug file\n"; return 3; }
        if (const Found f = FindDebug(prog); f.file) { printf("already here: %s (%s)\nNothing was sent.\n", f.file->path.c_str(), f.how.c_str()); return 0; }
        rel = StoreKeyElf(prog->id); tail = "buildid/" + prog->id + "/debuginfo"; told = "the program's build-id (" + prog->id + "); not its name";
        if (servers.empty()) servers = DebuginfodServers(from);
    }
    if (from.empty()) from = "--server";
    std::vector<std::string> urls;
    for (std::string s : servers) { while (!s.empty() && s.back() == '/') s.pop_back();
        if (!GoodServer(s)) { std::cerr << "[ERROR] not a usable server address (http:// or https://, no user name or query): " << s << "\n"; return 1; }
        const std::string u = s + "/" + tail; if (std::find(urls.begin(), urls.end(), u) == urls.end()) urls.push_back(u); }

    const std::string dest = symstore::Roots().front() + "/" + rel; const bool ms = pe && HostOf(urls[0]) == "msdl.microsoft.com";
    printf("%s\n", yes ? "asking" : "would ask");
    for (auto& u : urls) printf("  GET %s\n", u.c_str());
    printf("  servers from %s%s\n", from.c_str(), urls.size() > 1 ? "; the next one is asked only when the one before has no usable file" : "");
    printf("what this tells each server asked\n  %s\n  your internet address and the time, like any web request; whoever runs it can see that someone there has this exact program\n"
           "  the client name source-fetch/1.0; no user name, path or other file\n  a server may send the request on to another host, which then sees the same\n", told.c_str());
    if (pe) printf("  a PDB name can itself be telling: think twice when the program is not public\n");
    if (ms) printf("licence\n  using this server means accepting Microsoft's terms: %s\n  they allow copies only to debug and test your own software as used with Microsoft software, and forbid passing the files on; read them yourself\n", kMsTerms);
    printf("stored as\n  %s\n  only if its identifier is the program's\n", dest.c_str());
    if (!yes) { printf("Nothing was sent. Add --yes to ask.\n"); return 0; }
    fflush(stdout);

    const std::string tmp = dest + ".new"; std::error_code ec; const fs::path dir = fs::path(dest).parent_path(); int rc = 4;
    for (auto& u : urls) {
        refbuild::GetOpts g; g.agent = "source-fetch/1.0"; g.maxBytes = kMaxBytes; g.keepTls = true;
        if (!refbuild::Download(u, tmp, err, g)) { printf("%s: %s%s\n", HostOf(u).c_str(), err.c_str(), err == "HTTP Error 404" ? " (it does not have this file)" : ""); continue; }
        std::string why; bool ok = false;
        if (pe) { ok = symstore::PdbGuidIs(tmp, rsds.guid); why = ok ? "the PDB's GUID is the program's (the age is not compared)" : "it is not a PDB with the program's GUID"; }
        else { DwFile d; if (!d.open(tmp, why)) why = "it is not a readable ELF file (" + why + ")"; else if (SameBuild(*prog, d, why) == 1 && d.id == prog->id) { ok = d.hasDwarf(); if (!ok) why = "it has the right build-id but no DWARF debug data"; } }
        const uint64_t n = fs::file_size(tmp, ec);
        if (!ok) { fs::remove(tmp, ec); printf("%s: sent %llu bytes, NOT stored: %s\n", HostOf(u).c_str(), (unsigned long long)n, why.c_str()); rc = 5; continue; }
        (fs::rename)(tmp, dest, ec); if (ec) { std::cerr << "[ERROR] cannot write " << dest << ": " << ec.message() << "\n"; fs::remove(tmp, ec); return 2; }
        printf("%s: stored %llu bytes; %s\n  the identifier shows which build it is for, not who made the file\n  use it: reverseme %s\n", HostOf(u).c_str(), (unsigned long long)n, why.c_str(),
               pe ? ("import <module> --from pdb " + dest).c_str() : "import <module> --from dwarf");
        return 0;
    }
    fs::remove(tmp + ".part", ec); fs::remove(dir, ec); fs::remove(dir.parent_path(), ec);      // (only when empty)
    return rc;
}
}  // namespace rmdwarf

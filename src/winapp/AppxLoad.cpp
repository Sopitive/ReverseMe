// winapp/AppxLoad.cpp -- LoadAppxPackage: zip / folder / bare XML / container, by path.
#include "winapp/AppxRead.h"
#include "winapp/AppxZip.h"
#include "winapp/WaPath.h"
#include <filesystem>
#include <fstream>
namespace fs = std::filesystem;

namespace wa {

static bool XmlDoc(const std::string& bytes, const std::string& what, XNode& r, std::string& err) {
    std::string e; if (ParseXml(bytes, r, e)) return true; err = what + ": malformed XML: " + e; return false;
}

// One document's root decides what it is.
static bool Dispatch(const XNode& r, AppxPackage& p, const std::string& what, std::string& err) {
    if (r.name == "Game") return FillGameConfig(r, p, err);
    if (r.name == "BlockMap") { FillBlockMap(r, p); p.sourceKind = "blockmap"; return true; }
    if (!FillManifest(r, p, err)) { err = what + ": " + err; return false; }
    return true;
}

static bool LoadZip(const std::string& path, AppxPackage& p, std::string& err) {
    Zip z; if (!z.open(path, err)) { err = path + ": " + err; return false; }
    for (auto& e : z.entries) if (p.files.size() < 20000) p.files.push_back(e.name);
    const ZipEntry* m = z.find("AppxManifest.xml"); bool bundle = false;
    if (!m) { m = z.find("AppxMetadata/AppxBundleManifest.xml"); bundle = m != nullptr; }
    if (!m) { err = path + ": no AppxManifest.xml or AppxBundleManifest.xml in the archive"; return false; }
    std::vector<uint8_t> d; if (!z.read(*m, d, err)) { err = path + ": " + err; return false; }
    XNode r; p.manifestBytes = d.size();
    if (!XmlDoc(std::string(d.begin(), d.end()), m->name, r, err) || !FillManifest(r, p, err)) { err = path + ": " + err; return false; }
    std::string ext = Lower(fs::path(path).extension().string());
    p.sourceKind = bundle || ext == ".msixbundle" || ext == ".appxbundle" ? "bundle" : ext == ".appx" ? "appx" : "msix";
    if (const ZipEntry* b = z.find("AppxBlockMap.xml")) {
        p.blockMapBytes = (size_t)b->usize; std::vector<uint8_t> bd; std::string e2; XNode br;
        if (z.read(*b, bd, e2) && ParseXml(std::string(bd.begin(), bd.end()), br, e2)) FillBlockMap(br, p); else p.hasBlockMap = true;
    }
    if (const ZipEntry* s = z.find("AppxSignature.p7x")) {
        p.hasSignature = true; p.signatureBytes = (size_t)s->usize; std::vector<uint8_t> sd; std::string e2;
        if (z.read(*s, sd, e2, 1u << 24) && sd.size() >= 4) p.signatureMagic.assign((const char*)sd.data(), 4);
    }
    p.hasContentTypes = z.find("[Content_Types].xml") != nullptr;
    return true;
}

static bool LoadDir(const std::string& dir, AppxPackage& p, std::string& err) {
    p.packageDir = dir; std::string mf = ResolveCI(dir + "/AppxManifest.xml"), content;
    if (mf.empty()) {
        std::string gc = ResolveCI(dir + "/MicrosoftGame.config");
        if (gc.empty()) { err = dir + ": no AppxManifest.xml (or MicrosoftGame.config) in this folder"; return false; }
        mf = gc;
    }
    if (!ReadFile(mf, content, err)) return false;
    XNode r; p.manifestBytes = content.size();
    if (!XmlDoc(content, fs::path(mf).filename().string(), r, err) || !Dispatch(r, p, mf, err)) return false;
    if (p.sourceKind != "game-config") p.sourceKind = "folder";
    std::string bm = ResolveCI(dir + "/AppxBlockMap.xml");
    if (!bm.empty() && ReadFile(bm, content, err)) { p.blockMapBytes = content.size(); XNode b; std::string e2; if (ParseXml(content, b, e2)) FillBlockMap(b, p); else p.hasBlockMap = true; }
    std::string sg = ResolveCI(dir + "/AppxSignature.p7x"); std::error_code ec;
    if (!sg.empty()) { p.hasSignature = true; p.signatureBytes = (size_t)fs::file_size(sg, ec); std::string h; std::string e2;
        if (ReadFile(sg, h, e2, 1u << 24) && h.size() >= 4) p.signatureMagic = h.substr(0, 4); }
    p.hasContentTypes = !ResolveCI(dir + "/[Content_Types].xml").empty();
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), e; !ec && it != e && p.files.size() < 20000; it.increment(ec))
        p.files.push_back(fs::relative(it->path(), dir, ec).generic_string());
    return true;
}

bool LoadAppxPackage(const std::string& path0, AppxPackage& p, std::string& err) {
    p = AppxPackage(); p.source = path0; std::string path = ResolveCI(path0);
    if (path.empty()) { err = "no such file or directory: " + path0; return false; }
    std::error_code ec; if (fs::is_directory(path, ec)) return LoadDir(path, p, err);
    std::string head, e2; { std::ifstream f(path, std::ios::binary); char b[16] = {}; f.read(b, 16); head.assign(b, (size_t)f.gcount()); }
    if (head.size() >= 4 && head.compare(0, 2, "PK") == 0) return LoadZip(path, p, err);
    bool xmlish = head.find('<') != std::string::npos || (head.size() >= 2 && ((uint8_t)head[0] == 0xFF || (uint8_t)head[0] == 0xFE));
    std::string ext = Lower(fs::path(path).extension().string());
    if (xmlish && ext != ".xvc" && ext != ".msixvc" && ext != ".xvd") {
        std::string c; if (!ReadFile(path, c, err)) return false; XNode r; p.manifestBytes = c.size();
        if (!XmlDoc(c, fs::path(path).filename().string(), r, err)) return false;
        bool ok = Dispatch(r, p, path, err); if (ok && p.sourceKind.empty()) p.sourceKind = "manifest"; return ok;
    }
    return ReadXvcHeader(path, p, err);
}

} // namespace wa

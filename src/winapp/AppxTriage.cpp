// winapp/AppxTriage.cpp -- `appx --triage`: is each EXE / DLL of a package a plain PE, an encrypted file, a placeholder
// that was never downloaded, or a packed / DRM-wrapped image? Reads headers and samples; never decrypts or unpacks.
#include "winapp/AppxTriage.h"
#include "winapp/PeLite.h"
#include <cmath>
#include <filesystem>
#include <fstream>
namespace fs = std::filesystem;

namespace wa {

static double Entropy(const uint8_t* p, size_t n) {
    if (!n) return 0;
    size_t c[256] = {};
    for (size_t i = 0; i < n; ++i) ++c[p[i]];
    double e = 0;
    for (size_t k : c) if (k) { double q = (double)k / n; e -= q * std::log2(q); }
    return e;
}
static bool AllZero(const std::vector<uint8_t>& b) { for (uint8_t x : b) if (x) return false; return true; }

// Section names packers and DRM wrappers leave (the tool, not a verdict on the code inside).
static std::string PackerOf(const PeInfo& pe) {
    for (auto& s : pe.sections) {
        std::string n = s.name;
        if (n == ".vmp0" || n == ".vmp1" || n == ".vmp2") return "VMProtect";
        if (n == ".themida" || n == ".winlice") return "Themida/WinLicense";
        if (n == ".bind") return "SteamStub DRM";
        if (n == "UPX0" || n == "UPX1") return "UPX";
        if (n == ".enigma1" || n == ".enigma2") return "Enigma";
        if (n == ".arch" || n == ".xpdata") return "Arxan-style";
        if (n == ".denuvo" || n == ".dnv") return "Denuvo";
    }
    return "";
}

TriageRow TriageFile(const std::string& path) {
    TriageRow r; r.path = path;
    std::error_code ec; r.size = fs::file_size(path, ec);
    if (ec) { r.status = "unreadable"; r.detail = ec.message(); return r; }
    if (r.size == 0) { r.status = "placeholder"; r.detail = "empty file"; return r; }
    std::ifstream f(path, std::ios::binary);
    if (!f) { r.status = "unreadable"; r.detail = "cannot open"; return r; }
    std::vector<uint8_t> head((size_t)std::min<uint64_t>(r.size, 65536));
    f.read((char*)head.data(), (std::streamsize)head.size()); head.resize((size_t)f.gcount());
    if (AllZero(head)) { r.status = "placeholder"; r.detail = "zero-filled (not downloaded / not hydrated, or a sparse file)"; return r; }
    double he = Entropy(head.data(), head.size());
    if (head.size() < 2 || head[0] != 'M' || head[1] != 'Z') {
        if (he > 7.2) { r.status = "encrypted"; r.detail = Fmt("no MZ header; the first %zu bytes have %.2f bits/byte (random-looking)", head.size(), he); }
        else { r.status = "not-pe"; r.detail = Fmt("no MZ header (%.2f bits/byte)", he); }
        return r;
    }
    PeInfo pe;
    if (!ReadPe(path, pe) || !pe.ok) {
        r.status = he > 7.2 ? "encrypted" : "damaged";
        r.detail = "MZ but no readable PE header" + (pe.err.empty() ? std::string() : ": " + pe.err) + Fmt(" (%.2f bits/byte)", he);
        return r;
    }
    r.packer = PackerOf(pe);
    // the first executable section with file data: its entropy says code (about 5.5..6.8) or ciphertext (about 8)
    const PeSection* code = nullptr;
    for (auto& s : pe.sections) if ((s.chars & 0x20000000u) && s.rawsize) { code = &s; break; }
    if (!code) { r.status = "plain"; r.detail = pe.dotnet ? ".NET image, no native code section" : "no executable section with file data"; return r; }
    uint64_t want = std::min<uint64_t>(code->rawsize, 256 * 1024);
    if (code->rawptr + want > r.size) { r.status = "damaged"; r.detail = Fmt("%s runs past the end of the file (truncated download?)", code->name); return r; }
    std::vector<uint8_t> b((size_t)want);
    f.clear(); f.seekg((std::streamoff)code->rawptr); f.read((char*)b.data(), (std::streamsize)b.size()); b.resize((size_t)f.gcount());
    if (AllZero(b)) { r.status = "placeholder"; r.detail = Fmt("headers present, %s zero-filled (not hydrated)", code->name); return r; }
    double ce = Entropy(b.data(), b.size());
    r.codeEntropy = ce;
    if (ce > 7.5) {
        if (!r.packer.empty()) { r.status = "packed"; r.detail = Fmt("%s: %s %.2f bits/byte", r.packer.c_str(), code->name, ce); }
        else { r.status = "encrypted"; r.detail = Fmt("valid PE headers, %s is ciphertext-like (%.2f bits/byte)", code->name, ce); }
        return r;
    }
    r.status = "plain";
    r.detail = Fmt("%s %.2f bits/byte", code->name, ce);
    if (!r.packer.empty()) r.detail += "; " + r.packer + " sections present";
    return r;
}

std::vector<TriageRow> TriageDir(const std::string& dir, size_t cap) {
    std::vector<TriageRow> out; std::error_code ec;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), e; !ec && it != e && out.size() < cap; it.increment(ec)) {
        std::error_code e2;
        if (!it->is_regular_file(e2)) continue;
        std::string ext = Lower(it->path().extension().string());
        if (ext != ".exe" && ext != ".dll" && ext != ".sys" && ext != ".winmd") continue;
        TriageRow r = TriageFile(it->path().string());
        r.rel = fs::relative(it->path(), dir, e2).generic_string();
        out.push_back(r);
    }
    std::sort(out.begin(), out.end(), [](const TriageRow& a, const TriageRow& b) { return a.rel < b.rel; });
    return out;
}

} // namespace wa

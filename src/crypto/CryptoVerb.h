#pragma once
// crypto/CryptoVerb.h -- `crypto`: find cryptographic and hashing constants in a binary (findcrypt / signsrch / capa's
// constant rules) and the functions that use them.
//
//   reverseme crypto <module> [--json] [--tag] [--all]
//
// One pass over the file matches about 60 signatures, each in both byte orders: tables (AES S-boxes and T-tables, DES,
// CRC, Blowfish, SHA-2/SHA-3 round constants, zlib), initial values (MD5/SHA-1/SHA-2), strings (ChaCha "expand 32-byte
// k", Base64 alphabets) and DER prefixes (RSA DigestInfo, curve parameters). "Scatter" signatures are values compiled
// into instructions as immediates (an unrolled MD5 has no table); they count only when enough of the set sits close
// together in code. A table in data is then followed back to the functions whose RIP-relative operands point into it.
// --tag writes `crypto` and `crypto:<algorithm>` tags on those functions (evidence = the constant and its address).
//
// Included INTO Cli.cpp after PatchVerb.h (uses cmtverb::Resolve, annot::, rmnames::, pefile::, capstone).
#include <unordered_map>

namespace cryptoverb {

enum class K { Bytes, Dw, Qw, Str, Scatter };
struct Sig { const char* algo; const char* what; K kind; std::vector<uint64_t> v; const char* s = nullptr; int need = 0; bool weak = false; };

inline const std::vector<Sig>& Sigs() {
    static const std::vector<Sig> S = {
        { "AES", "S-box (forward)", K::Bytes, { 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0 } },
        { "AES", "S-box (inverse)", K::Bytes, { 0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87 } },
        { "AES", "T-table Te0", K::Dw, { 0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d } },
        { "AES", "T-table Te (rotated)", K::Dw, { 0xa5c66363, 0x84f87c7c, 0x99ee7777, 0x8df67b7b } },
        { "AES", "T-table Td0", K::Dw, { 0x51f4a750, 0x7e416553, 0x1a17a4c3, 0x3a275e96 } },
        { "AES", "T-table Td (rotated)", K::Dw, { 0x5051f4a7, 0x537e4165, 0xc31a17a4, 0x963a275e } },
        { "AES", "round constants (Rcon)", K::Bytes, { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 }, nullptr, 0, true },
        { "DES", "S-box S1", K::Bytes, { 14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1 } },
        { "DES", "SP-box", K::Dw, { 0x01010400, 0x00000000, 0x00010000, 0x01010404 } },
        { "DES", "initial permutation table", K::Bytes, { 58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4 } },
        { "MD5 / SHA-1", "initial hash values", K::Dw, { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 } },
        { "SHA-1", "initial hash values (H4)", K::Dw, { 0x10325476, 0xc3d2e1f0 } },
        { "MD5", "sine table T[]", K::Dw, { 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee } },
        { "MD5", "round constants in code", K::Scatter, { 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501 }, nullptr, 4 },
        { "MD5 / SHA-1", "initial values in code", K::Scatter, { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 }, nullptr, 3 },
        { "SHA-1 / RIPEMD", "round constants in code", K::Scatter, { 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 }, nullptr, 3 },
        { "RIPEMD-160", "round constants in code", K::Scatter, { 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0xa953fd4e }, nullptr, 3 },
        { "SHA-256", "round constants K", K::Dw, { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5 } },
        { "SHA-256", "initial hash values", K::Dw, { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a } },
        { "SHA-256", "initial values in code", K::Scatter, { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c }, nullptr, 4 },
        { "SHA-224", "initial hash values", K::Dw, { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939 } },
        { "SHA-512", "round constants K", K::Qw, { 0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full } },
        { "SHA-512 / BLAKE2b", "initial hash values", K::Qw, { 0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull } },
        { "SHA-384", "initial hash values", K::Qw, { 0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull } },
        { "SHA-3 / Keccak", "round constants", K::Qw, { 0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull } },
        { "CRC-32", "table (reflected, zlib / PKZIP)", K::Dw, { 0x00000000, 0x77073096, 0xee0e612c, 0x990951ba } },
        { "CRC-32", "polynomial in code (reflected)", K::Scatter, { 0xedb88320 }, nullptr, 1, true },
        { "CRC-32C", "table (Castagnoli)", K::Dw, { 0x00000000, 0xf26b8303, 0xe13b70f7, 0x1350f3f4 } },
        { "CRC-32", "table (MSB-first, bzip2 / MPEG-2)", K::Dw, { 0x00000000, 0x04c11db7, 0x09823b6e, 0x0d4326d9 } },
        { "CRC-16", "table (CCITT)", K::Bytes, { 0x00,0x00,0x21,0x10,0x42,0x20,0x63,0x30,0x84,0x40,0xa5,0x50 } },
        { "CRC-16", "table (IBM / ARC)", K::Bytes, { 0x00,0x00,0xc1,0xc0,0x81,0xc1,0x40,0x01,0x01,0xc3,0xc0,0x03 } },
        { "CRC-64", "table (ECMA-182)", K::Qw, { 0x0000000000000000ull, 0x42f0e1eba9ea3693ull, 0x85e1c3d753d46d26ull } },
        { "Blowfish", "P-array (pi digits)", K::Dw, { 0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344 } },
        { "Blowfish", "S-box 0", K::Dw, { 0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7 } },
        { "Twofish", "q0 permutation", K::Bytes, { 0xa9,0x67,0xb3,0xe8,0x04,0xfd,0xa3,0x76,0x9a,0x92,0x80,0x78 } },
        { "Camellia", "sigma constants", K::Qw, { 0xa09e667f3bcc908bull, 0xb67ae8584caa73b2ull } },
        { "SM4", "S-box", K::Bytes, { 0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2 } },
        { "GOST 28147-89", "S-box (CryptoPro)", K::Bytes, { 0x4,0xa,0x9,0x2,0xd,0x8,0x0,0xe,0x6,0xb,0x1,0xc,0x7,0xf,0x5,0x3 } },
        { "ChaCha20 / Salsa20", "\"expand 32-byte k\"", K::Str, {}, "expand 32-byte k" },
        { "ChaCha20 / Salsa20", "\"expand 16-byte k\"", K::Str, {}, "expand 16-byte k" },
        { "ChaCha20 / Salsa20", "constants in code", K::Scatter, { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }, nullptr, 3 },
        { "TEA / XTEA", "decryption start sum 0xC6EF3720", K::Scatter, { 0xc6ef3720 }, nullptr, 1 },
        { "RC5 / RC6", "key-schedule constant P32", K::Scatter, { 0xb7e15163 }, nullptr, 1 },
        { "SipHash", "initialisation constants", K::Qw, { 0x736f6d6570736575ull, 0x646f72616e646f6dull } },
        { "SipHash", "constants in code", K::Scatter, { 0x70736575, 0x736f6d65, 0x6e646f6d, 0x646f7261 }, nullptr, 3 },
        { "Poly1305", "clamp mask", K::Qw, { 0x0ffffffc0fffffffull, 0x0ffffffc0ffffffcull } },
        { "RSA", "PKCS#1 DigestInfo prefix (SHA-256)", K::Bytes, { 0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 } },
        { "RSA", "PKCS#1 DigestInfo prefix (SHA-1)", K::Bytes, { 0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14 } },
        { "RSA", "rsaEncryption OID (also in every embedded certificate)", K::Bytes, { 0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01 }, nullptr, 0, true },
        { "RSA", "PEM key header", K::Str, {}, "-----BEGIN RSA " },
        { "X.509 / PEM", "PEM header", K::Str, {}, "-----BEGIN " , 0, true },
        { "ECC P-256", "field prime p", K::Bytes, { 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff } },
        { "ECC P-256", "generator x", K::Bytes, { 0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2 } },
        { "ECC secp256k1", "generator x", K::Bytes, { 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07 } },
        { "ECC Curve25519", "a24 = 121665 in code", K::Scatter, { 121665 }, nullptr, 1, true },
        { "Base64", "alphabet", K::Str, {}, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" },
        { "Base64url", "alphabet", K::Str, {}, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" },
        { "zlib / deflate", "length base table", K::Bytes, { 3,0,4,0,5,0,6,0,7,0,8,0,9,0,10,0,11,0,13,0,15,0,17,0 } },
        { "zlib / deflate", "version string", K::Str, {}, " inflate 1." },
        { "FNV-1a (32-bit)", "offset basis + prime in code (also MSVC std::hash)", K::Scatter, { 0x811c9dc5, 0x01000193 }, nullptr, 2, true },
        { "FNV-1a (64-bit)", "offset basis", K::Qw, { 0xcbf29ce484222325ull }, nullptr, 0, true },
        { "MurmurHash3", "constants in code", K::Scatter, { 0xcc9e2d51, 0x1b873593 }, nullptr, 2 },
        { "xxHash32", "primes in code", K::Scatter, { 0x9e3779b1, 0x85ebca77, 0xc2b2ae3d }, nullptr, 3 },
        { "xxHash64", "primes", K::Qw, { 0x9e3779b185ebca87ull }, nullptr, 0, true },
    };
    return S;
}

struct Hit { const Sig* sig; uint32_t off; uint32_t rva; uint32_t len; std::string section; bool exec; bool be; };

// patterns: each Dw/Qw signature in both byte orders; scatter values as single LE dwords
struct Pat { const Sig* sig; std::vector<uint8_t> b; bool be; };
inline std::vector<Pat> Patterns() {
    std::vector<Pat> P;
    for (auto& s : Sigs()) {
        if (s.kind == K::Bytes) { Pat p{ &s, {}, false }; for (auto x : s.v) p.b.push_back((uint8_t)x); P.push_back(p); }
        else if (s.kind == K::Str) { Pat p{ &s, std::vector<uint8_t>(s.s, s.s + strlen(s.s)), false }; P.push_back(p); }
        else if (s.kind == K::Dw || s.kind == K::Qw) {
            int w = s.kind == K::Dw ? 4 : 8;
            for (int be = 0; be < 2; ++be) { Pat p{ &s, {}, be == 1 };
                for (auto x : s.v) for (int i = 0; i < w; ++i) p.b.push_back((uint8_t)(x >> (8 * (be ? w - 1 - i : i))));
                P.push_back(p); }
        }
    }
    return P;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false, tag = false, all = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--tag") tag = true; else if (a == "--all") all = true;
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] crypto: unknown option " << a << "\n"; return rmhelp::UsageHint("crypto"); }
        else pos.push_back(a); }
    if (pos.size() != 1) { std::cerr << "usage: reverseme crypto <module> [--json] [--tag] [--all]\n"; return rmhelp::UsageHint("crypto"); }
    std::string modName, path, sha; uint64_t base = 0;
    if (dll.empty() && pos[0].find_first_of("/\\") != std::string::npos && std::filesystem::is_regular_file(pos[0])) {
        // a path is used as given and not recorded (like `triage`); --tag still keys the store by the file's SHA-256
        modName = std::filesystem::path(pos[0]).filename().string(); path = WidenUtf8(pos[0]);
        if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] not a PE file: " << pos[0] << "\n"; return 3; }
        sha = annot::Sha256File(pos[0]);
    } else if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    pefile::Pe pe; std::string err;
    if (!pefile::Load(WideToUtf8(path), pe, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    const auto& d = pe.d;
    auto secOfOff = [&](uint32_t off, uint32_t& rva, std::string& name, bool& exec) -> bool {
        for (auto& s : pe.secs) if (s.rawsize && off >= s.raw && off < s.raw + s.rawsize) {
            rva = s.va + (off - s.raw); name = std::string(s.name, strnlen(s.name, 8)); exec = (s.ch & 0x20000000) != 0; return true; }
        return false;
    };
    // ---- one pass: prefix-indexed patterns + scatter dwords (in executable sections only)
    auto pats = Patterns();
    std::unordered_map<uint32_t, std::vector<const Pat*>> byPrefix;
    std::vector<uint8_t> pre2(65536, 0);
    for (auto& p : pats) { if (p.b.size() < 4) continue; uint32_t k; memcpy(&k, p.b.data(), 4); byPrefix[k].push_back(&p); pre2[k & 0xFFFF] = 1; }
    std::unordered_map<uint32_t, std::vector<const Sig*>> scatterVals;
    for (auto& s : Sigs()) if (s.kind == K::Scatter) for (auto v : s.v) { scatterVals[(uint32_t)v].push_back(&s); pre2[v & 0xFFFF] = 1; }
    std::vector<Hit> hits;
    std::map<const Sig*, std::vector<std::pair<uint32_t, uint32_t>>> scat;   // sig -> (rva, value)
    for (size_t o = 0; o + 4 <= d.size(); ++o) {
        uint32_t k; memcpy(&k, &d[o], 4);
        if (!pre2[k & 0xFFFF]) continue;
        auto it = byPrefix.find(k);
        if (it != byPrefix.end()) for (auto* p : it->second) {
            if (o + p->b.size() <= d.size() && !memcmp(&d[o], p->b.data(), p->b.size())) {
                Hit h{ p->sig, (uint32_t)o, 0, (uint32_t)p->b.size(), "", false, p->be };
                if (!secOfOff((uint32_t)o, h.rva, h.section, h.exec)) { h.section = o < pe.u32(pe.nt + 24 + 60) ? "headers" : "overlay"; h.rva = 0; }
                hits.push_back(h);
            }
        }
        auto sv = scatterVals.find(k);
        if (sv != scatterVals.end()) {
            uint32_t rva; std::string nm; bool ex;
            if (secOfOff((uint32_t)o, rva, nm, ex) && ex) for (auto* s : sv->second) scat[s].push_back({ rva, k });
        }
    }
    // scatter: enough distinct values of the set within 4 KB of code
    for (auto& [s, v] : scat) {
        std::sort(v.begin(), v.end());
        size_t j = 0; std::map<uint32_t, int> win; uint32_t lastReported = 0; bool any = false;
        for (size_t i = 0; i < v.size(); ++i) {
            win[v[i].second]++;
            while (v[i].first - v[j].first > 4096) { if (--win[v[j].second] == 0) win.erase(v[j].second); ++j; }
            if ((int)win.size() >= s->need && (!any || v[j].first > lastReported + 4096)) {
                Hit h{ s, 0, v[j].first, v[i].first - v[j].first + 4, "", true, false };
                uint32_t off; if (pe.off(v[j].first, off)) { h.off = off; uint32_t r; bool ex; secOfOff(off, r, h.section, ex); }
                hits.push_back(h); lastReported = v[i].first; any = true;
            }
        }
    }
    // the Authenticode certificate table holds X.509 certificates (RSA OIDs, curve parameters): not the program's code
    size_t inSig = 0;
    if (pe.dir[4][0] && pe.dir[4][1] && !all) {
        uint32_t co = pe.dir[4][0], ce = pe.dir[4][0] + pe.dir[4][1];
        auto e = std::remove_if(hits.begin(), hits.end(), [&](const Hit& h) { return !h.rva && h.off >= co && h.off < ce; });
        inSig = (size_t)(hits.end() - e); hits.erase(e, hits.end());
    }
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.off != b.off ? a.off < b.off : a.sig < b.sig; });
    // ---- functions: .pdata, names
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    if (pe.dir[3][0]) for (uint32_t i = 0, o; i < pe.dir[3][1] / 12; ++i) { if (!pe.off(pe.dir[3][0] + i * 12, o) || !pe.ok(o, 12)) break; uint32_t b = pe.u32(o), e = pe.u32(o + 4); if (e > b) fns.push_back({ b, e }); }
    std::sort(fns.begin(), fns.end());
    auto fnOf = [&](uint32_t rva) -> uint32_t {
        auto it = std::upper_bound(fns.begin(), fns.end(), std::make_pair(rva, 0xFFFFFFFFu));
        if (it == fns.begin()) return 0; --it; return rva < it->second ? it->first : 0;
    };
    // a chained (.pdata split) function's pieces: walk back while unwind info says chained -- approximation: nearest start
    const rmnames::Provider& NP = rmnames::For(modName, WideToUtf8(path), base);
    auto nameOf = [&](uint32_t f) { auto it = NP.best.find(f); if (it != NP.best.end()) return rmnames::Shown(it->second); char t[32]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + f)); return std::string(t); };
    // ---- references to data hits: RIP-relative disp32 that lands inside a hit (checked with capstone)
    std::map<size_t, std::set<uint32_t>> users, sites;   // hit index -> referencing function starts / sites with no .pdata function
    std::map<size_t, int> refCount;
    {
        std::vector<std::pair<std::pair<uint32_t, uint32_t>, size_t>> iv;
        for (size_t i = 0; i < hits.size(); ++i) if (!hits[i].exec && hits[i].rva) {
            // tables are indexed into (Te1 = Te0 + 1 KB, K[i]): accept references up to 256 bytes in. Strings and short DER
            // prefixes are referenced at their start: only the match itself, or neighbouring data would count as a use
            bool exactOnly = hits[i].sig->kind == K::Str || (hits[i].sig->kind == K::Bytes && hits[i].len < 20);
            iv.push_back({ { hits[i].rva, hits[i].rva + (exactOnly ? hits[i].len : std::max<uint32_t>(hits[i].len, 256)) }, i });
        }
        std::sort(iv.begin(), iv.end());
        const bool x86 = !pe.pe32plus;   // PE32: absolute addresses (disp32 / imm32 = VA), no RIP-relative form
        csh h = 0; bool csok = cs_open(CS_ARCH_X86, x86 ? CS_MODE_32 : CS_MODE_64, &h) == CS_ERR_OK; if (csok) cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        if (!iv.empty() && csok) for (auto& s : pe.secs) {
            if (!(s.ch & 0x20000000) || !s.rawsize) continue;
            uint32_t n = std::min<uint32_t>(s.rawsize, (uint32_t)(d.size() - std::min<size_t>(d.size(), s.raw)));
            for (uint32_t p = 1; p + 4 <= n; ++p) {
                int32_t disp; memcpy(&disp, &d[s.raw + p], 4);
                // RIP-relative ([rip+disp], trail = immediate bytes after the displacement), then image-base relative
                // ([reg + idx*4 + table_rva] after `lea reg, [__ImageBase]`, MSVC's usual table indexing): trail 99
                for (uint32_t trail : { 0u, 1u, 2u, 4u, 99u, 98u }) {
                    bool ib = trail == 99, abs = trail == 98;
                    if (x86 ? !abs : abs) continue;   // PE32: only the absolute form; PE32+: rip-relative and image-base relative
                    uint64_t t = abs ? (uint64_t)(uint32_t)disp - (uint32_t)base : ib ? (uint64_t)(uint32_t)disp : (uint64_t)s.va + p + 4 + trail + (int64_t)disp;
                    auto it = std::upper_bound(iv.begin(), iv.end(), std::make_pair(std::make_pair((uint32_t)t, 0xFFFFFFFFu), (size_t)-1));
                    if (it == iv.begin()) continue; --it;
                    if (t < it->first.first || t >= it->first.second) continue;
                    // confirm: an instruction ending at p+4+trail with a [rip+disp] operand
                    for (uint32_t back = 1; back <= 10 && back <= p; ++back) {
                        cs_insn* in = nullptr; uint32_t st = p - back;
                        if (cs_disasm(h, &d[s.raw + st], std::min<uint32_t>(16, n - st), base + s.va + st, 1, &in) != 1) continue;
                        bool ok = (ib || abs) ? in[0].size >= back + 4 && in[0].size <= back + 8 : in[0].size == back + 4 + trail;
                        if (ok) { ok = false; auto& X = in[0].detail->x86;
                            for (int k = 0; k < X.op_count; ++k) if (abs ? ((X.operands[k].type == X86_OP_MEM && (uint32_t)X.operands[k].mem.disp == (uint32_t)disp) || (X.operands[k].type == X86_OP_IMM && (uint32_t)X.operands[k].imm == (uint32_t)disp)) : X.operands[k].type == X86_OP_MEM && X.operands[k].mem.disp == disp &&
                                (ib ? X.operands[k].mem.base != X86_REG_RIP && X.operands[k].mem.base != X86_REG_INVALID && X.operands[k].mem.index != X86_REG_INVALID
                                    : X.operands[k].mem.base == X86_REG_RIP)) ok = true; }
                        cs_free(in, 1);
                        if (ok) { uint32_t site = s.va + st, f = fnOf(site); if (f) users[it->second].insert(f); else sites[it->second].insert(site); refCount[it->second]++; break; }
                    }
                }
            }
        }
        if (csok) cs_close(&h);
    }
    // ---- report (weak signatures only with --all, or when a strong one of the same algorithm also hit)
    std::set<std::string> strongAlgos; for (auto& h : hits) if (!h.sig->weak) strongAlgos.insert(h.sig->algo);
    std::vector<size_t> show;
    for (size_t i = 0; i < hits.size(); ++i) if (all || !hits[i].sig->weak || strongAlgos.count(hits[i].sig->algo)) show.push_back(i);
    std::map<uint32_t, std::set<std::string>> fnAlgos; std::map<uint32_t, std::vector<std::string>> fnWhy;
    for (size_t i : show) {
        auto& h = hits[i];
        std::set<uint32_t> fs = users[i], ss = sites[i]; if (h.exec && h.rva) { uint32_t f = fnOf(h.rva); if (f) fs.insert(f); else ss.insert(h.rva); }
        for (auto f : fs) { fnAlgos[f].insert(h.sig->algo); char w[160]; snprintf(w, sizeof w, "%s %s at 0x%llX", h.sig->algo, h.sig->what, (unsigned long long)(base + h.rva)); fnWhy[f].push_back(w); }
    }
    if (json) {
        rmjson::Array a;
        for (size_t i : show) { auto& h = hits[i]; rmjson::Object o; char t[24];
            o["algorithm"] = h.sig->algo; o["what"] = h.sig->what; o["weak"] = h.sig->weak; o["in_code"] = h.exec; o["big_endian"] = h.be;
            snprintf(t, sizeof t, "0x%X", h.off); o["file_offset"] = t; snprintf(t, sizeof t, "0x%X", h.rva); o["rva"] = t;
            snprintf(t, sizeof t, "0x%llX", (unsigned long long)(base + h.rva)); o["va"] = h.rva ? t : ""; o["section"] = h.section; o["bytes"] = (double)h.len;
            rmjson::Array u; std::set<uint32_t> fs = users[i], ss = sites[i]; if (h.exec && h.rva) { uint32_t f = fnOf(h.rva); if (f) fs.insert(f); else ss.insert(h.rva); }
            for (auto f : fs) { rmjson::Object x; snprintf(t, sizeof t, "0x%X", f); x["rva"] = t; x["name"] = nameOf(f); u.push_back(x); }
            o["functions"] = u; rmjson::Array sa; for (auto x : ss) { snprintf(t, sizeof t, "0x%llX", (unsigned long long)(base + x)); sa.push_back(std::string(t)); } o["sites"] = sa;
            o["references"] = refCount[i]; a.push_back(o); }
        rmjson::Object o; o["module"] = modName; o["findings"] = a; o["functions_tagged"] = tag ? (double)fnAlgos.size() : 0.0;
        printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str());
    } else {
        printf("// crypto %s  (%zu finding(s)%s)\n", modName.c_str(), show.size(), all ? "" : "; --all adds weak single-constant matches");
        if (inSig) printf("// %zu match(es) inside the Authenticode signature's certificates not shown (--all shows them)\n", inSig);
        std::map<std::pair<const Sig*, std::string>, int> seen;   // collapse repeats of one signature in one section
        for (size_t i : show) {
            auto& h = hits[i];
            int& k = seen[{ h.sig, h.section }];
            if (++k > 3) continue;
            if (k == 3) { int more = 0; for (size_t j : show) if (hits[j].sig == h.sig && hits[j].section == h.section) ++more;
                if (more > 3) { printf("%-20s %-38s ... %d more in %s (--json lists them)\n", h.sig->algo, h.sig->what, more - 2, h.section.c_str()); continue; } }
            printf("%-20s %-38s ", h.sig->algo, h.sig->what);
            if (h.rva) printf("0x%-12llX %-8s", (unsigned long long)(base + h.rva), h.section.c_str()); else printf("file+0x%-7X %-8s", h.off, h.section.c_str());
            printf("%s%s\n", h.be ? " (big-endian)" : "", h.sig->weak ? " (weak)" : "");
            std::set<uint32_t> fs = users[i], ss = sites[i]; if (h.exec && h.rva) { uint32_t f = fnOf(h.rva); if (f) fs.insert(f); else ss.insert(h.rva); }
            if (!fs.empty()) { std::string l; int k = 0; for (auto f : fs) { if (k++ == 8) { l += ", ..."; break; } l += (l.empty() ? "" : ", ") + nameOf(f); }
                printf("%-20s %s %s\n", "", h.exec ? "in" : "used by", l.c_str()); }
            if (!ss.empty()) { std::string l; int k = 0; char t[24]; for (auto x : ss) { if (k++ == 6) { l += ", ..."; break; } snprintf(t, sizeof t, "0x%llX", (unsigned long long)(base + x)); l += (l.empty() ? "" : ", ") + std::string(t); }
                printf("%-20s %s code at %s (no function table: %zu site(s))\n", "", h.exec ? "in" : "used by", l.c_str(), ss.size()); }
            if (fs.empty() && ss.empty() && !h.exec) printf("%-20s no code reference found (may be reached through a pointer)\n", "");
        }
        if (!fnAlgos.empty()) {
            printf("\nfunctions (%zu)\n", fnAlgos.size());
            for (auto& [f, al] : fnAlgos) { std::string l; for (auto& x : al) l += (l.empty() ? "" : ", ") + x; printf("  %-40s %s\n", nameOf(f).c_str(), l.c_str()); }
        }
    }
    if (tag && !fnAlgos.empty()) {
        auto cur = annot::Load(sha); int n = 0;
        for (auto& [f, al] : fnAlgos) {
            if (f == 0) continue;
            annot::Record r; auto it = cur.find(f); if (it != cur.end()) r = it->second;
            r.rva = f; r.module = modName;
            auto add = [&](const std::string& t) { if (!r.hasTag(t)) r.tags.push_back(t); };
            add("crypto");
            for (auto& a : al) {   // "MD5 / SHA-1" -> crypto:md5-sha-1
                std::string t = "crypto:"; bool dash = false;
                for (char c : a) { if (isalnum((unsigned char)c)) { if (dash && t.back() != ':') t += '-'; dash = false; t += (char)tolower((unsigned char)c); } else dash = true; }
                add(t);
            }
            std::sort(r.tags.begin(), r.tags.end());
            std::string ev; for (auto& w : fnWhy[f]) ev += (ev.empty() ? "" : "; ") + w;
            r.evidence = r.evidence.empty() ? "crypto: " + ev : r.evidence + "  ||  crypto: " + ev;
            if (r.by.empty()) r.by = "crypto"; r.ts = annot::NowStamp();
            std::string werr; if (annot::Append(sha, r, werr)) ++n; else { std::cerr << "[ERROR] " << werr << "\n"; return 2; }
        }
        if (!json) printf("\ntagged %d function(s) (find them: reverseme find %s --tag crypto)\n", n, modName.c_str());
    }
    return 0;
}

} // namespace cryptoverb

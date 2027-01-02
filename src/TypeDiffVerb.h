#pragma once
// TypeDiffVerb.h -- `typediff <old> <new>`: what an update did to the types of a program, sorted by what it breaks (src/typediff/).
//
// Included INTO Cli.cpp after UnrealReflect.h and Il2cppVerb.h (uses their readers, FindModulePath, LoadPeImage, the user types).
#include "typediff/Td.h"
#include "types/User.h"
#include "winapp/MdMeta.h"

namespace tdverb {

#if !RM_NO_UNREAL
// "" when a part of the type was not resolved: two builds would differ in how much was read, not in the type
inline std::string UeType(const std::vector<uerefl::Prop>& v, size_t i, int depth = 0) {
    const uerefl::Prop& d = v[i]; if (d.unresolvedKind || (d.typeFn && d.typeName.empty()) || (d.typeFn2 && d.typeName2.empty()) || depth > 8) return "";
    for (size_t j = 0; j < v.size(); ++j) if (v[j].innerOf == (int)i && UeType(v, j, depth + 1).empty()) return "";
    std::string s = uerefl::CppType(v, i); if (d.isBool && !d.nativeBool) s = "flag (1 bit)"; if (d.arrayDim > 1) s += "[" + std::to_string(d.arrayDim) + "]"; return s; }
inline void UeMembers(const std::vector<uerefl::Prop>& v, td::Type& t) {
    for (size_t i = 0; i < v.size(); ++i) { const auto& d = v[i]; if (d.innerOf >= 0 || d.name.empty()) continue; t.members.push_back({ d.name, UeType(v, i), d.offsetKnown ? (int64_t)d.offset : -1, d.isBool && !d.nativeBool && d.offsetKnown ? d.bitMask : 0, -1, false }); }
    std::stable_sort(t.members.begin(), t.members.end(), [](const td::Member& a, const td::Member& b) { return std::make_pair(a.off, a.bit) < std::make_pair(b.off, b.bit); }); }        // 5.x stores them backwards
inline std::string UeSignature(const uerefl::UFunc& f) {
    if (!f.haveSig) return ""; std::string ret = "void", args;
    for (size_t i = 0; i < f.sig.size(); ++i) { const auto& d = f.sig[i]; if (d.innerOf >= 0) continue; std::string s = UeType(f.sig, i); if (s.empty()) return ""; if (d.isBool) s = "bool";
        if (d.propFlags & uerefl::CPF_ReturnParm) ret = s; else if (d.propFlags & uerefl::CPF_Parm) args += (args.empty() ? "" : ", ") + s + (d.propFlags & (uerefl::CPF_ReferenceParm | uerefl::CPF_OutParm) ? "&" : ""); }
    return ret + " " + f.name + "(" + args + ")"; }
inline bool Unreal(const std::string& path, td::Model& m, std::string& err) {
    uerefl::Ctx c; c.g.path = path; c.g.moduleName = std::filesystem::path(path).filename().string();
    if (!ReadPeImageBase(path, c.g.base) || !LoadPeImage(path, c.g.img, c.g.secs)) { err = "not a Windows program"; return false; }
    bool cut = false; for (auto& s : c.g.secs) { const uint64_t n = c.g.img.size(), most = s.rp < n ? n - s.rp : 0; if (s.rs > most) { s.rs = (uint32_t)most; cut = true; } if ((uint64_t)s.va + (std::max)(s.vs, s.rs) > 0x7FFFFFFFull) { err = "damaged section table"; return false; } }      // the reader below trusts these
    if (!uerefl::Build(c, err, true)) return false;
    m.source = "Unreal"; if (cut) m.notes.push_back("the file is shorter than its own headers say: types may be missing"); size_t unnamed = 0, noOffset = 0;
    for (auto& r : c.classes) { if (r.name.empty()) { ++unnamed; continue; } td::Type t; t.kind = "class"; t.name = r.name; t.scope = r.package; t.base = r.super; if (r.sizeFromBody || r.sizeFromBool) t.size = r.sizeFromBody ? r.sizeBody : r.sizeBool; UeMembers(r.props, t);
        for (auto& i : r.ifaces) if (!i.name.empty()) t.members.push_back({ "(interface " + i.name + ")", "virtual table", i.offsetKnown ? (int64_t)i.offset : -1, 0, -1, false }); for (auto& f : r.funcs) if (!f.name.empty()) t.methods.push_back({ f.name, UeSignature(f), -1 }); m.types.push_back(std::move(t)); }
    for (auto& r : c.structs) { if (r.name.empty()) { ++unnamed; continue; } td::Type t; t.kind = "struct"; t.name = r.name; t.base = r.super; t.size = r.sizeOf; t.byValue = true; UeMembers(r.props, t); m.types.push_back(std::move(t)); }
    for (auto& r : c.enums) { if (r.name.empty()) { ++unnamed; continue; } td::Type t; t.kind = "enum"; t.name = r.name; for (auto& v : r.values) t.values.push_back({ v.first, v.second }); m.types.push_back(std::move(t)); }
    for (auto& t : m.types) for (auto& x : t.members) noOffset += x.off < 0;
    m.notes.push_back("only what the game registers for reflection (UCLASS, USTRUCT, UENUM, UPROPERTY, UFUNCTION) is declared in it; other members and virtual methods are not seen");
    if (unnamed) m.notes.push_back(std::to_string(unnamed) + " types whose name was not found are left out"); if (noOffset) m.notes.push_back(std::to_string(noOffset) + " fields whose place was not found"); return true; }
#endif

struct Side { std::string token, path, metadata; };
inline bool Read(const std::string& source, const Side& s, td::Model& m, std::string& err) {
#if !RM_NO_UNREAL
    if (source == "unreal") return Unreal(s.path, m, err);
#endif
    if (source == "il2cpp") { il2cpp::Program p; if (!p.load(s.path, s.metadata, err)) return false; m = td::FromIl2cpp(p); return true; }
    if (source == "dotnet") { wa::Metadata md; if (!md.load(s.path, err)) return false; m = td::FromNet(md); return true; }
    if (source == "types") { types::UserStore u; std::string path = s.path; if (uint64_t b = 0; !ReadPeImageBase(path, b)) { std::string q; if (FindModulePath(ResolveModuleName(s.token), q, b)) path = q; }      // types of other formats belong to the image made from them
        const std::string sha = annot::Sha256File(path); if (!types::LoadUserStore(annot::StoreRoot() + "/usertypes", sha, u, err)) return false; m = td::FromUser(u.t); if (!m.types.empty()) return true; err = "no types of yours for this build (`types <module> import`)"; return false; }
    err = "not in this build of the program"; return false; }

inline int Run(int argc, char** argv) {
    std::string source, match; Side a, b; bool json = false;
    for (int i = 2; i < argc; ++i) { const std::string x = argv[i]; if (x == "--json") json = true; else if (x == "--source" && i + 1 < argc) source = argv[++i]; else if (x == "--match" && i + 1 < argc) match = argv[++i]; else if (x == "--old-metadata" && i + 1 < argc) a.metadata = argv[++i]; else if (x == "--new-metadata" && i + 1 < argc) b.metadata = argv[++i];
        else if (x.size() > 1 && x[0] == '-') { std::cerr << "[ERROR] typediff: unknown option or missing value: " << x << "\n"; return rmhelp::UsageHint("typediff"); } else if (a.token.empty()) a.token = x; else if (b.token.empty()) b.token = x; else { std::cerr << "[ERROR] typediff: two programs, the old one first\n"; return rmhelp::UsageHint("typediff"); } }
    if (b.token.empty()) { std::cerr << "usage: reverseme typediff <old> <new> [--source unreal|il2cpp|dotnet|types] [--match TEXT] [--json]\n"; return rmhelp::UsageHint("typediff"); }
    static const std::vector<std::string> all = { "unreal", "il2cpp", "dotnet", "types" }; if (!source.empty() && std::find(all.begin(), all.end(), source) == all.end()) return rmhelp::UnknownSub("typediff", source, all, "reverseme typediff <old> <new> --source unreal|il2cpp|dotnet|types");
    for (Side* s : { &a, &b }) { std::error_code ec; uint64_t base = 0; s->path = s->token; if (!std::filesystem::is_regular_file(s->path, ec) && !FindModulePath(ResolveModuleName(TrimCopy(s->token)), s->path, base)) { std::cerr << "[ERROR] typediff: no file or module " << s->token << "\n"; return 1; } }
    std::vector<td::Result> out; std::string why;
    for (auto& k : all) { if (!source.empty() && k != source) continue; td::Model x, y; std::string ex, ey; const bool ox = Read(k, a, x, ex), oy = Read(k, b, y, ey);
        if (ox && oy) { out.push_back(td::Diff(x, y)); continue; } if (ox != oy) std::cerr << "[WARN] typediff: only the " << (ox ? "old" : "new") << " build gives types from `" << k << "`; the other: " << (ox ? ey : ex) << "\n"; why += "\n  " + k + ": " + (ox ? ey : ex); }
    if (out.empty()) { std::cerr << "[ERROR] typediff: no declared types found in both builds. Inferred types are not compared: they change with the inference." << why << "\n"; return 3; }
    std::cout << (json ? td::Json(out, a.path, b.path, match) : td::Text(out, a.path, b.path, match)); return 0; }

} // namespace tdverb

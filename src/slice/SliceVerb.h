#pragma once
// slice/SliceVerb.h -- `slice`: module and name lookup around slicer::Run. Included by Cli.cpp (uses its static helpers).
#include "slice/SliceRun.h"

static int RunSlice(int argc, char** argv) {
    slicer::Options o; std::string err;
    if (!slicer::Parse(argc, argv, o, err)) { std::cerr << "[ERROR] slice: " << err << "\n"; return rmhelp::UsageHint("slice"); }
    o.module = ResolveModuleName(TrimCopy(o.module));
    slicer::Where w; std::string path;
    if (!o.dll.empty()) { path = WidenUtf8(o.dll); if (!ReadPeImageBase(path, w.base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(o.module, path, w.base)) { std::cerr << "[ERROR] couldn't find " << o.module << " on disk. Pass --dll <path>.\n"; return 2; }
    w.pe = WideToUtf8(path);
    if (!ResolveFnArg(o.module, path, w.base, TrimCopy(o.fn), w.rva)) return 4;
    { unsigned fs = 0, fe = 0; std::string e; if (NativeAnalyze::FindContainingFunction(w.pe, w.rva, fs, fe, e) && fs <= w.rva && w.rva < fe) w.rva = fs; }   // an address inside it
    // the same text as `func --linemap`: names, field names and the lines above the function
    dcbridge::SetShowCookie(false); dcbridge::SetNameLocals(true); dcbridge::SetCompilable(false); dcbridge::SetTypes(nullptr); dc::SetCollapseInlines(false);
    typescli::g_skipUserTypes = o.noUserTypes;
    if (!o.noUserTypes) UseUserTypes(o.module, path);
    const rmnames::Provider* names = o.noProject ? nullptr : &rmnames::For(o.module, w.pe, w.base);
    w.name = [names](uint32_t r) { return names ? names->nameOf(r) : std::string(); };
    if (!o.to.empty() && names) {   // a name the lookup does not know can still be an import's: the text decides
        std::string ignore; uint32_t to = 0;
        if (rmnames::Resolve(*names, o.to, to, ignore)) w.to = to;
    }
    PrepareDevirt(w.pe); dcbridge::PreWarm(w.pe, w.rva);
    types::Db synth; const types::Db* saved = dcbridge::Types(); bool have = false;
    if (!o.noClass && !saved && BuildThisStructDb(w.pe, o.module, w.base, w.rva, names ? ClassNameFor(o.module, w.pe, w.base, w.rva) : std::string(), w.name(w.rva), synth)) { dcbridge::SetTypes(&synth); have = true; }
    std::string head = names ? rmtempl::TemplateHeader(*names, w.rva) : std::string();
    if (names && !o.noClass) head += ClassHeaderFor(o.module, w.pe, w.base, w.rva, 1);
    w.offset = (int)std::count(head.begin(), head.end(), '\n');
    std::string out; const int rc = slicer::Run(o, w, out, err);
    if (have) dcbridge::SetTypes(saved);
    if (rc) { std::cerr << "[ERROR] slice: " << err << "\n"; return rc; }
    std::cout << out << std::flush;
    return 0;
}

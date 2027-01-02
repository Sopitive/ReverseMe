// EmitProject.cpp -- an MSVC emit tree as a Visual Studio solution (and compile_commands.json for clangd editors).
//
// The tree's own build is its Makefile (cl per file, the calibrated CFLAGS, per-file FILE_FLAGS / FILE_LANG, clang for the
// GNU-assembly data image, lib.exe for the import libraries, link.exe @link.rsp). This writes the same build for people who
// work in Visual Studio, read from the finished tree (Makefile + link.rsp), so it agrees with whatever emit wrote there:
//   <stem>.sln          the solution
//   <stem>.vcxproj      the DLL: every C++ source with its file's flags, the .S files and import libraries as custom
//                       build steps, link.rsp's options and libraries
//   <stem>_c.vcxproj    the C11 sources (a --flags-map `lang c` region, e.g. OpenSSL) as a static library: C11 needs
//                       cl 19.28+, while the engine's bytes match cl 19.16 (v141)
//   rm.props            the toolsets and clang, in one place
//   compile_commands.json  each source's cl command (clangd reads cl-style arguments)
#include "EmitAll.h"
#include "emit/PeInfo.h"      // SafeTargetName
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace emitall {
namespace fs = std::filesystem;

std::string ReadAll(const fs::path& p);
bool WriteAll(const fs::path& p, const std::string& s);
std::vector<std::string> Lines(const std::string& s);
std::string JsonEsc(const std::string& s);
std::vector<std::string> Words(const std::string& s);

namespace {

std::string Xml(const std::string& s) {
    std::string o;
    for (char c : s) { if (c == '&') o += "&amp;"; else if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;"; else if (c == '"') o += "&quot;"; else o += c; }
    return o;
}
std::string Win(std::string s) { std::replace(s.begin(), s.end(), '/', '\\'); return s; }

// a stable GUID from a name (FNV-1a 128 folded), so regenerating keeps the solution's ids
std::string Guid(const std::string& name) {
    uint64_t a = 1469598103934665603ull, b = 1099511628211ull ^ 0x9E3779B97F4A7C15ull;
    for (unsigned char c : name) { a = (a ^ c) * 1099511628211ull; b = (b ^ c) * 0x100000001B3ull + 7; }
    char g[48];
    snprintf(g, sizeof g, "{%08X-%04X-%04X-%04X-%012llX}", (unsigned)(a >> 32), (unsigned)(a >> 16) & 0xFFFF, ((unsigned)a & 0x0FFF) | 0x4000,
             ((unsigned)(b >> 48) & 0x3FFF) | 0x8000, (unsigned long long)(b & 0xFFFFFFFFFFFFull));
    return g;
}

const char* kHead = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Project DefaultTargets=\"Build\" ToolsVersion=\"15.0\" xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\">\n";

std::string ConfigBlock(const std::string& guid, const std::string& name, const char* type, const char* toolset) {
    return std::string("  <ItemGroup Label=\"ProjectConfigurations\">\n    <ProjectConfiguration Include=\"Release|x64\"><Configuration>Release</Configuration><Platform>x64</Platform></ProjectConfiguration>\n  </ItemGroup>\n"
           "  <PropertyGroup Label=\"Globals\">\n    <ProjectGuid>") + guid + "</ProjectGuid>\n    <RootNamespace>" + Xml(name) + "</RootNamespace>\n    <Keyword>Win32Proj</Keyword>\n"
           "    <WindowsTargetPlatformVersion Condition=\"'$(WindowsTargetPlatformVersion)'==''\">$([Microsoft.Build.Utilities.ToolLocationHelper]::GetLatestSDKTargetPlatformVersion('Windows', '10.0'))</WindowsTargetPlatformVersion>\n"
           "  </PropertyGroup>\n  <Import Project=\"$(VCTargetsPath)\\Microsoft.Cpp.Default.props\" />\n  <Import Project=\"rm.props\" />\n"
           "  <PropertyGroup Label=\"Configuration\">\n    <ConfigurationType>" + type + "</ConfigurationType>\n    <PlatformToolset>" + toolset + "</PlatformToolset>\n"
           "    <UseDebugLibraries>false</UseDebugLibraries>\n    <WholeProgramOptimization>false</WholeProgramOptimization>\n    <CharacterSet>NotSet</CharacterSet>\n  </PropertyGroup>\n"
           "  <Import Project=\"$(VCTargetsPath)\\Microsoft.Cpp.props\" />\n";
}

// the compiler settings MSBuild would otherwise add (/O2 /sdl /permissive- /EHsc /Zi /Zc:inline /W3) neutralised; the
// tree's own flags go in AdditionalOptions, last on the command line
std::string ClDefaults(const std::string& cflags, bool c) {
    return std::string("    <ClCompile>\n      <Optimization>Custom</Optimization>\n      <SDLCheck>false</SDLCheck>\n      <ConformanceMode>false</ConformanceMode>\n"
           "      <ExceptionHandling>false</ExceptionHandling>\n      <WarningLevel>TurnOffAllWarnings</WarningLevel>\n      <DebugInformationFormat>None</DebugInformationFormat>\n"
           "      <RemoveUnreferencedCodeData>false</RemoveUnreferencedCodeData>\n      <PrecompiledHeader>NotUsing</PrecompiledHeader>\n      <SupportJustMyCode>false</SupportJustMyCode>\n"
           "      <MultiProcessorCompilation>true</MultiProcessorCompilation>\n      <DisableSpecificWarnings>4716</DisableSpecificWarnings>\n"
           "      <CompileAs>") + (c ? "CompileAsC" : "CompileAsCpp") + "</CompileAs>\n" + (c ? "      <LanguageStandard_C>stdc11</LanguageStandard_C>\n" : "") +
           "      <ObjectFileName>$(IntDir)%(RelativeDir)</ObjectFileName>\n      <AdditionalOptions>" + Xml(cflags) + " %(AdditionalOptions)</AdditionalOptions>\n    </ClCompile>\n";
}

} // namespace

bool WriteVsProject(const fs::path& dir, std::string& report) {
    std::string mk = ReadAll(dir / "Makefile");
    if (mk.find("emit --target msvc") == std::string::npos) { report = dir.string() + " is not an MSVC emit tree (no Makefile from `emit --target msvc`)"; return false; }
    std::string module = ReadAll(dir / "module.txt");
    while (!module.empty() && (module.back() == '\n' || module.back() == '\r' || module.back() == ' ')) module.pop_back();
    if (module.empty()) module = dir.filename().string();
    module = SafeTargetName(module);                 // (MSBuild evaluates $(...) in a name)
    std::string stem = module.substr(0, module.rfind('.'));
    if (stem.empty()) stem = "rebuilt";
    // ---- the Makefile: base flags, per-file language / flags
    std::string cflags = "/O1 /Gy /Oi /fp:precise /GF /GS /Ob1";
    std::map<std::string, std::string> fileFlags;   // src/x.c -> flags
    std::set<std::string> cFiles;
    for (auto& l : Lines(mk)) {
        if (l.compare(0, 10, "CFLAGS ?= ") == 0) cflags = l.substr(10);
        size_t a = l.find(".obj: FILE_");
        if (l.compare(0, 8, "obj/src/") != 0 || a == std::string::npos) continue;
        std::string f = "src/" + l.substr(8, a - 8) + ".c";
        size_t eq = l.find(" = ", a); if (eq == std::string::npos) continue;
        std::string v = l.substr(eq + 3);
        if (l.compare(a, 15, ".obj: FILE_LANG") == 0 && v.find("MSVC_LANG_C") != std::string::npos) cFiles.insert(f);
        if (l.compare(a, 16, ".obj: FILE_FLAGS") == 0) fileFlags[f] = v;
    }
    std::vector<std::string> srcs;
    std::error_code ec;
    for (auto& e : fs::directory_iterator(dir / "src", ec)) if (e.path().extension() == ".c") srcs.push_back("src/" + e.path().filename().string());
    std::sort(srcs.begin(), srcs.end());
    if (srcs.empty()) { report = "no sources in " + (dir / "src").string(); return false; }
    // ---- link.rsp: options (not /OUT), libraries; the objects of src/ come from the projects themselves
    std::vector<std::string> linkOpts, linkDeps;
    std::vector<std::string> asmObjs;   // obj/X.obj assembled from X.S by clang
    bool supportC = false;
    for (auto& l0 : Lines(ReadAll(dir / "link.rsp"))) {
        std::string l = l0;
        while (!l.empty() && (l.back() == ' ' || l.back() == '\r')) l.pop_back();
        if (l.empty()) continue;
        if (l[0] == '/' || l[0] == '-') { if (l.compare(1, 4, "OUT:") != 0) linkOpts.push_back(l); continue; }
        if (l.compare(0, 8, "obj/src/") == 0) continue;
        if (l == "obj/rm_support_c.obj") { supportC = true; linkDeps.push_back(Win(l)); continue; }
        if (l.compare(0, 4, "obj/") == 0 && l.size() > 4 && l.compare(l.size() - 4, 4, ".obj") == 0) {
            std::string base = l.substr(4, l.size() - 8);
            std::string src = base == "globals_s" ? "globals.S" : base + ".S";
            if (fs::exists(dir / src)) asmObjs.push_back(src);
        }
        linkDeps.push_back(Win(l));
    }
    std::vector<std::string> defs;
    for (auto& e : fs::directory_iterator(dir / "imports", ec)) if (e.path().extension() == ".def") defs.push_back(e.path().filename().string());
    std::sort(defs.begin(), defs.end());
    const std::string gMain = Guid(module + "/dll"), gC = Guid(module + "/c");
    const bool haveC = !cFiles.empty();
    // ---- rm.props
    WriteAll(dir / "rm.props", std::string(kHead) +
        "  <!-- Generated by `reverseme project` (and by emit for the MSVC target). One place for the tools the build uses. -->\n"
        "  <PropertyGroup>\n"
        "    <!-- v141 = MSVC 14.16 (VS 2017 build tools): the compiler the engine's machine code matches byte for byte -->\n"
        "    <RmEngineToolset Condition=\"'$(RmEngineToolset)'==''\">v141</RmEngineToolset>\n"
        "    <!-- the C11 sources need cl 19.28+ (v142, VS 2019 16.8 and later) -->\n"
        "    <RmCToolset Condition=\"'$(RmCToolset)'==''\">v142</RmCToolset>\n"
        "    <!-- clang assembles the GNU-syntax data image (globals.S): Visual Studio's \"C++ Clang tools\" component, else clang on PATH -->\n"
        "    <RmClang Condition=\"'$(RmClang)'=='' and Exists('$(VsInstallRoot)\\VC\\Tools\\Llvm\\x64\\bin\\clang.exe')\">$(VsInstallRoot)\\VC\\Tools\\Llvm\\x64\\bin\\clang.exe</RmClang>\n"
        "    <RmClang Condition=\"'$(RmClang)'==''\">clang</RmClang>\n"
        "  </PropertyGroup>\n</Project>\n");
    // ---- the DLL project
    std::string p = std::string(kHead) + "  <!-- Generated by `reverseme project` from Makefile and link.rsp: regenerate after emit. -->\n" +
                    ConfigBlock(gMain, stem, "DynamicLibrary", "$(RmEngineToolset)") +
                    "  <PropertyGroup>\n    <OutDir>$(ProjectDir)rebuilt\\</OutDir>\n    <IntDir>$(ProjectDir)obj\\vs\\</IntDir>\n    <TargetName>" + Xml(stem) + "</TargetName>\n"
                    "    <LinkIncremental>false</LinkIncremental>\n    <GenerateManifest>false</GenerateManifest>\n  </PropertyGroup>\n"
                    "  <ItemDefinitionGroup Condition=\"'$(Configuration)|$(Platform)'=='Release|x64'\">\n" + ClDefaults(cflags, false);
    std::string opts, deps;
    for (auto& o : linkOpts) opts += (opts.empty() ? "" : " ") + o;
    for (auto& d : linkDeps) deps += d + ";";
    p += "    <Link>\n      <IgnoreAllDefaultLibraries>true</IgnoreAllDefaultLibraries>\n      <GenerateDebugInformation>false</GenerateDebugInformation>\n"
         "      <ImportLibrary>$(IntDir)$(TargetName).lib</ImportLibrary>\n      <AdditionalDependencies>" + Xml(deps) + "</AdditionalDependencies>\n"
         "      <AdditionalOptions>" + Xml(opts) + " %(AdditionalOptions)</AdditionalOptions>\n    </Link>\n  </ItemDefinitionGroup>\n";
    p += "  <ItemGroup>\n";
    size_t nCpp = 0;
    for (auto& f : srcs) {
        if (cFiles.count(f)) continue;
        ++nCpp;
        auto ff = fileFlags.find(f);
        if (ff == fileFlags.end()) p += "    <ClCompile Include=\"" + Xml(Win(f)) + "\" />\n";
        else p += "    <ClCompile Include=\"" + Xml(Win(f)) + "\">\n      <AdditionalOptions>" + Xml(ff->second) + " %(AdditionalOptions)</AdditionalOptions>\n    </ClCompile>\n";
    }
    p += "  </ItemGroup>\n  <ItemGroup>\n";
    for (const char* h : { "prelude.h", "externs.h", "types.h" }) if (fs::exists(dir / h)) p += std::string("    <ClInclude Include=\"") + h + "\" />\n";
    p += "  </ItemGroup>\n  <ItemGroup>\n";
    for (auto& s : asmObjs) {
        std::string obj = s == "globals.S" ? "obj\\globals_s.obj" : "obj\\" + s.substr(0, s.size() - 2) + ".obj";
        p += "    <CustomBuild Include=\"" + Xml(s) + "\">\n      <Message>clang: " + Xml(s) + "</Message>\n"
             "      <Command>if not exist obj mkdir obj\n\"$(RmClang)\" -target x86_64-pc-windows-msvc -c \"%(FullPath)\" -o \"$(ProjectDir)" + Xml(obj) + "\"</Command>\n"
             "      <Outputs>$(ProjectDir)" + Xml(obj) + "</Outputs>\n      <LinkObjects>false</LinkObjects>\n    </CustomBuild>\n";
    }
    if (supportC && fs::exists(dir / "rm_support.c"))
        p += "    <CustomBuild Include=\"rm_support.c\">\n      <Message>cl: rm_support.c</Message>\n"
             "      <Command>if not exist obj mkdir obj\ncl.exe /nologo /c /TP /W0 /O1 /Fo\"$(ProjectDir)obj\\rm_support_c.obj\" \"%(FullPath)\"</Command>\n"
             "      <Outputs>$(ProjectDir)obj\\rm_support_c.obj</Outputs>\n      <LinkObjects>false</LinkObjects>\n    </CustomBuild>\n";
    for (auto& d : defs) {
        std::string lib = "obj\\imports\\" + d.substr(0, d.size() - 4) + ".lib";
        p += "    <CustomBuild Include=\"imports\\" + Xml(d) + "\">\n      <Message>lib: " + Xml(d) + "</Message>\n"
             "      <Command>if not exist obj\\imports mkdir obj\\imports\nlib.exe /nologo /machine:x64 /def:\"%(FullPath)\" /out:\"$(ProjectDir)" + Xml(lib) + "\"</Command>\n"
             "      <Outputs>$(ProjectDir)" + Xml(lib) + "</Outputs>\n      <LinkObjects>false</LinkObjects>\n    </CustomBuild>\n";
    }
    p += "  </ItemGroup>\n";
    if (haveC) p += "  <ItemGroup>\n    <ProjectReference Include=\"" + Xml(stem) + "_c.vcxproj\">\n      <Project>" + gC + "</Project>\n    </ProjectReference>\n  </ItemGroup>\n";
    p += "  <Import Project=\"$(VCTargetsPath)\\Microsoft.Cpp.targets\" />\n</Project>\n";
    WriteAll(dir / (stem + ".vcxproj"), p);
    // ---- the C11 library
    if (haveC) {
        std::string c = std::string(kHead) + "  <!-- Generated by `reverseme project`: the C11 sources of the tree, linked into " + Xml(stem) + ".dll. -->\n" +
                        ConfigBlock(gC, stem + "_c", "StaticLibrary", "$(RmCToolset)") +
                        "  <PropertyGroup>\n    <OutDir>$(ProjectDir)obj\\vs_c\\</OutDir>\n    <IntDir>$(ProjectDir)obj\\vs_c\\</IntDir>\n    <TargetName>" + Xml(stem) + "_c</TargetName>\n  </PropertyGroup>\n"
                        "  <ItemDefinitionGroup Condition=\"'$(Configuration)|$(Platform)'=='Release|x64'\">\n" + ClDefaults(cflags, true) + "  </ItemDefinitionGroup>\n  <ItemGroup>\n";
        for (auto& f : srcs) {
            if (!cFiles.count(f)) continue;
            auto ff = fileFlags.find(f);
            if (ff == fileFlags.end()) c += "    <ClCompile Include=\"" + Xml(Win(f)) + "\" />\n";
            else c += "    <ClCompile Include=\"" + Xml(Win(f)) + "\">\n      <AdditionalOptions>" + Xml(ff->second) + " %(AdditionalOptions)</AdditionalOptions>\n    </ClCompile>\n";
        }
        c += "  </ItemGroup>\n  <Import Project=\"$(VCTargetsPath)\\Microsoft.Cpp.targets\" />\n</Project>\n";
        WriteAll(dir / (stem + "_c.vcxproj"), c);
    }
    // ---- the solution
    const char* kCpp = "{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}";
    std::string sln = "\xEF\xBB\xBF\nMicrosoft Visual Studio Solution File, Format Version 12.00\n# Visual Studio 15\nVisualStudioVersion = 15.0.28307.1000\nMinimumVisualStudioVersion = 10.0.40219.1\n";
    sln += std::string("Project(\"") + kCpp + "\") = \"" + stem + "\", \"" + stem + ".vcxproj\", \"" + gMain + "\"\nEndProject\n";
    if (haveC) sln += std::string("Project(\"") + kCpp + "\") = \"" + stem + "_c\", \"" + stem + "_c.vcxproj\", \"" + gC + "\"\nEndProject\n";
    sln += "Global\n\tGlobalSection(SolutionConfigurationPlatforms) = preSolution\n\t\tRelease|x64 = Release|x64\n\tEndGlobalSection\n\tGlobalSection(ProjectConfigurationPlatforms) = postSolution\n";
    for (const std::string& g : haveC ? std::vector<std::string>{ gMain, gC } : std::vector<std::string>{ gMain })
        sln += "\t\t" + g + ".Release|x64.ActiveCfg = Release|x64\n\t\t" + g + ".Release|x64.Build.0 = Release|x64\n";
    sln += "\tEndGlobalSection\nEndGlobal\n";
    WriteAll(dir / (stem + ".sln"), sln);
    // ---- compile_commands.json (clangd and other editors: cl-style arguments)
    std::string cc = "[\n";
    std::string adir = fs::absolute(dir, ec).string();
    std::vector<std::string> base = Words(cflags);
    for (size_t i = 0; i < srcs.size(); ++i) {
        const std::string& f = srcs[i];
        std::vector<std::string> a{ "cl.exe", "/nologo", "/c" };
        if (cFiles.count(f)) { a.push_back("/TC"); a.push_back("/std:c11"); } else a.push_back("/TP");
        a.push_back("/W0"); a.push_back("/wd4716");
        a.insert(a.end(), base.begin(), base.end());
        if (fileFlags.count(f)) for (auto& w : Words(fileFlags[f])) a.push_back(w);
        a.push_back(f);
        cc += "  {\"directory\": \"" + JsonEsc(adir) + "\", \"file\": \"" + JsonEsc(f) + "\", \"arguments\": [";
        for (size_t k = 0; k < a.size(); ++k) cc += (k ? ", \"" : "\"") + JsonEsc(a[k]) + "\"";
        cc += std::string("]}") + (i + 1 < srcs.size() ? ",\n" : "\n");
    }
    cc += "]\n";
    WriteAll(dir / "compile_commands.json", cc);
    char b[400];
    snprintf(b, sizeof b, "%s.sln: %s.vcxproj (%zu C++ sources, %zu custom build steps)%s; rm.props; compile_commands.json (%zu sources)",
             stem.c_str(), stem.c_str(), nCpp, asmObjs.size() + defs.size() + (supportC ? 1 : 0),
             haveC ? (", " + stem + "_c.vcxproj (" + std::to_string(cFiles.size()) + " C11 sources)").c_str() : "", srcs.size());
    report = b;
    return true;
}

int RunProjectVerb(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: reverseme project <emit dir>   (an `emit --target msvc` tree)\n"); return 1; }
    std::string rep;
    if (!WriteVsProject(argv[2], rep)) { fprintf(stderr, "[ERROR] project: %s\n", rep.c_str()); return 2; }
    printf("%s\n", rep.c_str());
    return 0;
}

} // namespace emitall

#pragma once
// sdk/Run.h -- dispatcher of `reverseme sdk ...`.
#include "Extract2.h"
#include "TypesCmd.h"
#include "Select.h"
#include "Xfer4.h"
#include "FuncletCmd.h"
#include "RefCmd2.h"
#include "RefEval.h"
#include "RefBuildCmd.h"
#include "RefCross.h"

namespace sdkverb {

inline int Run(int argc, char** argv) {
    Args a; Parse(argc, argv, a);
    if (a.pos.empty()) return Usage();
    const std::string sub = a.pos[0];
    if (sub == "list") return CmdList(a);
    if (sub == "refbuild") return CmdRefBuild(argc, argv);
    if (sub == "match") return CmdLibMatch(argc, argv);
    static const std::vector<std::string> kSubs = { "list", "detect", "members", "names", "classes", "entry", "extract", "auto", "residual", "types", "funclets", "refbuild", "match" };
    bool known = false; for (auto& s : kSubs) if (s == sub) known = true;
    if (!known) return rmhelp::UnknownSub("sdk", sub, kSubs, "reverseme sdk list | refbuild <lib> | match <image> | detect|auto|residual|funclets <module> | members|names|classes|entry|extract|types <module> <sdk>");
    if (a.pos.size() < 2) return Usage();
    const std::string mod = a.pos[1];
    if (sub == "detect") return CmdDetect(a, mod);                       // Auto2.h: the same attribution as `sdk auto`
    if (sub == "funclets") { AutoCtx X; if (!PrepareAuto(a, mod, X)) return 2; return CmdFunclets(a, X, mod); }
    if (sub == "auto" || sub == "residual") { AutoCtx X; if (!PrepareAuto(a, mod, X)) return 2;
        if (sub == "residual") return CmdResidual(a, X, mod);
        if (!a.out.empty()) return CmdAutoOut(a, X, mod);
        return CmdAutoSummary(a, X, mod); }
    std::string sdkName = a.pos.size() >= 3 ? a.pos[2] : (a.profileFile.empty() ? "" : "custom");
    if (sdkName.empty()) { std::cerr << "[ERROR] sdk " << sub << " needs an SDK name (`reverseme sdk list`) or --profile FILE\n"; return 1; }
    Ctx C; if (!Prepare(a, mod, sdkName, C)) return C.rc;
    if (!a.ref.empty() && !a.cross.empty() && sub == "names") return CmdRefCross(a, C, mod, sdkName);
    if (!a.ref.empty() && a.holdoutRun && sub == "names") return CmdRefHoldout(a, C, mod, sdkName);
    if (!a.from.empty() && a.holdoutRun) return CmdHoldout(a, C, mod, sdkName);
    if (a.stitch) StitchInto(a, C, sdkName);
    if (sub == "types") return CmdTypes(a, C, mod);
    if ((sub == "extract" || (sub == "entry" && a.digest)) && a.typed) { std::string note; SdkTypes* T = InstallSdkTypes(C, &note); if (T->ok) fprintf(stderr, "[sdk] types: %zu struct(s), `this` typed for %zu function(s)\n", T->gs.emitted, T->args); }
    if (sub == "members") { sdk::VerInfo ver; bool have = false;
        if (!a.noVersion || a.version) { ver = DetectVersionFull(C, sdkName); have = true; }
        return CmdMembers(a, C, mod, have ? &ver : nullptr); }
    if (sub == "names") return CmdNames2(a, C, mod, sdkName);
    if (sub == "classes") return CmdClasses(a, C, mod, a.pos.size() >= 4 ? a.pos[3] : "");
    if (sub == "entry") return a.digest ? CmdEntryDigest(a, C, mod) : CmdEntry(a, C, mod);
    return CmdExtract(a, C, mod);
}

} // namespace sdkverb

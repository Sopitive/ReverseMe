#pragma once
// hermes/HbcRunInt.h -- internal: the command session shared by the sub-verbs.
#include "hermes/HbcDis.h"
#include "hermes/HbcPseudo.h"
#include "hermes/HbcUrls.h"
#include "hermes/Run.h"
#include "winapp/WaJson.h"
#include <iostream>
#include <memory>
#include <regex>
#include <set>

namespace hbc {

struct Args {
    std::vector<std::string> pos; std::map<std::string, std::string> opt; std::set<std::string> flags;
    bool Flag(const char* n) const { return flags.count(n) != 0; }
    std::string Opt(const char* n, const std::string& d = "") const { auto it = opt.find(n); return it == opt.end() ? d : it->second; }
    long Num(const char* n, long d) const { auto it = opt.find(n); return it == opt.end() ? d : atol(it->second.c_str()); }
};

struct Session {
    Bundle b; Index ix; bool built = false; bool json = false; long limit = 0; Args a;
    std::unique_ptr<Decompiler> dec;
    const Index& Ix() { if (!built) { ix.Build(b); built = true; } return ix; }
    Decompiler& Dec() { Ix(); if (!dec) dec.reset(new Decompiler(b, ix)); return *dec; }
};

bool CompileRe(const std::string& pat, std::regex& re, std::string& err);
int CmdInfo(Session& s);
int CmdStrings(Session& s);
int CmdFuncs(Session& s);
int CmdDis(Session& s);
int CmdDecomp(Session& s);
int CmdXref(Session& s);
int CmdModules(Session& s);
int CmdUrls(Session& s);
std::string FuncRefJson(Session& s, wa::W& w, uint32_t id);
void FuncObj(Session& s, wa::W& w, uint32_t id);       // {"id":..,"name":..,"module":..}
std::string ModuleHint(const Bundle& b, const Index& ix, int mi);

} // namespace hbc

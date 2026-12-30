#pragma once
// winapp/WinmdRun.h -- the `winmd` verb's options and shared state (WinmdRun.cpp, WinmdOut.cpp, WinmdJson.cpp).
#include "winapp/ActIndex.h"
#include "winapp/Winmd.h"
#include <deque>

namespace wa {

struct WinmdOpts {
    std::vector<std::string> inputs; std::string ns, type, find, kind, win, softwareHive, systemHive, packages, metaDir;
    bool json = false, members = false, activation = false, iids = false, link = false, noPackages = false, noReg = false, classes = false, summary = false, limitSet = false;
    size_t limit = 0;
};

struct WinmdSet {                                  // loaded modules + cross-module type lookup + activation data
    std::deque<WmModule> mods;     // a deque: resolve() loads more modules while callers hold pointers into it
    ActIndex act; bool haveAct = false; WinRoot wr; std::string metaDir; std::vector<std::string> extraMeta;      // metaDir first, then these (the installation's WinMetadata folder)
    const WmType* resolve(const std::string& fullName);       // loads a sibling .winmd on demand
    std::string iidOf(const std::string& typeText);           // IID of an interface name as printed (generic args stripped)
};

void PrintWinmdText(const WinmdOpts& o, WinmdSet& s);                // WinmdOut.cpp
void PrintWinmdJson(const WinmdOpts& o, WinmdSet& s);                // WinmdJson.cpp
std::vector<std::pair<const WmModule*, const WmType*>> Select(const WinmdOpts& o, const WinmdSet& s);   // WinmdOut.cpp
std::string LinkText(const WinmdOpts& o, const std::string& hostDll, const std::string& cls);           // WinmdLink.cpp: RTTI hits for `cls` in the DLL

} // namespace wa

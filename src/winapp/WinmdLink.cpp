// winapp/WinmdLink.cpp -- `winmd --link`: the hosting DLL's RTTI classes named like the runtime class.
#include "winapp/Link.h"
#include "winapp/WinmdRun.h"

namespace wa {
std::string LinkText(const WinmdOpts&, const std::string& dll, const std::string& cls) { return LinkClasses(dll, cls, "              "); }
}

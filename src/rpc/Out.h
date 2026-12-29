#pragma once
// rpc/Out.h -- text / IDL / JSON / CSV renderings of a Result.
#include "rpc/Scan.h"
#include "winapp/WaJson.h"

namespace rpcx {

struct OutOpts {
    bool json = false, csv = false, idl = false, calls = false, strings = false, names = false, all = false, summary = false;
    std::string select;                   // uuid prefix or interface name (rpc <module> <uuid|name>)
    long limit = 0;
};

std::string ParamText(const Param& p, int index);                      // "[in, string] wchar_t* a2"
std::string ProcSig(const Proc& p, const std::string& name);           // "long Name([in] ..., [out] ...)"
std::string ProcName(const Iface& f, const Proc& p);                   // "<label>_Proc<N>" / "<label>_ClientProc<N>" / "<label>::Method<N>"
std::string Endpoints(const Iface& f);
std::string Syntaxes(const Iface& f);                                  // "NDR32+NDR64"
const Iface* Find(const Result& r, const std::string& sel);            // by uuid (any case, with or without braces), prefix or name

void PrintModule(const Result& r, const OutOpts& o);                   // the list
void PrintIface(const Result& r, const Iface& f, const OutOpts& o);    // one interface in detail
void PrintIdl(const Result& r, const OutOpts& o);                      // IDL skeleton(s)
void PrintCalls(const Result& r, const OutOpts& o);
void WriteJson(const Result& r, const OutOpts& o, wa::W& w);           // the full result as one object
void PrintCsv(const Result& r, const OutOpts& o);

} // namespace rpcx

#pragma once
// rpc/Scan.h -- recovery of RPC / COM-RPC interfaces from one PE (docs/RPC.md).
#include "rpc/ProcDec.h"

namespace rpcx {

struct ScanOpts { bool decode = true, calls = true, strings = true, com = true, labels = true; };

// Loads path and recovers everything. false (with err) only when the file cannot be analysed at all;
// a module without any RPC structure returns true with an empty Result.
bool Analyze(const std::string& path, Result& r, const ScanOpts& o, std::string& err);
bool AnalyzeImg(const Img& m, Result& r, const ScanOpts& o);

// pieces (Scan*.cpp)
void FindRpcInterfaces(const Img& m, Result& r);                 // RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE
bool ParseIface(const Img& m, uint32_t rva, Iface& f);               // one 0x60-byte interface structure
void DecodeOne(const Img& m, Iface& f);                          // procedures of one interface (Decode.cpp)
size_t AddProxyFileInfo(const Img& m, Result& r, uint32_t rva, bool strict);
void AddProxyFileList(const Img& m, Result& r, uint32_t list);   // the array NdrDllGetClassObject / NdrDllRegisterProxy receive
void FindComProxies(const Img& m, Result& r);                    // ProxyFileInfo -> CInterfaceProxyVtbl / CInterfaceStubVtbl
void DecodeInterfaces(const Img& m, Result& r);                  // procedures of every interface found
void FindCalls(const Img& m, Result& r);                         // NdrClientCall*, RpcServerRegisterIf*, RpcServerUseProtseqEp*
void FindStrings(const Img& m, Result& r);                       // \RPC Control\... ports, binding strings
void FindLabels(const Img& m, Result& r);                        // label string / TraceLogging event of each RPC client wrapper (ScanLabels.cpp)
void JoinLabels(const std::vector<Result*>& rs);                  // (uuid, opnum) -> label across modules: proc names + server routine names
void ProposeNames(const Img& m, Result& r);                      // generic names for server routines, call sites and MIDL objects

std::string ShortId(const Iface& f);                             // "c0d930f0_v1" -- the generic interface label
std::string IfaceLabel(const Iface& f);                          // the proxy name when known, else "Rpc_" + ShortId
std::string Ident(std::string s);                                // a label as a C identifier (non-alphanumerics become '_')
bool IsNdr32(const std::string& g);
bool IsNdr64(const std::string& g);

} // namespace rpcx

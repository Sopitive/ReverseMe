#!/usr/bin/env python3
"""tests/rpc/gen_label_fixture.py OUTDIR -- write label_srv.c and label_cli.c, two small MIDL-style DLLs for the label-naming pass
(docs/RPC.md, "Labels"): label_srv serves interface 55555555-... (4 procedures), label_cli is its client. The client wrappers pass a
name to a trace helper: Client_Ping / Client_Add / Client_SetName reference exactly one identifier-like string, Client_Pair references two
(no label), Client_Bare none, Client_GetInfo has its label in a helper only it calls, Client_Twice makes two calls (not a wrapper of one
procedure) and Client_Dup reuses Client_Ping's label for another opnum, which must name neither of them. Nothing here is Microsoft data."""
import sys, os

def u16(v): return [v & 255, (v >> 8) & 255]
def u32(v): return u16(v & 0xffff) + u16(v >> 16)
def hdr(procnum, stack, nparams):
    b = [0x00, 0x48] + u32(0) + u16(procnum) + u16(stack) + [0x32, 0x00] + u16(0) + u16(8) + u16(8) + [0x44, nparams]
    return b + [0x08, 0x01] + u16(0) + u16(0) + u16(0)
def par(attr, stack, ty, base=False): return u16(attr) + u16(stack) + ([ty, 0] if base else u16(ty))
RET = lambda s: par(0x70, s, 8, True); IN_LONG = lambda s: par(0x48, s, 8, True); OUT_LONG = lambda s: par(0x150, s, 8, True)
types = [0, 0]; T_WSTR = len(types); types += [0x25, 0x5c]
T_INFO = len(types); types += [0x15, 0x07] + u16(16) + [0x08, 0x06, 0x06, 0x0b, 0x5b, 0x5c]
procs = [hdr(0, 0x10, 1) + RET(8),                                                                  # long Ping(h)
         hdr(1, 0x28, 4) + IN_LONG(8) + IN_LONG(0x10) + OUT_LONG(0x18) + RET(0x20),                  # Add(h, a, b, *sum)
         hdr(2, 0x18, 2) + par(0x10b, 8, T_WSTR) + RET(0x10),                                        # SetName(h, string)
         hdr(3, 0x18, 2) + par(0x110, 8, T_INFO) + RET(0x10)]                                        # GetInfo(h, [out] INFO*)
pb, offs = [], []
for p in procs: offs.append(len(pb)); pb += p
def arr(name, data):
    out = "static const unsigned char %s[%d] = {\n" % (name, len(data))
    for i in range(0, len(data), 16): out += "  " + ",".join("0x%02x" % x for x in data[i:i + 16]) + ",\n"
    return out + "};\n"

COMMON = r'''#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#define NOINL __attribute__((noinline, used))
static void* __RPC_API mAlloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void __RPC_API mFree(void* p) { HeapFree(GetProcessHeap(), 0, p); }
static const RPC_SYNTAX_IDENTIFIER Ndr32 = {{0x8A885D04,0x1CEB,0x11C9,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}},{2,0}};
#define GUIDL {0x55555555,0x2222,0x3333,{0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55}}
''' + arr("ProcFmt", pb) + arr("TypeFmt", types) + "static const unsigned short Offs[4] = {%s};\nstatic handle_t ImplHandle;\n" % ",".join(map(str, offs))

SRV = COMMON + r'''
NOINL long Impl_Ping(handle_t h) { return 0; }
NOINL long Impl_Add(handle_t h, long a, long b, long* s) { *s = a + b; return 0; }
NOINL long Impl_SetName(handle_t h, wchar_t* n) { return n ? 0 : 1; }
NOINL long Impl_GetInfo(handle_t h, void* i) { return 0; }
static const SERVER_ROUTINE Routines[4] = { (SERVER_ROUTINE)Impl_Ping, (SERVER_ROUTINE)Impl_Add, (SERVER_ROUTINE)Impl_SetName, (SERVER_ROUTINE)Impl_GetInfo };
extern const RPC_SERVER_INTERFACE IfL;
static RPC_DISPATCH_FUNCTION DispFn[2] = { NdrServerCall2, 0 };
static const RPC_DISPATCH_TABLE Disp = { 4, DispFn };
static const MIDL_STUB_DESC StubDesc = { (void*)&IfL, mAlloc, mFree, { &ImplHandle }, 0, 0, 0, 0, TypeFmt, 1, 0x60001, 0, 0x08010274, 0, 0, 0, 1, 0, 0, 0 };
static const MIDL_SERVER_INFO SrvInfo = { &StubDesc, Routines, ProcFmt, Offs, 0, (PRPC_SYNTAX_IDENTIFIER)&Ndr32, 0, 0 };
const RPC_SERVER_INTERFACE IfL = { sizeof(RPC_SERVER_INTERFACE), { GUIDL, {1,0} }, { {0x8A885D04,0x1CEB,0x11C9,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2,0} },
  (RPC_DISPATCH_TABLE*)&Disp, 0, 0, 0, (void*)&SrvInfo, 0x06000000 };
__declspec(dllexport) long StartLabelServer(void) { return RpcServerRegisterIf2((RPC_IF_HANDLE)&IfL, 0, 0, 0, 20, (unsigned)-1, 0); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void* x) { return TRUE; }
'''

CLI = COMMON + r'''
__declspec(dllimport) CLIENT_CALL_RETURN RPC_VAR_ENTRY NdrClientCall3(MIDL_STUBLESS_PROXY_INFO*, unsigned long, void*, ...);
extern const RPC_CLIENT_INTERFACE IfL;
static const MIDL_STUB_DESC StubDesc = { (void*)&IfL, mAlloc, mFree, { &ImplHandle }, 0, 0, 0, 0, TypeFmt, 1, 0x60001, 0, 0x08010274, 0, 0, 0, 1, 0, 0, 0 };
static const MIDL_STUBLESS_PROXY_INFO Proxy = { &StubDesc, ProcFmt, Offs, (PRPC_SYNTAX_IDENTIFIER)&Ndr32, 0, 0 };
const RPC_CLIENT_INTERFACE IfL = { sizeof(RPC_CLIENT_INTERFACE), { GUIDL, {1,0} }, { {0x8A885D04,0x1CEB,0x11C9,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2,0} }, 0, 0, 0, 0, (void*)&Proxy, 0x02000000 };
#define CALL(op, ...) ((long)NdrClientCall3((MIDL_STUBLESS_PROXY_INFO*)&Proxy, op, 0, __VA_ARGS__).Simple)
volatile const char* g_sink;
NOINL void Trace(const char* s) { g_sink = s; }
NOINL void TraceGetInfo(void) { Trace("ContosoGetInfoScope"); }           /* a helper only Client_GetInfo calls */
NOINL long Client_Ping(handle_t h) { Trace("ContosoPingService"); return CALL(0, h); }
NOINL long Client_Add(handle_t h, long a, long b, long* s) { Trace("ContosoAddNumbers"); Trace("%s failed (%d)"); return CALL(1, h, a, b, s); }
NOINL long Client_SetName(handle_t h, wchar_t* n) { Trace("ContosoSetDisplayName"); return CALL(2, h, n); }
NOINL long Client_Pair(handle_t h, wchar_t* n) { Trace("ContosoFirstName"); Trace("ContosoSecondName"); return CALL(2, h, n); }
NOINL long Client_Bare(handle_t h) { return CALL(0, h); }
NOINL long Client_GetInfo(handle_t h, void* i) { TraceGetInfo(); return CALL(3, h, i); }
NOINL long Client_Dup(handle_t h, long a, long b, long* s) { Trace("ContosoPingService"); return CALL(1, h, a, b, s); }
NOINL long Client_Twice(handle_t h) { Trace("ContosoSharedLabel"); return CALL(0, h) + CALL(3, h, 0); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void* x) { return TRUE; }
'''
os.makedirs(sys.argv[1], exist_ok=True)
open(os.path.join(sys.argv[1], "label_srv.c"), "w").write(SRV)
open(os.path.join(sys.argv[1], "label_cli.c"), "w").write(CLI)

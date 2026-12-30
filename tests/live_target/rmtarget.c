// rmtarget.c - harmless test target for ReverseMe live verbs (built with mingw, run under wine).
// Prints the addresses it exposes, then loops forever calling add4() and bumping g_counter.
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

// First in the file: mingw places .data in reverse order, so these come after the variables below and leave their
// offsets as they were (g_counter2 starts at 1 to stay out of .bss for the same reason).
// The exception tests: a debugger writes `mode` (found by the tag), the loop raises one exception and clears it.
//   1 an access violation the vectored handler recovers from     2 RaiseException(E0000001), handled
//   3 OutputDebugStringA                                          4 an access violation nobody handles (a crash)
//   5 LoadLibraryA("version.dll")
// (24 bytes and defined first: a 32-byte struct raises .data's alignment and the offsets above would move.)
struct Ctl { char tag[8]; volatile uint32_t mode, veh_on; volatile uint64_t handled; } g_ctl = { "RMCTL01", 0, 1, 1 };
volatile uint64_t g_scale = 3, g_bias = 0x77, g_counter2 = 1;

typedef struct Obj Obj;
typedef struct { uint64_t (*get)(Obj*); uint64_t (*twice)(Obj*); } ObjVtbl;
struct Obj { const ObjVtbl* vt; uint64_t value; };

__declspec(noinline) uint64_t obj_get(Obj* o)   { return o->value; }
__declspec(noinline) uint64_t obj_twice(Obj* o) { return o->value * 2; }
static const ObjVtbl g_vtbl = { obj_get, obj_twice };

volatile uint64_t g_counter = 0;
Obj g_obj = { &g_vtbl, 0x1234 };
struct Inner { char tag[16]; uint64_t magic; } g_inner = { "INNER-OK", 0xC0FFEE };
struct Mid   { uint64_t pad; struct Inner* inner; } g_mid = { 0, &g_inner };
struct Mid*  g_root = &g_mid;   // chain: g_root ->+8-> g_inner

__declspec(noinline) uint64_t add4(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return a + b + c + d;
}
__declspec(noinline) uint64_t ret42(void) { return 42; }
__declspec(noinline) uint64_t sum6(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return a + b + c + d + e + f;
}
__declspec(noinline) uint64_t strsum(const unsigned char* p, uint64_t n) {
    uint64_t s = 0; for (uint64_t i = 0; i < n; i++) s += p[i]; return s;
}

// scaled(): for auto-assembler hooks (defined after main so the code offsets above stay put): long enough for a
// 14-byte jump, and its loads are RIP-relative (far code must reach them through a register).
uint64_t scaled(uint64_t i);
int fault_read(volatile int* p);
LONG CALLBACK veh(EXCEPTION_POINTERS* e);
void exceptions(void);

int main(void) {
    uint64_t base = (uint64_t)GetModuleHandleA(NULL);
    printf("base=%llx add4=+%llx ret42=+%llx sum6=+%llx strsum=+%llx counter=+%llx obj=+%llx root=+%llx\n",
        base, (uint64_t)add4 - base, (uint64_t)ret42 - base, (uint64_t)sum6 - base, (uint64_t)strsum - base,
        (uint64_t)&g_counter - base, (uint64_t)&g_obj - base, (uint64_t)&g_root - base);
    fflush(stdout);
    AddVectoredExceptionHandler(1, veh);
    for (uint64_t i = 1;; i++) {
        exceptions();
        g_counter = add4(i, 0x10, 0x20, 0x30);
        g_counter2 = scaled(i);
        Sleep(200);
    }
}

__declspec(noinline) uint64_t scaled(uint64_t i) {
    return i * g_scale + g_bias;
}

// The faulting load is the first instruction, so at the fault [rsp] is the return address: the handler "returns" 0xBAD.
__declspec(noinline) int fault_read(volatile int* p) { return *p; }

LONG CALLBACK veh(EXCEPTION_POINTERS* e) {
    if (!g_ctl.veh_on) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = e->ExceptionRecord->ExceptionCode;
    if (c == EXCEPTION_ACCESS_VIOLATION) {
        CONTEXT* x = e->ContextRecord;
        x->Rip = *(DWORD64*)x->Rsp; x->Rsp += 8; x->Rax = 0xBAD;
        g_ctl.handled++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (c == 0xE0000001) { g_ctl.handled++; return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) void exceptions(void) {
    uint32_t m = g_ctl.mode;
    if (!m) return;
    g_ctl.mode = 0;
    if (m == 1) fault_read((volatile int*)0);
    else if (m == 2) RaiseException(0xE0000001, 0, 0, NULL);
    else if (m == 3) OutputDebugStringA("rmtarget: hello from OutputDebugString\n");
    else if (m == 4) { g_ctl.veh_on = 0; fault_read((volatile int*)0x10); }
    else if (m == 5) LoadLibraryA("version.dll");   // a module the program does not import: a load at run time
}

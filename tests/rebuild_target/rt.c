/* tests/rebuild_target/rt.c — the module tests/rebuild_link.sh decompiles, emits, relinks and loads.
 * No CRT (clang -nostdlib, entry DllMain); it has what a relink has to keep:
 *   - a table of function pointers and a vtable in .rdata, pointers to strings, a pointer in .data to a vtable (DIR64 relocations)
 *   - static initialisers in .CRT$XC* sections that DllMain runs between the begin and end markers (section order)
 *   - a zero-initialised global (.bss), an import (GetCurrentProcessId) and exports by name and by ordinal
 * rt_selftest() returns a bit per check; 0x1F = all hold. */
typedef int (*op_t)(int, int);
typedef void (*init_t)(void);
struct obj;
struct vt { int (*get)(struct obj *); int (*set)(struct obj *, int); };
struct obj { const struct vt *vt; int v; };

__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);

static int op_add(int a, int b) { return a + b; }
static int op_mul(int a, int b) { return a * b; }
static int op_sub(int a, int b) { return a - b; }
static int o_get(struct obj *o) { return o->v; }
static int o_set(struct obj *o, int x) { o->v = x; return x; }

const op_t g_ops[3] = { op_add, op_mul, op_sub };
const char *const g_names[3] = { "add", "mul", "sub" };
const struct vt g_vt = { o_get, o_set };
struct obj g_obj = { &g_vt, 5 };
int g_init;

static void init_a(void) { g_init += 40; }
static void init_b(void) { g_init += 2; }
#define XC(part) __attribute__((section(".CRT$XC" part), used))
XC("A") init_t xc_begin[1] = { 0 };
XC("U") init_t xc_a = init_a;
XC("U") init_t xc_b = init_b;
XC("Z") init_t xc_end[1] = { 0 };

__declspec(dllexport) int rt_selftest(void) {
    int r = 0;
    if (g_ops[0](2, 3) == 5 && g_ops[1](2, 3) == 6 && g_ops[2](5, 3) == 2) r |= 1;
    g_obj.vt->set(&g_obj, 7);
    if (g_obj.vt->get(&g_obj) == 7 && g_obj.vt == &g_vt) r |= 2;
    if (g_init == 42) r |= 4;
    if (g_names[1][0] == 'm' && g_names[2][2] == 'b') r |= 8;
    if (GetCurrentProcessId() != 0) r |= 16;
    return r;
}
__declspec(dllexport) int rt_by_ordinal(int x) { return g_ops[1](x, 2); }

int __stdcall DllMain(void *h, unsigned long reason, void *reserved) {
    if (reason == 1) for (init_t *p = xc_begin; p < xc_end; ++p) if (*p) (*p)();
    return 1;
}

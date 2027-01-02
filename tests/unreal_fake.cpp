// A tiny stand-in for an Unreal game: the records UnrealHeaderTool writes for 8 classes, 8 structs and 8 enums, in the form of
// one engine version (-DUE=500, 501, 505 or 507; 999 is a form no engine has). Built by tests/unreal.sh; only ever read, never run.
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64;
typedef void* (*Fn)();
#define OBJ 0x45u
#define KEEP extern "C" __declspec(noinline)
struct Info { void* inner; void* outer; u32 size, hash; };

struct Base { const char* name; const char* rep; u64 flags; u32 gen, obj; };
#if UE == 500
struct Prop : Base { int dim; int off; Fn type, type2; };
struct Bool : Base { int dim; u32 elem; u64 outer; void (*set)(void*); };
#define PROPF(n, k, o, t, f) { { n, 0, f, k, OBJ }, 1, o, t, 0 }
#define BOOL(n, sz, f) { { n, 0, 5, 0x0C, OBJ }, 1, 1, sz, f }
#elif UE == 501
struct Prop : Base { int dim; Fn setter, getter; int off; Fn type, type2; };
struct Bool : Base { int dim; Fn setter, getter; u32 elem; u64 outer; void (*set)(void*); };
#define PROPF(n, k, o, t, f) { { n, 0, f, k, OBJ }, 1, 0, 0, o, t, 0 }
#define BOOL(n, sz, f) { { n, 0, 5, 0x0C, OBJ }, 1, 0, 0, 1, sz, f }
#elif UE == 999
struct Prop : Base { u32 dim, pad; Fn getter; Fn type, type2; u64 more; int off; };
struct Bool : Base { u32 dim, pad; u64 outer; u32 elem; void (*set)(void*); };
#define PROPF(n, k, o, t, f) { { n, 0, f, k, OBJ }, 0, 7, 0, t, 0, 3, o }
#define BOOL(n, sz, f) { { n, 0, 5, 0x0C, OBJ }, 0, 7, sz, 1, f }
#else
struct Prop : Base { Fn setter, getter; u16 dim, off; Fn type, type2; };
struct Bool : Base { Fn setter, getter; u16 dim, elem, outer; void (*set)(void*); };
#define PROPF(n, k, o, t, f) { { n, 0, f, k, OBJ }, 0, 0, 1, o, t, 0 }
#define BOOL(n, sz, f) { { n, 0, 5, 0x0C, OBJ }, 0, 0, 1, 1, sz, f }
#endif
#define PROP(n, k, o, t) PROPF(n, k, o, t, 5)
#define PARM(n, k, o, t) PROPF(n, k, o, t, 0x80)
typedef const Base* const* Props;
struct FuncLink { Fn make; const char* name; };
struct EnumVal { const char* name; long long value; };
#if UE < 503
struct ClassP { Fn staticClass; const char* config; const void* cpp; const Fn* deps; const FuncLink* funcs; Props props; const void* ifaces; int nDeps, nFuncs, nProps, nIfaces; u32 flags; };
struct StructP { Fn outer, super; void* ops; const char* name; u64 size, align; Props props; int n; u32 obj, flags; };
struct EnumP { Fn outer, display; const char* name; const char* cpp; const EnumVal* vals; int n; u32 obj; u8 flags, form; };
struct FuncP { Fn outer, super; const char* name; const char* owning; const char* delegate; u64 size; Props props; int n; u32 obj, flags; };
#define CLASSPN(sc, cpp, deps, fn, pr, np, nf) { sc, 0, cpp, deps, fn, pr, 0, 1, nf, np, 0, 0x80u }
#define STRUCTP(n, sz, al, pr, np) { Package, 0, 0, n, sz, al, pr, np, OBJ, 0x200u }
#define ENUMPN(n, c, v, k) { Package, 0, n, c, v, k, OBJ, 0, 2 }
#define FUNCP(o, n, pr, np) { o, 0, n, 0, 0, 16, pr, np, OBJ, 0x04020401u }
#else
struct ClassP { Fn staticClass; const char* config; const void* cpp; const Fn* deps; const FuncLink* funcs; Props props; const void* ifaces; u32 counts, flags; };
struct StructP { Fn outer, super; void* ops; const char* name; Props props; u16 n, size; u8 align; u32 obj, flags; };
struct EnumP { Fn outer, display; const char* name; const char* cpp; const EnumVal* vals; u32 obj; short n; u8 flags, form; };
#if UE < 506
struct FuncP { Fn outer, super; const char* name; const char* owning; const char* delegate; Props props; u16 n, size; u32 obj, flags; };
#define FUNCP(o, n, pr, np) { o, 0, n, 0, 0, pr, np, 16, OBJ, 0x04020401u }
#else
struct FuncP { Fn outer, super; const char* name; Props props; u16 n, size; u32 obj, flags; };
#define FUNCP(o, n, pr, np) { o, 0, n, pr, np, 16, OBJ, 0x04020401u }
#endif
#define CLASSPN(sc, cpp, deps, fn, pr, np, nf) { sc, 0, cpp, deps, fn, pr, 0, 1u | (u32)(nf) << 4 | (u32)(np) << 15, 0x80u }
#define STRUCTP(n, sz, al, pr, np) { Package, 0, 0, n, pr, np, sz, al, OBJ, 0x200u }
#define ENUMPN(n, c, v, k) { Package, 0, n, c, v, OBJ, k, 0, 2 }
#endif
#define ENUMP(n, c, v) ENUMPN(n, c, v, 3)
#define CLASSP(sc, cpp, deps, fn, pr, np) CLASSPN(sc, cpp, deps, fn, pr, np, 1)

volatile int sink;
KEEP void ConstructUClass(void*& out, const ClassP& p) { sink = 1; out = (void*)&p; }
KEEP void ConstructUScriptStruct(void*& out, const StructP& p) { sink = 2; out = (void*)&p; }
KEEP void ConstructUEnum(void*& out, const EnumP& p) { sink = 3; out = (void*)&p; }
KEEP void ConstructUFunction(void*& out, const FuncP& p) { sink = 4; out = (void*)&p; }
KEEP void ConstructUPackage(void*& out, const int& p) { sink = 5; out = (void*)&p; }
KEEP void GetPrivateStaticClassBody(const wchar_t* pkg, const wchar_t* name, void*& out, void (*reg)(), u32 size, u32 align, u32 flags) { sink = (int)(size + align + flags); out = (void*)name; (void)pkg; reg(); }
KEEP void Natives() { sink = 9; }
Info gPkg; extern const int gPkgP; const int gPkgP = 7;
KEEP void* Package() { if (!gPkg.outer) ConstructUPackage(gPkg.outer, gPkgP); return gPkg.outer; }

// the way Microsoft's compiler writes them: the record in rdx, then the slot in rcx, then the call
#define MAKE(fn, slot, call, rec) extern "C" __declspec(noinline) __attribute__((naked)) void* fn() { \
  asm("subq $0x28, %%rsp\n movq %c0(%%rip), %%rax\n testq %%rax, %%rax\n jne 1f\n leaq %c1(%%rip), %%rdx\n leaq %c0(%%rip), %%rcx\n callq %c2\n" \
      "movq %c0(%%rip), %%rax\n 1: addq $0x28, %%rsp\n retq" :: "i"(&slot), "i"(&rec), "i"(&call)); }

#ifndef OWN_TYPES      // tests/typediff_fake.cpp brings its own
// one class, struct, enum and function each. S = sizeof(class): different for every one, so a mixed-up record shows.
#define ONE(N, S) \
  void* gPriv##N; Info gCls##N, gStr##N, gEnu##N; void* gFun##N; const int kCpp##N = 1; \
  KEEP void* Static##N() { if (!gPriv##N) GetPrivateStaticClassBody(L"/Script/Fake", L"" #N, gPriv##N, Natives, S, 8, 0x80); return gPriv##N; } \
  KEEP void* MakeS##N(); KEEP void* MakeE##N(); KEEP void* MakeF##N(); KEEP void* MakeC##N(); \
  KEEP void SetBit##N(void* p) { ((u8*)p)[S - 8] |= 4; } \
  const Prop cA##N = PROP("Health", 3, 0x40, 0), cB##N = PROP("Target", 0x12, 0x48, Static##N), \
    cC##N = PROP("Scores", 0x0A, 0, 0), cD##N = PROP("Scores", 0x16, 0x50, 0), cE##N = PROP("Info", 0x19, 0x60, MakeS##N); \
  const Bool cF##N = BOOL("bActive", S, SetBit##N); \
  const Prop cG##N = PROP("Counts", 3, 8, 0), cH##N = PROP("Counts_Key", 0x14, 0, 0), cI##N = PROP("Counts", 0x17, 0x78, 0); \
  const Base* const cP##N[] = { &cA##N, &cB##N, &cC##N, &cD##N, &cE##N, &cG##N, &cH##N, &cI##N, &cF##N }; \
  const Prop sA##N = PROP("X", 0x0B, 0, 0), sB##N = PROP("Y", 0x0B, 8, 0), sC##N = PROP("Tag", 0x14, 16, 0); \
  const Base* const sP##N[] = { &sA##N, &sB##N, &sC##N }; \
  const Prop fA##N = PARM("Amount", 0x0A, 0, 0), fB##N = PARM("Who", 0x12, 8, Static##N); \
  const Base* const fP##N[] = { &fA##N, &fB##N }; \
  const FuncP fQ##N = FUNCP(MakeC##N, "Hit" #N, fP##N, 2); \
  MAKE(MakeF##N, gFun##N, ConstructUFunction, fQ##N) \
  const FuncLink fL##N[] = { { MakeF##N, "Hit" #N } }; const Fn dep##N[] = { Package }; \
  const ClassP cQ##N = CLASSP(Static##N, &kCpp##N, dep##N, fL##N, cP##N, 9); \
  MAKE(MakeC##N, gCls##N.outer, ConstructUClass, cQ##N) \
  const StructP sQ##N = STRUCTP(#N "Info", 24, 8, sP##N, 3); \
  MAKE(MakeS##N, gStr##N.inner, ConstructUScriptStruct, sQ##N) \
  const EnumVal eV##N[] = { { "E" #N "::Low", 0 }, { "E" #N "::High", 1 }, { "E" #N "::Max", 7 } }; \
  const EnumP eQ##N = ENUMP("E" #N, "E" #N, eV##N); \
  MAKE(MakeE##N, gEnu##N.inner, ConstructUEnum, eQ##N)
ONE(Alpha, 0xE0) ONE(Bravo, 0xF0) ONE(Cargo, 0x100) ONE(Delta, 0x110) ONE(Eagle, 0x120) ONE(Ivory, 0x130) ONE(Gamma, 0x140) ONE(Hotel, 0x150)

struct ClassRow { Fn outer, inner; const wchar_t* name; Info* info; u32 size, hash; u64 pad; };
struct TypeRow { Fn outer; const wchar_t* name; Info* info; u32 size, hash; };
#define CR(N) { MakeC##N, Static##N, L"U" #N, &gCls##N, 8, 9, 0 },
#define SR(N) { MakeS##N, L"" #N "Info", &gStr##N, 8, 9 },
#define ER(N) { MakeE##N, L"E" #N, &gEnu##N, 8, 9 },
#define ALL(M) M(Alpha) M(Bravo) M(Cargo) M(Delta) M(Eagle) M(Ivory) M(Gamma) M(Hotel)
extern const ClassRow kClasses[] = { ALL(CR) }; extern const TypeRow kStructs[] = { ALL(SR) }; extern const TypeRow kEnums[] = { ALL(ER) };
extern "C" __declspec(dllexport) const void* Registrations(int i) { return i == 0 ? (const void*)kClasses : i == 1 ? (const void*)kStructs : kEnums; }
#endif

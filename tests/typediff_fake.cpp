// Two builds of one small Unreal game for tests/typediff.sh: without NEW the old one, with -DNEW the new one. The record forms are
// those of tests/unreal_fake.cpp. Every difference between the two is listed, with its grade, in tests/typediff.py.
#define OWN_TYPES
#include "unreal_fake.cpp"
#ifdef NEW
#define PICK(o, n) n
#else
#define PICK(o, n) o
#endif
#define COUNT(a) (sizeof(a) / sizeof(*a))
// class N of S bytes on top of SUPER; its properties (p##N) and functions (l##N) stand before it
#define CLASS(N, S, SUPER) void* gPriv##N; Info gCls##N; const int kCpp##N = 1; \
  KEEP void* Static##N() { if (!gPriv##N) GetPrivateStaticClassBody(L"/Script/Fake", L"" #N, gPriv##N, Natives, S, 8, 0x80); return gPriv##N; } \
  const Fn dep##N[] = { SUPER }; const ClassP cQ##N = CLASSPN(Static##N, &kCpp##N, dep##N, l##N, p##N, COUNT(p##N), COUNT(l##N)); MAKE(MakeC##N, gCls##N.outer, ConstructUClass, cQ##N)
#define STRUCT(N, S) Info gStr##N; const StructP sQ##N = STRUCTP(#N, S, 8, p##N, COUNT(p##N)); MAKE(MakeS##N, gStr##N.inner, ConstructUScriptStruct, sQ##N)
#define ENUM(N) Info gEnu##N; const EnumP eQ##N = ENUMPN(#N, #N, v##N, COUNT(v##N)); MAKE(MakeE##N, gEnu##N.inner, ConstructUEnum, eQ##N)
#define FUNC(C, N) void* gFun##C##N; extern "C" void* MakeC##C(); const FuncP fQ##C##N = FUNCP(MakeC##C, #N, a##C##N, COUNT(a##C##N)); MAKE(MakeF##C##N, gFun##C##N, ConstructUFunction, fQ##C##N)
#define PROPS(N, ...) const Base* const p##N[] = { __VA_ARGS__ }
#define ONEFUNC(N) const Prop x##N = PARM("Amount", 0x0A, 0, 0); const Base* const a##N##Use[] = { &x##N }; FUNC(N, Use) const FuncLink l##N[] = { { MakeF##N##Use, "Use" } };
#define P(v, n, k, o, t) const Prop v = PROP(n, k, o, t);
enum { Int = 3, Int64 = 4, Float = 0x0A, Object = 0x12 };

// ---- not changed
#define SAME(N, S) P(s1##N, "Health", Int, 0x40, 0) P(s2##N, "Speed", Float, 0x44, 0) PROPS(N, &s1##N, &s2##N); ONEFUNC(N) CLASS(N, S, Package)
SAME(Alpha, 0x50) SAME(Bravo, 0x58) SAME(Cargo, 0x60) SAME(Delta, 0x68) SAME(Eagle, 0x70)
#define SAMES(N, S) P(t1##N, "X", Float, 0, 0) P(t2##N, "Y", Float, 4, 0) PROPS(N, &t1##N, &t2##N); STRUCT(N, S)
SAMES(AlphaInfo, 8) SAMES(BravoInfo, 16) SAMES(CargoInfo, 24) SAMES(DeltaInfo, 32) SAMES(EagleInfo, 40) SAMES(GammaInfo, 48)
#define SAMEE(N) const EnumVal v##N[] = { { #N "::Low", 0 }, { #N "::High", 1 } }; ENUM(N)
SAMEE(EAlpha) SAMEE(EBravo) SAMEE(ECargo) SAMEE(EDelta) SAMEE(EEagle) SAMEE(EGamma)

// ---- a class with another name, and one that uses it
#define NAMED(N) P(n1, "First", Int, 0x40, 0) P(n2, "Second", Float, 0x44, 0) P(n3, "Third", Int64, 0x48, 0) P(n4, "Fourth", Int, 0x50, 0) PROPS(N, &n1, &n2, &n3, &n4); ONEFUNC(N) CLASS(N, 0x60, Package)
#ifdef NEW
NAMED(Modern)
#define StaticNamed StaticModern
#else
NAMED(Ancient)
#define StaticNamed StaticAncient
#endif
P(w1, "Friend", Object, 0x40, StaticNamed) PROPS(Holder, &w1); ONEFUNC(Holder) CLASS(Holder, 0x48, Package)

// ---- Mover: a new field pushes Health, a flag goes to another bit, Lives has another type, Gone goes, Stamina has another name
KEEP void BitA(void* p) { ((u8*)p)[0x70] |= 1; } KEEP void BitB(void* p) { ((u8*)p)[0x70] |= PICK(2, 8); }
P(m1, "Armor", Int, 0x40, 0) P(m2, "Health", Int, PICK(0x40, 0x44), 0) P(m3, "Shield", Int, 0x48, 0) P(m4, "Lives", PICK(Int, Float), 0x50, 0)
P(m5, "Gone", Float, 0x54, 0) P(m6, PICK("Stamina", "Vigour"), Int64, 0x58, 0) P(m7, "Mana", Int, 0x60, 0)
const Bool m8 = BOOL("bSteady", 0x78, BitA), m9 = BOOL("bFlying", 0x78, BitB);
const Prop h1 = PARM("Amount", PICK(Float, Int), 0, 0), h2 = PARM("Who", Object, 8, StaticNamed);
const Base *const aMoverHit[] = { &h1, &h2 }, *const aMoverKeep[] = { &h2 }, *const aMoverJump[] = { &h1 }, *const aMoverFly[] = { &h1, &h2 };
FUNC(Mover, Hit) FUNC(Mover, Keep)
#ifdef NEW
PROPS(Mover, &m1, &m2, &m3, &m4, &m6, &m7, &m8, &m9);
FUNC(Mover, Fly) const FuncLink lMover[] = { { MakeFMoverHit, "Hit" }, { MakeFMoverKeep, "Keep" }, { MakeFMoverFly, "Fly" } };
#else
PROPS(Mover, &m2, &m3, &m4, &m5, &m6, &m7, &m8, &m9);
FUNC(Mover, Jump) const FuncLink lMover[] = { { MakeFMoverHit, "Hit" }, { MakeFMoverKeep, "Keep" }, { MakeFMoverJump, "Jump" } };
#endif
CLASS(Mover, 0x78, Package)

// ---- Parent grows by 8, which moves both fields of Child
P(q1, "Root", Int, 0x40, 0) P(q2, "Extra", Int64, 0x48, 0) ONEFUNC(Parent)
#ifdef NEW
PROPS(Parent, &q1, &q2);
#else
PROPS(Parent, &q1);
#endif
CLASS(Parent, PICK(0x48, 0x50), Package)
P(k1, "Ammo", Int, PICK(0x48, 0x50), 0) P(k2, "Range", Float, PICK(0x4C, 0x54), 0) PROPS(Child, &k1, &k2); ONEFUNC(Child) CLASS(Child, PICK(0x50, 0x58), MakeCParent)

// ---- one class only in the old build, one only in the new
#ifdef NEW
#define ODD Fresh
P(o1, "Sun", Int, 0x40, 0) P(o2, "Moon", Int, 0x44, 0)
PROPS(Fresh, &o1, &o2); ONEFUNC(Fresh) CLASS(Fresh, 0x48, Package)
#else
#define ODD Retired
P(o1, "Red", Float, 0x40, 0) P(o2, "Blue", Float, 0x44, 0)
PROPS(Retired, &o1, &o2); ONEFUNC(Retired) CLASS(Retired, 0x48, Package)
#endif

// ---- a struct that grows, and an enum where a value in the middle pushes the next ones and one has another name
P(z1, "Left", Float, 0, 0) P(z2, "Right", Float, 4, 0) P(z3, "Depth", Float, 8, 0)
#ifdef NEW
PROPS(Point, &z1, &z2, &z3); const EnumVal vEMode[] = { { "EMode::Idle", 0 }, { "EMode::Walk", 1 }, { "EMode::Run", 2 }, { "EMode::Swim", 3 }, { "EMode::EMode_MAX", 4 } };
const EnumVal vEKind[] = { { "EKind::Small", 0 }, { "EKind::Huge", 1 } };
#else
PROPS(Point, &z1, &z2); const EnumVal vEMode[] = { { "EMode::Idle", 0 }, { "EMode::Run", 1 }, { "EMode::Swim", 2 }, { "EMode::Dead", 9 }, { "EMode::EMode_MAX", 10 } };
const EnumVal vEKind[] = { { "EKind::Small", 0 }, { "EKind::Large", 1 } };
#endif
STRUCT(Point, PICK(8, 16)) ENUM(EMode) ENUM(EKind)

struct ClassRow { Fn outer, inner; const wchar_t* name; Info* info; u32 size, hash; u64 pad; };
struct TypeRow { Fn outer; const wchar_t* name; Info* info; u32 size, hash; };
#define CR_(N) { MakeC##N, Static##N, L"U" #N, &gCls##N, 8, 9, 0 }
#define CR(N) CR_(N)
#define SR(N) { MakeS##N, L"" #N, &gStr##N, 8, 9 }
#define ER(N) { MakeE##N, L"" #N, &gEnu##N, 8, 9 }
extern const ClassRow kClasses[] = { CR(Alpha), CR(Bravo), CR(Cargo), CR(Delta), CR(Eagle), CR(Mover), CR(Parent), CR(Child), CR(Holder), CR(ODD), CR(PICK(Ancient, Modern)) };
extern const TypeRow kStructs[] = { SR(AlphaInfo), SR(BravoInfo), SR(CargoInfo), SR(DeltaInfo), SR(EagleInfo), SR(GammaInfo), SR(Point) };
extern const TypeRow kEnums[] = { ER(EAlpha), ER(EBravo), ER(ECargo), ER(EDelta), ER(EEagle), ER(EGamma), ER(EMode), ER(EKind) };
extern "C" __declspec(dllexport) const void* Registrations(int i) { return i == 0 ? (const void*)kClasses : i == 1 ? (const void*)kStructs : kEnums; }

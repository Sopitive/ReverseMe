// tests/classes_target/cls.cpp -- classes with a KNOWN answer for tests/classes.sh (MSVC /O1 /LD; no Halo data).
// Every member is noinline so each stays a function of its own; the PDB gives the ground truth (tests/classes_target/build.sh).
#define EXPORT extern "C" __declspec(dllexport) __declspec(noinline)
#define NI __declspec(noinline)
struct Base {
    int a;
    NI Base() : a(1) {}
    NI virtual ~Base() { a = 0; }
    NI virtual int f() { return a; }
    NI virtual int g() { return a * 3; }
    NI int helper(int k) { return a + k; }              // non-virtual method
    NI int get() { return a; }
};
struct Derived : Base {
    int b;
    NI Derived() : b(7) {}
    NI ~Derived() override { b = 0; }
    NI int f() override { return b + helper(2); }
    NI virtual int h() { return step2() + 1; }
    NI int step2() { return b * 2 + get(); }            // called with this from h(), and on a stack object below
};
struct Other { int x; NI Other() : x(5) {} NI virtual void run() = 0; NI virtual ~Other() {} };
struct Multi : Derived, Other {
    int m;
    NI Multi() : m(9) {}
    NI void run() override { x += m; }
    NI int h() override { return Derived::h() + m; }
};
struct Plain { int p, q; NI void init(int v) { p = v; q = v * 2; } NI int sum() { return p + q; } };   // no vtable: only names / objects find it

EXPORT int drive_local() { Derived d; return d.f() + d.h() + d.helper(4) + d.step2(); }
EXPORT int drive_plain() { Plain pl; pl.init(3); return pl.sum(); }
EXPORT int drive_heap(int n) { Base* b = new Derived(); int r = b->f() + b->g() + n; delete b; return r; }
EXPORT int drive_multi() { Multi* m = new Multi(); m->run(); int r = m->h(); delete m; return r; }
static Derived g_obj;
EXPORT int drive_global() { return g_obj.step2() + g_obj.helper(1); }

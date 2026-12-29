// tests/devirt_target/dv.cpp -- virtual calls with a KNOWN answer for tests/devirt.sh (built with MSVC /GR /O1 /LD, no Halo data).
// Every `site_*` function holds one virtual call whose resolution the test checks.
#define EXPORT extern "C" __declspec(dllexport) __declspec(noinline)
struct Shape {                       // abstract base: area pure, sides/name overridden by some
    virtual int area() = 0;
    virtual int sides() { return 0; }
    virtual int tag() { return 7; }
    virtual int use_sides() { return sides() + 1; }   // this-typed call: family Shape/Rect/Square/Tri
    virtual int use_tag() { return tag() + 1; }       // tag is never overridden: sole Shape::tag
    virtual int use_area() { return area() + 1; }     // area: Rect / Square / Tri implementations
};
struct Rect : Shape { int area() override { return 4; } int sides() override { return 4; } };
struct Square : Rect { int area() override { return 9; } };
struct Tri : Shape { int area() override { return 3; } int sides() override { return 3; } };
struct Iface { virtual int run() = 0; virtual int stop() = 0; virtual int go() { return run() + stop(); } };
struct OnlyImpl : Iface { int run() override { return 11; } int stop() override { return 12; } };
struct Solo { virtual int f() { return 1; } virtual int g() { return f() + 2; } };   // f never overridden

EXPORT int site_local()   { Rect r; volatile int k = 0; Shape* p = &r; (void)k; return p->sides(); }        // vtable stored in the function
EXPORT int site_param(Shape* s) { return s->area(); }                                                       // unknown receiver
EXPORT int site_ctor_wrapper() { OnlyImpl o; return o.go(); }                                               // ctor then non-virtual-looking call
Shape* make_rect();
EXPORT Shape* factory() { return new Rect(); }
EXPORT int site_factory() { Shape* s = factory(); int r = s->sides(); delete s; return r; }                 // return-value vtable
EXPORT int drive(Shape* a, Iface* b, Solo* c) { return a->use_sides() + a->use_tag() + a->use_area() + b->go() + c->g(); }
EXPORT int run_all() { Rect r; Square q; Tri t; OnlyImpl o; Solo s; return drive(&r, &o, &s) + drive(&q, &o, &s) + drive(&t, &o, &s); }
EXPORT int dispatch(int i) { static int (*const tbl[3])(Shape*) = { 0, 0, 0 }; (void)tbl; return i; }

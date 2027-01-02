// tests/dwarf.sh: C++ classes, templates, namespaces, virtual and multiple inheritance
#include <map>
#include <string>
#include <vector>
#include <cstdio>
namespace app { namespace core {
enum class Mode : unsigned char { Off, On = 200 };
struct Base { virtual ~Base() {} virtual int id() const { return 1; } virtual void step(float) {} int b = 1; };
struct Other { virtual void poke() {} long o = 2; };
struct Empty {};
template <class T, int N> struct Box : Empty { T v[N]; static int made; typedef T value_type; value_type &at(int i) { return v[i]; } };
template <class T, int N> int Box<T, N>::made = 5;
class Derived final : public Base, public Other { public: int id() const override { return 2 + k; } void poke() override { ++k; } virtual int extra(Mode m, Box<int, 3> &&b) { return (int)m + b.v[1]; } protected: int k = 3; Mode mode = Mode::On; bool a : 1, c : 2; int Base::*pm = &Base::b; int (Base::*pf)() const = &Base::id; };
struct Virt : virtual Base { int v = 9; };
} }
namespace { struct Local { int x; decltype(nullptr) n; }; Local g_local{ 4, nullptr }; __attribute__((noinline)) int hidden(Local *l) { return l->x; } }
using namespace app::core; Box<double, 2> g_box; std::vector<std::string> g_names; std::map<int, Derived *> g_map; Mode g_mode;
__attribute__((noinline)) int byval(std::string s, const std::vector<int> &v) { return (int)(s.size() + v.size()); }
template <class F> __attribute__((noinline)) int call(F f) { return f(3); }
int main(int argc, char **argv) { Derived d; Virt v; Base *b = argc > 1 ? (Base *)&v : &d; g_map[argc] = &d; g_names.push_back(argv[0]); g_box.at(0) = argc;
  auto lam = [&](int k) { return k + argc + b->id(); }; printf("%d\n", call(lam) + byval("x", { 1, 2 }) + hidden(&g_local) + d.extra(g_mode, {}) + Box<int, 3>::made); return 0; }

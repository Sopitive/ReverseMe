// Template fixture: many instantiations of a few class templates with different element
// types and sizes, every member __declspec(noinline), linked /OPT:NOICF so each instantiation
// keeps its own copy. Built by tests/templ/fixture/build.sh with MSVC 14.29; the PDB's public
// symbols are the ground truth (truth.py in this directory).
#include <cstdio>
#include <cstring>
#include <cstddef>

struct S8 { int a, b; };
struct S12 { int a, b, c; };
struct S24 { double a, b, c; };
struct S40 { int v[10]; };
struct S88 { char c[88]; };

namespace fx {

template <class T, int N> struct Stack {
    T items[N]; int n;
    __declspec(noinline) void push(const T& v) { if (n >= N) { std::puts("stack full"); return; } items[n++] = v; }
    __declspec(noinline) T pop() { if (n <= 0) { std::puts("stack empty"); return items[0]; } return items[--n]; }
    __declspec(noinline) T* at(int i) { return (i >= 0 && i < n) ? &items[i] : 0; }
    __declspec(noinline) size_t bytes() const { size_t s = 0; for (int i = 0; i < n; ++i) s += sizeof(T); return s + sizeof(items) / (N ? N : 1); }
    __declspec(noinline) void clear() { std::memset(items, 0, sizeof(items)); n = 0; }
    __declspec(noinline) int find(const T& v) const { for (int i = 0; i < n; ++i) if (!std::memcmp(&items[i], &v, sizeof(T))) return i; return -1; }
};

template <class T, int N> struct Ring {
    T buf[N]; int head, tail;
    __declspec(noinline) void put(const T& v) { buf[head] = v; head = (head + 1) % N; if (head == tail) tail = (tail + 1) % N; }
    __declspec(noinline) bool get(T& out) { if (head == tail) return false; out = buf[tail]; tail = (tail + 1) % N; return true; }
    __declspec(noinline) int count() const { return (head - tail + N) % N; }
};

template <class T> struct Counter {
    T total; int n;
    __declspec(noinline) void add(const T& v) { total = total + v; ++n; }
    __declspec(noinline) T mean() const { return n ? total / n : total; }
};

template <class T> __declspec(noinline) T clamp3(T v, T lo, T hi) { return v < lo ? lo : (v > hi ? hi : v); }

struct Shape { virtual ~Shape() {} virtual int sides() const = 0; };
template <int K> struct Poly : Shape {
    int sides() const override { return K; }
    __declspec(noinline) int sum(int x) const { int s = 0; for (int i = 0; i < K; ++i) s += x * (i + 1); return s; }
};

} // namespace fx

template <class S> __declspec(noinline) int drive_stack(S& s, int seed) {
    int r = 0; typename std::remove_reference<decltype(s.items[0])>::type v = s.items[0];
    for (int i = 0; i < seed % 5 + 2; ++i) { s.push(v); r += s.find(v); }
    r += (int)s.bytes() + (s.at(1) ? 1 : 0); s.pop(); s.clear();
    return r;
}

namespace {
template <class T, int N> int use_stack(int seed) { fx::Stack<T, N> s; std::memset(&s, 0, sizeof s); return drive_stack(s, seed); }
template <class T, int N> int use_ring(int seed) { fx::Ring<T, N> r; std::memset(&r, 0, sizeof r); T v; std::memset(&v, 0, sizeof v); for (int i = 0; i < seed % 7 + 1; ++i) r.put(v); T o; r.get(o); return r.count(); }
template <class T> int use_counter(int seed, T v) { fx::Counter<T> c = {}; for (int i = 0; i < seed % 3 + 1; ++i) c.add(v); return (int)c.mean(); }
}

extern "C" __declspec(dllexport) int fx_run(int seed) {
    int r = 0;
    r += use_stack<int, 8>(seed) + use_stack<int, 32>(seed) + use_stack<float, 16>(seed) + use_stack<double, 4>(seed) + use_stack<char, 64>(seed)
       + use_stack<short, 100>(seed) + use_stack<S12, 4>(seed) + use_stack<S12, 10>(seed) + use_stack<S24, 6>(seed) + use_stack<S40, 64>(seed) + use_stack<S88, 5>(seed)
       + use_stack<S8, 12>(seed);
    r += use_ring<int, 16>(seed) + use_ring<S12, 8>(seed) + use_ring<S40, 4>(seed) + use_ring<double, 32>(seed) + use_ring<char, 128>(seed) + use_ring<S8, 12>(seed)
       + use_ring<S24, 5>(seed) + use_ring<short, 20>(seed);
    r += use_counter<int>(seed, 3) + use_counter<float>(seed, 1.5f) + use_counter<double>(seed, 2.5) + use_counter<__int64>(seed, 7);
    r += fx::clamp3<int>(seed, 1, 9) + (int)fx::clamp3<double>(seed, 0.5, 9.5) + (int)fx::clamp3<float>((float)seed, 1.f, 5.f);
    fx::Poly<3> p3; fx::Poly<4> p4; fx::Poly<7> p7; fx::Poly<12> p12; fx::Shape* sh[4] = { &p3, &p4, &p7, &p12 };
    for (auto* s : sh) r += s->sides();
    r += p3.sum(seed) + p4.sum(seed) + p7.sum(seed) + p12.sum(seed);
    return r;
}

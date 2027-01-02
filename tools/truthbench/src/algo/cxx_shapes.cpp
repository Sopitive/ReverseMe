// truthbench: C++ classes, virtual calls, templates, exceptions (Apache-2.0, Sopitive / ReverseMe).
#include <cstdio>
#include <cstring>
#include <cmath>
#include <stdexcept>
#include <new>
#include "tb.h"

namespace tb {

class Shape {
public:
    explicit Shape(int id) : id_(id), scale_(1.0) {}
    virtual ~Shape() {}
    virtual double area() const = 0;
    virtual double perimeter() const = 0;
    virtual const char *name() const { return "shape"; }
    virtual void scale(double k) { scale_ *= k; }
    int id() const { return id_; }
protected:
    int id_;
    double scale_;
};

class Circle : public Shape {
public:
    Circle(int id, double r) : Shape(id), r_(r) {}
    double area() const override { return 3.141592653589793 * r_ * r_ * scale_ * scale_; }
    double perimeter() const override { return 2.0 * 3.141592653589793 * r_ * scale_; }
    const char *name() const override { return "circle"; }
private:
    double r_;
};

class Rect : public Shape {
public:
    Rect(int id, double w, double h) : Shape(id), w_(w), h_(h) {}
    double area() const override { return w_ * h_ * scale_ * scale_; }
    double perimeter() const override { return 2.0 * (w_ + h_) * scale_; }
    const char *name() const override { return "rect"; }
    void scale(double k) override {
        if (k <= 0.0) throw std::invalid_argument("non-positive scale");
        Shape::scale(k);
    }
protected:
    double w_, h_;
};

class Square : public Rect {
public:
    Square(int id, double s) : Rect(id, s, s) {}
    const char *name() const override { return "square"; }
};

__declspec(noinline) double total_area(Shape *const *shapes, int n)
{
    double s = 0.0;
    for (int i = 0; i < n; i++)
        s += shapes[i]->area();
    return s;
}

__declspec(noinline) const Shape *largest(Shape *const *shapes, int n)
{
    const Shape *best = nullptr;
    double ba = -1.0;
    for (int i = 0; i < n; i++) {
        double a = shapes[i]->area();
        if (a > ba) { ba = a; best = shapes[i]; }
    }
    return best;
}

__declspec(noinline) int scale_all(Shape **shapes, int n, double k)
{
    int failed = 0;
    for (int i = 0; i < n; i++) {
        try {
            shapes[i]->scale(k);
        } catch (const std::invalid_argument &) {
            failed++;
        }
    }
    return failed;
}

template <typename T, int N>
class FixedStack {
public:
    FixedStack() : n_(0) {}
    void push(const T &v) {
        if (n_ >= N) throw std::overflow_error("stack full");
        items_[n_++] = v;
    }
    T pop() {
        if (n_ == 0) throw std::underflow_error("stack empty");
        return items_[--n_];
    }
    int size() const { return n_; }
    T sum() const {
        T s = T();
        for (int i = 0; i < n_; i++) s += items_[i];
        return s;
    }
private:
    T items_[N];
    int n_;
};

template <typename T>
__declspec(noinline) T clamp_sum(const T *v, int n, T lo, T hi)
{
    T s = T();
    for (int i = 0; i < n; i++) {
        T x = v[i] < lo ? lo : (v[i] > hi ? hi : v[i]);
        s += x;
    }
    return s;
}

template <typename K, typename V, int Cap>
class SmallMap {
public:
    SmallMap() : n_(0) {}
    bool put(const K &k, const V &v) {
        for (int i = 0; i < n_; i++)
            if (keys_[i] == k) { vals_[i] = v; return false; }
        if (n_ == Cap) throw std::length_error("map full");
        keys_[n_] = k; vals_[n_] = v; n_++;
        return true;
    }
    const V *get(const K &k) const {
        for (int i = 0; i < n_; i++)
            if (keys_[i] == k) return &vals_[i];
        return nullptr;
    }
private:
    K keys_[Cap];
    V vals_[Cap];
    int n_;
};

class Resource {
public:
    explicit Resource(size_t n) : buf_(new char[n]), n_(n) { std::memset(buf_, 0, n); }
    ~Resource() { delete[] buf_; }
    Resource(const Resource &) = delete;
    Resource &operator=(const Resource &) = delete;
    char &at(size_t i) {
        if (i >= n_) throw std::out_of_range("Resource::at");
        return buf_[i];
    }
    size_t size() const { return n_; }
private:
    char *buf_;
    size_t n_;
};

__declspec(noinline) int fill_resource(size_t n, size_t upto)
{
    Resource r(n);
    int written = 0;
    try {
        for (size_t i = 0; i < upto; i++) {
            r.at(i) = (char)('a' + i % 26);
            written++;
        }
    } catch (const std::out_of_range &e) {
        std::printf("caught: %s after %d\n", e.what(), written);
        return -written;
    }
    return written;
}

struct Visitor {
    virtual ~Visitor() {}
    virtual void visit_circle(double r) = 0;
    virtual void visit_rect(double w, double h) = 0;
};

struct AreaVisitor : Visitor {
    double total = 0.0;
    int count = 0;
    void visit_circle(double r) override { total += 3.141592653589793 * r * r; count++; }
    void visit_rect(double w, double h) override { total += w * h; count++; }
};

__declspec(noinline) void dispatch(Visitor &v, int kind, double a, double b)
{
    switch (kind) {
    case 0: v.visit_circle(a); break;
    case 1: v.visit_rect(a, b); break;
    case 2: v.visit_rect(a, a); break;
    default: throw std::runtime_error("unknown kind");
    }
}

__declspec(noinline) int stack_demo(int seed)
{
    FixedStack<int, 8> st;
    int popped = 0;
    try {
        for (int i = 0; i < seed % 12; i++) st.push(i * seed);
    } catch (const std::overflow_error &) {
        popped = -1;
    }
    int s = st.sum();
    while (st.size() > 0) popped += st.pop() & 1;
    return s + popped;
}

__declspec(noinline) double map_demo(int seed)
{
    SmallMap<int, double, 6> m;
    int inserted = 0;
    for (int i = 0; i < 10; i++) {
        try {
            if (m.put((i * seed) % 7, i * 0.5)) inserted++;
        } catch (const std::length_error &) {
            break;
        }
    }
    const double *p = m.get(3);
    return p ? *p + inserted : -1.0;
}

} // namespace tb

extern "C" int tb_cxx_run(int seed)
{
    using namespace tb;
    Circle c(1, 1.5 + seed % 3);
    Rect r(2, 2.0, 3.0 + seed % 5);
    Square q(3, 4.0);
    Shape *shapes[3] = { &c, &r, &q };
    double ta = total_area(shapes, 3);
    const Shape *big = largest(shapes, 3);
    int failed = scale_all(shapes, 3, seed % 2 ? 2.0 : -1.0);
    int ints[5] = { seed, -seed, 3, 100, -7 };
    double dbl[3] = { 0.5, 1.5, 9.0 };
    int ci = clamp_sum<int>(ints, 5, -5, 50);
    double cd = clamp_sum<double>(dbl, 3, 1.0, 2.0);
    AreaVisitor av;
    int bad = 0;
    for (int k = 0; k < 4; k++) {
        try {
            dispatch(av, k, 1.0 + k, 2.0);
        } catch (const std::runtime_error &) {
            bad++;
        }
    }
    int fr = fill_resource(16, (size_t)(seed % 32));
    int sd = stack_demo(seed);
    double md = map_demo(seed);
    std::printf("%s %.2f %d %d %.2f %.2f %d %d %d %.2f\n", big ? big->name() : "-", ta, failed, ci,
                cd, av.total, bad, fr, sd, md);
    return (int)ta + failed + ci + bad + fr + sd;
}

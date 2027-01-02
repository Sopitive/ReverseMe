/* tests/dwarf.sh: C declarations of every kind the reader lays out */
#include <stdint.h>
#include <stddef.h>
enum rank { NONE, LOW = -4, HIGH = 90000 }; enum wide { W = 0x1122334455667788ll };
typedef struct { float x, y, z; } vec3; typedef struct node node; typedef int (*callback)(node *, const char *, ...);
union bits { uint32_t u; float f; unsigned char b[4]; };
struct flags { unsigned a : 3, b : 7; unsigned : 2; unsigned c : 20; int64_t d : 40; signed char e : 2; _Bool g : 1; };
struct node { node *next, *prev; vec3 at; enum rank rank; union bits bits; short grid[3][4]; double weight; struct flags flags; const char *name; void **slots; callback cb;
  struct { int lo, hi; } range; union { long l; double d; struct { char c[3]; short s; }; }; volatile int ready; long double big; int (*row)[5]; unsigned char tail[]; };
#pragma pack(1)
struct packed { char c; double d; int i : 5; short s; };
#pragma pack()
struct dup { int first; char second; };
int g_count = 3; static long g_hidden[7]; node *g_first; enum wide g_wide; union bits g_bits; struct packed g_packed; _Thread_local int g_thread = 4; ptrdiff_t g_diff; struct flags g_flags; struct dup g_dup;
__attribute__((noinline)) int add(int a, int b) { int sum = a + b; g_count += sum; return sum; }
static __attribute__((noinline)) long total(node *n, unsigned count) { long t = 0; for (unsigned i = 0; i < count; ++i) { int k = n->grid[i % 3][i % 4]; t += k + g_hidden[i % 7]; } return t; }
static inline int twice(int v) { return add(v, v) + 1; }
__attribute__((noinline)) float dot(vec3 a, vec3 *b) { return a.x * b->x + a.y * b->y + a.z * b->z; }
__attribute__((noinline)) double scale(double f, float g) { static int calls; ++calls; return f * g + calls; }
__attribute__((noinline)) struct flags give(node *n) { return n->flags; }
__attribute__((noinline)) int many(int a, int b, int c, int d, int e, int f, int g) { return a + b * c - d + e * f - g; }
int other(int); int old();
int main(int argc, char **argv) { node n = {0}; n.grid[1][2] = (short)argc; n.cb = 0; g_first = &n; n.flags.b = argc; vec3 v = {1, 2, 3};
  struct inner { int q; node *w; } in = { argc, &n }; g_diff = in.q; g_dup.first = add(twice(argc), 2);
  return (int)total(&n, 9) + twice(g_count) + (int)dot(v, &v) + (int)scale(2, 3) + give(&n).b + other(4) + many(1, 2, 3, 4, 5, 6, argc) + old(2); }

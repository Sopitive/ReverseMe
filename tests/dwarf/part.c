// tests/dwarf/part.c -- gcc splits `check` in two (check.part.0) and writes its parameters twice, in another order
#include <stdio.h>
struct st { long a, b; };
static int check(const char* path, const struct st* sb, int flag, void* unused) {
    if (sb->a == 0) return 0;
    for (int i = 0; i < 10; ++i) printf("%s %ld %d\n", path, sb->b + i, i * 3);
    puts(path); puts("x"); puts("y"); puts("z"); printf("%ld\n", sb->a * 7);
    return 0;
}
int (*keep)(const char*, const struct st*, int, void*) = check;
int main(int c, char** v) { struct st s = { c, 2 }; check(v[0], &s, 1, v); check(v[1], &s, 2, v); return keep(v[2], &s, 3, v); }

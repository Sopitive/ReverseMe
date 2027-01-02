/* the same names with another meaning: `struct dup` and `word_t` are not those of a.c */
struct dup { double first; int second[3]; }; typedef float word_t; typedef struct link { struct link *up; word_t w; } link;
static struct dup g_mine; link g_link; static int g_count2;
int other(int k) { g_mine.first = k; g_link.w = 2; g_link.up = &g_link; return k + g_mine.second[1] + ++g_count2; }
int old(k) int k; { return k; }

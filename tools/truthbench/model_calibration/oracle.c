#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned (*function)(unsigned char, unsigned char);

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    HMODULE original = LoadLibraryA(".\\original.dll");
    HMODULE rebuilt = LoadLibraryA(".\\rebuilt.dll");
    if (!original || !rebuilt) return 2;
    FILE *out = fopen("oracle.tsv", "w");
    if (!out) return 3;
    fprintf(out, "name\tdifferences\tfirst_x\tfirst_y\toriginal\trebuilt\n");
    for (int i = 0; i < atoi(argv[1]); ++i) {
        char name[32];
        snprintf(name, sizeof(name), "f%03d", i);
        function a = (function)GetProcAddress(original, name);
        function b = (function)GetProcAddress(rebuilt, name);
        if (!a || !b) return 4;
        unsigned count = 0, fx = 0, fy = 0, orig = 0, reb = 0;
        for (unsigned x = 0; x < 256; ++x)
            for (unsigned y = 0; y < 256; ++y) {
                unsigned av = a(x,y), bv = b(x,y);
                if (av != bv && count++ == 0) {
                    fx = x; fy = y; orig = av; reb = bv;
                }
            }
        fprintf(out, "%s\t%u\t%u\t%u\t%u\t%u\n", name,count,fx,fy,orig,reb);
    }
    return fclose(out) != 0;
}

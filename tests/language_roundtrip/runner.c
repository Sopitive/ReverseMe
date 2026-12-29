#include <windows.h>
#include <stdio.h>
typedef int (*one)(int);
typedef int (*two)(int, int);
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        HMODULE lib = LoadLibraryA(argv[i]);
        if (!lib) return 2;
        two price = (two)GetProcAddress(lib, "price");
        one discount = (one)GetProcAddress(lib, "discount");
        one points = (one)GetProcAddress(lib, "points");
        for (int x = -8; x <= 128; x++) {
            if (price) printf("%s price %d %d\n", argv[i], x, price(x, (x*x)%17));
            if (discount) printf("%s discount %d %d\n", argv[i], x, discount(x));
            if (points) printf("%s points %d %d\n", argv[i], x, points(x));
        }
        FreeLibrary(lib);
    }
    return 0;
}

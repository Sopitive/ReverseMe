#define API __declspec(dllexport) __attribute__((noinline))
API int price(int units, int fee) { return units * 3 + fee; }
API int discount(int total) { return total >= 50 ? total - 7 : total; }
API int points(int days) {
    int result = 0;
    for (int i = 0; i < days; i++) result += i % 4 + 1;
    return result;
}

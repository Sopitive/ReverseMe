template<int Rate> struct Plan {
    static int bill(int units, int fee) { return units * Rate + fee; }
};
extern "C" {
#define API __declspec(dllexport) __attribute__((noinline))
API int price(int units, int fee) { return Plan<3>::bill(units, fee); }
API int discount(int total) {
    constexpr int threshold = 50;
    return total < threshold ? total : total - 7;
}
API int points(int days) {
    int total = 0;
    for (int day = 0; day < days; ++day) total += 1 + day % 4;
    return total;
}
}

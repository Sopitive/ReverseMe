class Sample {
    static int bill(int qty, int fee) { return qty * 6 + fee; }
    static int tier(int x) { return x < 0 ? 0 : x > 80 ? 80 : x; }
    static int unsupported(int x) { return System.Math.Abs(x); }
    static int discount(int total) => total >= 50 ? total - 7 : total;
    static void Main() {
        for (int x = -8; x <= 128; x++) { System.Console.WriteLine(discount(x)); System.Console.WriteLine(bill(x, 3)); System.Console.WriteLine(tier(x)); }
    }
}

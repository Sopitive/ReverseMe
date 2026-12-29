public class Sample {
    static int bill(int qty, int fee) { return qty * 6 + fee; }
    static int tier(int x) { return x < 0 ? 0 : x > 80 ? 80 : x; }
    static int unsupported(int x) { return Math.abs(x); }
    static int discount(int total) { return total >= 50 ? total - 7 : total; }
    public static void main(String[] args) {
        for (int x = -8; x <= 128; x++) { System.out.println(discount(x)); System.out.println(bill(x, 3)); System.out.println(tier(x)); }
    }
}

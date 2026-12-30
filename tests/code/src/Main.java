// Main.java -- Java fixture
package fixture;

public class Main {
    public static final int RETRIES = 3;
    public static void main(String[] args) {
        System.out.println(compute(args.length));
    }
    static int compute(int n) { return n * RETRIES; }
}

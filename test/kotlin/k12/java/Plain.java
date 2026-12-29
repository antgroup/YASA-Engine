package demo;
public class Plain {
    public static int identity(int x) { return x; }
    public static int plus(int x) { return x + 2; }
    public static void main(String[] args) {
        int value = identity(7);
        plus(value);
    }
}

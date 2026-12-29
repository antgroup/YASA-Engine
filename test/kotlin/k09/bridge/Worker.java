package bridge;
public class Worker {
    public static int call(int n) {
        try {
            return EntryKt.risky(n);
        } catch (ArithmeticException ex) {
            return -1;
        } finally { EntryKt.ok(n); }
    }
}

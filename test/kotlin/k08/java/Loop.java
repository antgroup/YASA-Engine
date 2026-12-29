package loops;
public class Loop {
    static int start = EntryKt.bump(1);
    static { start *= 2; }
    int value = start;
    { value += 1; }
    Loop() { this(2); value += 1; }
    Loop(int x) { value += x; }
    int run(int limit) {
        int sum = value;
        for (int i = 0; i < limit; i++) {
            if (i == 1) continue;
            if (i == 4) break;
            sum += EntryKt.bump(i);
        }
        int j = 0;
        while (j < 2) { sum++; j++; }
        do { sum--; } while (false);
        return sum;
    }
    int guarded() {
        for (int i = 0; i < 3; i++) {
            try {
                if (i == 0) continue;
                value += EntryKt.crash(i - 1);
            } catch (ArithmeticException e) {
                break;
            } finally { value += 2; }
        }
        return value;
    }
}

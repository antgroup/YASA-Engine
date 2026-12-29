package cross;
public final class Bridge {
    public static int run(Cell cell, int amount) {
        cell.setValue(cell.getValue() + 1);
        return EntryKt.bump(cell, amount) * 2;
    }
    public static int run(Cell cell, String ignored) { return 0; }
    public static int divide(Cell c, int by) {
        try { return c.getValue() / by; }
        finally { c.setValue(12); }
    }
    public static void main(String[] args) { EntryKt.roundTrip(); }
}

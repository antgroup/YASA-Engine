package bridge;
import app.EntryKt;
import vendor.Formatter;

public final class Adapter {
    public static String render(String name) { return EntryKt.prefix(name); }
    public static String render(int count) { return Formatter.show(count); }
    public static String render(boolean unused) { return "unused"; }
}

package fields;
public class Fields {
    int value;
    static int identity(int n) { return n; }
    static int deep(int n) { return (n + 3) * (n - 1) + 7; }
    public static void main(String[] args) {
        Fields a = new Fields();
        Fields b = new Fields();
        Fields alias = a;
        a.value = identity(4);
        b.value = identity(6);
        int copy = alias.value;
        copy = deep(copy);
        alias.value = copy;
        identity(a.value);
        identity(b.value);
        int calculated = (b.value + 1) * 2;
        identity(calculated);
    }
}

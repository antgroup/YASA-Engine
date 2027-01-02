package higher
fun add(n: Int) = n + 1
fun apply(x: Int, f: (Int) -> Int): Int = f(x)
fun pass(f: (Int) -> Int) = apply(3, f)
fun maker(offset: Int): (Int) -> Int = { n -> n + offset }
fun run(): Int {
    val a = maker(4)
    val alias = a
    val x = pass(alias)
    val y = apply(f = { it * 2 }, x = 5)
    return x * 100 + y
}
fun main() { run() }

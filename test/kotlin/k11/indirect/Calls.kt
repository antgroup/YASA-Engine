package indirect
fun plus(n: Int) = n + 2
fun times(n: Int) = n * 3
fun apply(n: Int, f: (Int) -> Int) = f(n)
fun run(): Int {
    var op: (Int) -> Int = ::plus
    val x = apply(4, op)
    op = ::times
    return x * 100 + apply(4, op)
}
fun main() { run() }

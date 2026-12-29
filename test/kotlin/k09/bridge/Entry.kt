package bridge
fun risky(n: Int): Int = 12 / n
fun ok(n: Int) = n + 1
fun main() { Worker.call(0); Worker.call(3); ok(5); ok(6) }

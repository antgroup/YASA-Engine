package storage
class Box(var n: Int) {
    fun read() = n
    fun forward() = read()
}
fun mark(n: Int) = n
fun main() {
    val xs = mutableListOf(2, 3)
    val alias = xs
    alias[1] = 9
    mark(xs[0])
    mark(xs[1])
    val m = mutableMapOf("k" to 4)
    m["k"] = xs[1]
    mark(m["k"]!!)
    mark(Box(13).forward())
}

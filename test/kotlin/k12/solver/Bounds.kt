package bounds
external fun flag(): Boolean
fun mark(n: Int) = n
fun merged(flag: Boolean): Int {
    var x = 0
    if (flag) x = 3 else x = 7
    if (x < 3) mark(91)
    if (x > 7) mark(92)
    return x
}
fun count(): Int {
    var i = 0
    while (i < 1000000) { i++ }
    if (i != 1000000) mark(93)
    return i
}
fun constrained(n: Int): Int {
    if (n >= 5) {
        if (n < 5) mark(94)
        if (n < 10) mark(8)
    }
    return n
}
fun main() { merged(flag()); constrained(6) }
fun descending(): Int {
    var j = 500000
    while (j > 0) { j-- }
    if (j < 0) mark(95)
    return j
}
fun reset(n: Int): Int {
    var x = n
    if (x < 7) {
        x = 11
        if (x > 9) mark(12)
    }
    return x
}
fun stride(): Int {
    var k = 0
    while (k <= 100) { k += 7 }
    if (k != 105) mark(96)
    return k
}

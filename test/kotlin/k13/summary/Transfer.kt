package transfer
class Box(var value: Int)
fun add(x: Int, step: Int) = x + step
fun twice(x: Int) = add(step = 2, x = add(x, 2))
fun set(b: Box, n: Int) { b.value = twice(n) }
fun relay(b: Box, n: Int) { set(b, n) }
fun read(b: Box) = b.value
fun mark(n: Int) = n
external fun opaque(b: Box)
fun unknown(b: Box) {
    set(b, 2)
    opaque(b)
    if (b.value != 6) mark(84)
}
fun either(x: Int): Int {
    if (x < 5) return 3
    return 7
}
fun check(x: Int) {
    val v = either(x)
    if (v > 7) mark(94)
    if (v == 3) mark(13)
}
fun main() {
    val a = Box(1)
    val b = Box(9)
    val alias = a
    val k = twice(3)
    if (k != 7) mark(91)
    relay(alias, 6)
    val newValue = read(a)
    if (newValue == 1) mark(92)
    if (newValue == 10) mark(10)
    if (read(b) != 9) mark(93)
    mark(twice(5))
    check(3)
    guarded(input())
    order()
}
external fun input(): Int
fun guarded(x: Int) {
    if (x > 8) {
        if (x < 4) mark(95)
        mark(14)
    }
}
fun forget() {
    val a = Box(8)
    opaque(a)
    if (read(a) != 8) mark(85)
}
fun update(b: Box): Int {
    b.value = 23
    return 2
}
fun order() {
    val a = Box(8)
    val sum = add(a.value, update(a))
    if (sum == 10) mark(16)
    if (sum == 25) mark(96)
    if (a.value == 23) mark(17)
    mark(add(1, 2))
    mark(add(1, 2))
}

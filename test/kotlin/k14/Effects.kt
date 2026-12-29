package effects
class Box(var n: Int)
external fun publish(b: Box)
external fun tick(n: Int)
fun report(n: Int) { println(n) }
fun forward(b: Box) { publish(b) }
fun check(x: Int) {
    val a = Box(1)
    val b = Box(2)
    val alias = a
    report(7)
    if (a.n != 1) report(91)
    forward(alias)
    if (a.n != 1) report(11)
    if (b.n != 2) report(92)
    a.n = 4
    tick(1)
    if (a.n != 4) report(12)
    if (b.n != 2) report(93)
    if (x > 0) publish(b)
    b.n = 5
    tick(2)
    if (b.n != 5) report(13)
}
fun main() { check(1) }

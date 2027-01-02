package cross
class Cell(var value: Int)
fun bump(c: Cell, delta: Int): Int {
    c.value += delta
    return c.value
}
fun roundTrip(): Int {
    val c = Cell(5)
    val answer = Bridge.run(c, 3)
    return c.value * 100 + answer
}
fun main() { roundTrip(); recover() }
fun recover(): Int {
    val cell = Cell(7)
    return try {
        Bridge.divide(cell, 0)
    } catch (e: ArithmeticException) {
        cell.value
    }
}

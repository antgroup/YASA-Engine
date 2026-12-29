package advanced
data class Row<T>(val item: T, val score: Int = 2)
class Holder<T>(val value: T) {
    fun get(): T = value
}
fun <T> transform(value: T, f: (T) -> T): T = f(value)
fun <T : Any> identity(value: T): T = value
fun makeCounter(start: Int = 0): (Int) -> Int {
    var total = start
    return { delta -> total += delta; total }
}
fun combine(a: Int, b: Int = a + 1, c: Int = b + 1) = a * 100 + b * 10 + c
fun sum(values: List<Int>): Int {
    var result = 0
    for (v in values) result += v
    return result
}
fun data(): Int {
    val row = Row(item = 7)
    val changed = row.copy(score = 9)
    val (x, y) = changed
    return x * 100 + y * 10 + row.component2()
}
fun generic(): Int {
    val box = Holder<Int>(3)
    return transform(identity(box.get())) { it * 2 }
}
fun closures(): Int {
    val left = makeCounter()
    val right = makeCounter(start = 5)
    return left(1) * 100 + left(2) * 10 + right(1)
}
fun named(): Int {
    val next = makeCounter()
    return combine(c = next(1), a = next(1))
}
fun lists(): Int {
    val items = listOf(1, 2, 3, 4).filter { it > 1 }.map { it * 2 }
    return items.fold(0) { acc, v -> acc + v } + sum(items) + items.size + items[0]
}
fun changed(): Int {
    val values = mutableListOf(1, 2)
    val alias = values
    alias.add(3)
    var total = 0
    values.forEach { total += it }
    return total + values.sum()
}
open class Base(val x: Int = 3, val y: Int = 4)
class Child : Base(y = 8)
fun delegate(): Int {
    val child = Child()
    return child.x * 10 + child.y
}
fun shallow(): Int {
    val row = Row(mutableListOf(1))
    val another = row.copy()
    another.item.add(2)
    return row.item.sum()
}
fun keys(): Int {
    val labels = mutableMapOf("a" to 2, "b" to 3)
    labels["b"] = 7
    val unique = setOf(4, 4, 6)
    return (labels["b"] ?: 0) + (labels["missing"] ?: 1) + unique.size + unique.sum()
}
fun main() {
    delegate()
    shallow()
    keys()
    data()
    generic()
    closures()
    named()
    lists()
    changed()
    combine(4)
}

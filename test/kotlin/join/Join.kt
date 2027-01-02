package join
external fun input(): Boolean
class Cell(var value: String)
fun read(c: Cell) = c.value
fun choose(flag: Boolean): String {
    var label = "default"
    if (flag) label = "yes" else label = "no"
    return label
}
fun main() {
    val flag = input()
    choose(flag)
    val x = Cell("initial")
    val y = Cell("stable")
    if (flag) { x.value = "first" } else { x.value = "second" }
    read(x)
    read(y)
}

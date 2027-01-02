package values
class Cell(var value: Int)
fun echo(c: Cell): Cell = c
fun result(a: Int, b: Int = 3, c: Int = 5): Int = a*100 + b*10 + c
fun main() {
    val cell = Cell(1)
    val other = echo(cell)
    other.value = 6
    result(c = 7, a = cell.value)
    echo(other)
    echo(Cell(8)); echo(Cell(9))
}

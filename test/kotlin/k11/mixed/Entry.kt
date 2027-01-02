package mixed
external fun flag(): Boolean
class Box(var n: Int)
fun scale(n: Int) = n * 2
fun read(b: Box) = b.n
fun main() {
    val change = flag()
    val box = Box(0)
    val stable = Box(4)
    val alias = box
    val x = if (change) 4 else 9
    alias.n = Worker.relay(x)
    read(box)
    read(stable)
}

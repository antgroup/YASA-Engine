package flow
interface Paint { fun color(): String }
class Red : Paint { override fun color() = "red" }
class Blue : Paint { override fun color() = "blue" }
data class Box(var paint: Paint)
class Shelf(val box: Box) {
    val original = box.paint
    fun replace(p: Paint) { box.paint = p }
}
fun read(b: Box) = b.paint.color()
fun maybe(p: Paint?) = p?.let { it.color() } ?: "empty"
fun classify(p: Paint) = when (p) {
    is Red -> "warm"
    is Blue -> "cool"
    else -> "other"
}
fun onlyRed(p: Paint) = (p as? Red)?.color() ?: "miss"
fun requireColor(p: Paint?) = p!!.color()
fun main() {
    val a = Box(Red())
    val b = Box(Blue())
    val alias = a
    val shelf = Shelf(alias)
    read(a)
    read(b)
    shelf.replace(Blue())
    read(a)
    shelf.original.color()
    maybe(null)
    maybe(b.paint)
    classify(a.paint)
    onlyRed(b.paint)
    onlyRed(shelf.original)
    requireColor(shelf.original)
    a.apply { paint = Red() }.also { x -> read(x) }
    with(b) { paint.color() }
    b.run { paint.color() }
}

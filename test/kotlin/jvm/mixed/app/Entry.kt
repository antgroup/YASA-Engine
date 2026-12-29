package app
import bridge.Adapter
import vendor.Formatter

fun prefix(s: String): String = Formatter.show(s)
fun main() {
    Adapter.render("Ada")
    Adapter.render(7)
}

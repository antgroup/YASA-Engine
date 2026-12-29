package app
import util.format as render
fun greet(name: String): String = render(name)
fun count(): Int = render(7)
fun main() { greet("Ada"); count() }

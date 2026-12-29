package sample
interface Label {
    fun text(): String
    fun prefix(): String = "default"
}
abstract class Base(val name: String) : Label {
    init { record(name) }
    override fun text(): String = name
    fun text(x: Int): String = "overload"
}
class First(name: String) : Base(name) {
    constructor() : this("first") { ready() }
    override fun text(): String = super.text()
}
class Second : Base("second")
class Unrelated {
    fun text(): String = "other"
    fun main() = ready()
}

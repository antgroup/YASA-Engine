package graph
interface Missing { fun read(): String }
fun unknown(m: Missing) = m.read()
open class A { open fun label() = "a" }
open class B : A() { override fun label() = "b" }
class C : B() { override fun label() = "c" }
class D : A() { override fun label() = "d" }
fun narrow(b: B) = b.label()
fun wide(a: A) = a.label()
class Box {
    val title = prepare()
    init { finish() }
    constructor(x: String) { save(x) }
    constructor() : this("default")
}
fun prepare() = "ready"
fun finish() = "done"
fun save(x: String) = x
fun main() {
    narrow(C())
    wide(D())
    Box()
}

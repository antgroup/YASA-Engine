package diamond
interface Root { fun label(): String }
interface Left : Root { override fun label() = "left" }
interface Right : Root
class Leaf : Right, Left
class Mirror : Left, Right
open class Parent { fun label() = "parent" }
class Child : Parent(), Root
fun render(x: Root) = x.label()
fun fromLeaf(x: Leaf) = x.label()
fun fromMirror(x: Mirror) = x.label()
fun main() {
    render(Leaf())
    render(Child())
}

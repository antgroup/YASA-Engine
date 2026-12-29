package impl
import contract.Base
class Add(seed: Int): Base<Int>(seed) {
    override fun apply(x: Int) = x + seed
}
class Twice: Base<Int>(0) {
    override fun apply(x: Int) = x * 2
}
class StringOp: Base<String>("") {
    override fun apply(x: String) = x
}

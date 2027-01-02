package app
import impl.*
import contract.use
fun main() {
    use(Add(5), 3)
    use(Twice(), 3)
    use(Minus(), 3)
}

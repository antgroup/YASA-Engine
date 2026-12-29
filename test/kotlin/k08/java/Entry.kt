package loops
fun bump(x: Int) = x + 1
fun run(n: Int) = Loop().run(n)
fun main() { run(8); run(1); guarded() }
fun crash(x: Int) = 12 / x
fun guarded() = Loop().guarded()

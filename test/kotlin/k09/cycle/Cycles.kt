package cycles
fun self(x: Int): Int = self(x + 1)
fun left(): Int = right()
fun right(): Int = left()
fun caller(): Int = left()
fun safe(x: Int): Int = if (x < 1) 0 else safe(x - 1)
fun throws(x: Int): Int = if (x < 1) throw IllegalStateException("done") else throws(x - 1)
fun dead() = 0
fun main() { safe(3); return; dead() }

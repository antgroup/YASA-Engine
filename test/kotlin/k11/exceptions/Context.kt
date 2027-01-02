package ctx
fun original(): Int {
    try { throw NumberFormatException("outer") }
    catch (e: IllegalArgumentException) {
        val saved = e
        try { throw IllegalStateException("inner") }
        catch (e: IllegalStateException) { note(3) }
        throw saved
    }
}
fun note(x: Int) = x
fun cleanup(): Int {
    try { return original() }
    finally {
        try { throw ArithmeticException("cleanup") }
        catch (e: ArithmeticException) { note(5) }
    }
}
fun run(): Int {
    try { return cleanup() }
    catch (e: NumberFormatException) { return 27 }
    catch (e: RuntimeException) { return 99 }
}
fun main() { run() }

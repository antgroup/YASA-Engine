package errors
fun miss() = 99
fun signal() : Int { throw NumberFormatException("fixture") }
fun relay(): Int {
    try { return signal() }
    catch (e: IllegalStateException) { return miss() }
    catch (e: IllegalArgumentException) { witness(); throw e }
    finally { cleanup() }
}
fun witness() = 41
fun cleanup() = 1
fun recover(): Int {
    try { return relay() }
    catch (e: NumberFormatException) { return 17 }
    catch (e: RuntimeException) { return miss() }
}
fun replace(): Int {
    try { return signal() }
    finally { throw IllegalStateException("second") }
}
fun outer(): Int {
    try { return replace() }
    catch (e: NumberFormatException) { return miss() }
    catch (e: IllegalStateException) { return 23 }
}
fun main() { recover(); outer() }

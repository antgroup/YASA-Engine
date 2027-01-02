package resume
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine
class Trace(var value: Int)
suspend fun step(x: Int): Int = suspendCoroutine { k -> k.resume(x + 1) }
suspend fun fail(): Int = suspendCoroutine { k -> k.resumeWithException(IllegalArgumentException("sample")) }
suspend fun work(t: Trace): Int {
    try {
        t.value = step(t.value)
        try {
            fail()
        } catch (e: IllegalArgumentException) {
            t.value += 2
            throw e
        } finally {
            t.value *= 3
        }
    } catch (e: RuntimeException) {
        return t.value
    } finally {
        t.value += 4
    }
    return 0
}
suspend fun pending(t: Trace): Int {
    try {
        return suspendCoroutine { _ -> }
    } finally { t.value = 999 }
}
suspend fun main() {
    val t = Trace(2)
    twice()
    work(t)
    step(t.value)
    pending(t)
    step(777)
}
suspend fun twice(): Int = try {
    suspendCoroutine { k -> k.resume(1); k.resume(2) }
} catch (e: IllegalStateException) { 42 }

package timers
import kotlinx.coroutines.*
fun mark(n: Int) = n
fun main() {
    runBlocking {
        val slow = withTimeoutOrNull(50L) {
            val child = async { try { delay(500); mark(91) } finally { mark(3) } }
            child.await()
        }
        mark(slow ?: 7)
        val fast = withTimeoutOrNull(500L) { delay(5); 11 }
        mark(fast ?: 92)
        try { withTimeout(30L) { delay(500); mark(93) } }
        catch (e: TimeoutCancellationException) { mark(13) }
        val zero = withTimeoutOrNull(0L) { mark(94) }
        mark(zero ?: 17)
        try { withTimeout(40L) { withTimeoutOrNull(400L) { delay(500); mark(95) }; mark(96) } }
        catch (e: TimeoutCancellationException) { mark(21) }
    }
}

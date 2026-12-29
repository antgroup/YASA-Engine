package tie
import kotlinx.coroutines.*
fun mark(x: Int) = x
fun main() {
    runBlocking {
        val result = withTimeoutOrNull(10L) {
            val task = async { delay(10); 31 }
            task.await()
        }
        mark(result ?: 37)
    }
}

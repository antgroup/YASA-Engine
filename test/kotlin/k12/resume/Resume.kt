package resumed
import kotlin.coroutines.*
import kotlinx.coroutines.*
fun mark(n: Int) = n
suspend fun bump(x: Int): Int { delay(4); return x + 1 }
fun main() {
    runBlocking {
        val x = suspendCoroutine<Int> { c -> launch { delay(5); c.resume(17) } }
        mark(x)
        val job = async { delay(2); 23 }
        val other = async { bump(30) }
        mark(other.await())
        mark(job.await())
    }
}

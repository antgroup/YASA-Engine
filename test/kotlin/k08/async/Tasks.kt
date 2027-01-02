package tasks
import kotlinx.coroutines.*
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
class Counter(var value: Int)
fun mark(v: Int) = v
fun main() {
    runBlocking {
        val c = Counter(1)
        val job = launch {
            try { delay(1000); c.value = 999 }
            finally { c.value += 2 }
        }
        yield()
        job.cancel()
        job.join()
        mark(c.value)
        val a = async { delay(10); c.value + 4 }
        val b = async { delay(2); 5 }
        mark(a.await() + b.await())
        val x = suspendCoroutine<Int> { k -> launch { delay(3); k.resume(11) } }
        mark(x)
        val early = launch { c.value = 888 }
        early.cancel()
        early.join()
        mark(c.value)
        supervisorScope {
            val broken = async<Int> { delay(1); throw IllegalArgumentException("fixture") }
            try { broken.await() } catch (e: IllegalArgumentException) { mark(23) }
        }
    }
}

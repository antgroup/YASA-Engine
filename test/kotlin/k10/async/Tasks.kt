package jobs
import kotlinx.coroutines.*
fun mark(x: Int) = x
fun main() {
    runBlocking {
        val a = async { delay(4); 6 }
        val b = async { delay(2); 9 }
        val alias = a
        mark(b.await() + alias.await())
        val child = launch { delay(3); mark(7) }
        child.join()
        supervisorScope {
            val bad = async<Int> { throw IllegalStateException("test") }
            try { bad.await() } catch (e: IllegalStateException) { mark(11) }
        }
    }
}

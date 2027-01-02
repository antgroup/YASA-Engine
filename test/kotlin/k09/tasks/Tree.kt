package tree
import kotlinx.coroutines.*
class State(var flags: Int)
fun checkValue(n: Int) = n
suspend fun leaf(n: Int): Int { delay(3); return n + 1 }
suspend fun middle(n: Int): Int {
    val v = leaf(n)
    return leaf(v) * 2
}
suspend fun blocked(s: State) {
    try { delay(10000); s.flags = 900 }
    finally { s.flags += 1 }
}
fun main() {
    runBlocking {
        val s = State(0)
        val parent = launch {
            launch { blocked(s) }
            try { delay(20000); s.flags = 800 }
            finally { s.flags += 10 }
        }
        yield()
        yield()
        parent.cancel()
        parent.join()
        checkValue(s.flags)
        val deferred = async {
            val a = async { middle(3) }
            val b = async { leaf(6) }
            a.await() + b.await()
        }
        checkValue(deferred.await())
        val monitor = launch {
            launch { delay(4); s.flags += 100 }
        }
        monitor.join()
        checkValue(s.flags)
        try {
            coroutineScope {
                launch {
                    launch { blocked(s) }
                    launch { delay(5); throw IllegalStateException("fixture") }
                    try { delay(10000) }
                    finally { s.flags += 20 }
                }
            }
        } catch (ex: IllegalStateException) {
            checkValue(s.flags)
        }
    }
}

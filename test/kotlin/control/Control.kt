package control
fun dead() = "dead"
fun live() = "live"
fun cleaned() = "cleaned"
fun loop(): Int {
    var i = 0
    var sum = 0
    while (i < 8) {
        i++
        if (i == 2) continue
        if (i == 5) break
        sum += i
    }
    do { sum++ } while (false)
    return sum
}
fun pick(flag: Boolean): String {
    if (flag && live() == "live") return "yes"
    return "no"
    dead()
}
fun recover(): String {
    try {
        throw IllegalStateException("bad")
    } catch (e: IllegalStateException) {
        return live()
    } finally { cleaned() }
}
fun count(): Int {
    var n = 0
    for (i in 1..3) { n += i }
    return n
}
fun assertNull(p: String?): String {
    return try { p!! } catch (e: NullPointerException) { "caught" }
}
fun main() {
    assertNull(null)
    loop()
    pick(false)
    recover()
    count()
}

package demo
fun String.mark(): String = this
fun fallback(): String = "none"
fun display(value: String?): String = value?.mark() ?: fallback()
fun main() { display(null); display("Ada") }

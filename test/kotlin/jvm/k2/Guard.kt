package modern
fun accept(s: String) = s
fun dispatch(value: Any): String = when (value) {
    is String if value.isNotEmpty() -> accept(value)
    else -> "empty"
}
fun main() { dispatch("ready"); dispatch(""); dispatch(42) }

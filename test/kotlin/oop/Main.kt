package sample
fun record(message: String) = message
fun ready() = "ok"
fun render(x: Label) = x.text()
fun prefix(x: Label) = x.prefix()
fun main() {
    val first = First()
    render(first)
    prefix(first)
    Second().text()
    first.text(1)
}

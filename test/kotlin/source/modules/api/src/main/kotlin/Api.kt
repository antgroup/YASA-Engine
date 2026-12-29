package contract
interface Op<T> { fun apply(x: T): T }
abstract class Base<T>(val seed: T) : Op<T>
fun use(op: Op<Int>, value: Int) = op.apply(value)

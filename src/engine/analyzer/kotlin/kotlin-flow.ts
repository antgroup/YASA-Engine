import ValueFlow from './value-flow'
import { Observations } from '../common/value-observations'
import { parents } from './typed-flow'
import CheckerValues from './checker-values'
import Coroutines from './coroutines'
import Frame from './frame'
import Limit from './limit'
import Jump from './jump'
import Instance from './instance'
import { unit, unknown } from './values'

const runtimeException = 'java.lang.RuntimeException'
const exceptionType = 'java.lang.Exception'
const throwable = 'kotlin.Throwable'
// Bounded path exploration over UAST. The structural graph stays intact if a
// path is cut short. No JVM user code, host property access or dynamic eval.
/** Serialize references without recursively walking cyclic fields.
 * @param v Analyzed value
 * @returns {any} Result of the analysis step
 */
function describe(v: any): any {
  if (v?.lambda) return { state: 'closure', line: v.lambda.loc.start.line }
  if (v instanceof Map || v instanceof Set) return { state: v instanceof Map ? 'map' : 'set', size: v.size }
  if (Array.isArray(v)) return { state: 'list', size: v.length }
  if (v instanceof Instance) return `${v.type}#${v.id}`
  if (typeof v === 'symbol') return { state: v.description }
  return v
}
const operations: Record<string, (a: any, b: any) => any> = {
  '+': (a, b) => a + b,
  '-': (a, b) => a - b,
  '*': (a, b) => a * b,
  '/': (a, b) => (b === 0 ? unknown : Math.trunc(a / b)),
  '%': (a, b) => (b === 0 ? unknown : a % b),
  '==': (a, b) => a === b,
  '!=': (a, b) => a !== b,
  '===': (a, b) => a === b,
  '!==': (a, b) => a !== b,
  '<': (a, b) => a < b,
  '>': (a, b) => a > b,
  '<=': (a, b) => a <= b,
  '>=': (a, b) => a >= b,
}
/** Evaluate supported primitive operations with JVM Int wrapping.
 * @param op Operator
 * @param a Left operand
 * @param b Right operand
 * @returns {any} Result of the analysis step
 */
function compute(op: string, a: any, b: any) {
  if (a === unknown || b === unknown || !Object.hasOwnProperty.call(operations, op)) return unknown
  if ((a instanceof Instance || b instanceof Instance) && !['===', '!=='].includes(op)) {
    if (a === null || b === null) return operations[op](a, b)
    return unknown
  }
  const result = operations[op](a, b)
  if (typeof result === 'string' && result.length > 16384) throw new Limit('string budget')
  if (op === '*') return Math.imul(a, b)
  return typeof result === 'number' ? new Int32Array([result])[0] : result
}
/** Explore one choice sequence using fresh heap and stack state.
 */
class Path {
  calls: any[] = []

  scheduler = new Coroutines()

  trace?: ValueFlow

  checkerValues = new CheckerValues()

  describe = describe

  statics = new Map<string, Instance>()

  /** Set JVM zero values before field initializers run.
   * @param obj Storage
   * @param owner Declaring class
   * @param shared Static storage
   */
  defaults(obj: Instance, owner: string, shared: boolean) {
    for (const field of this.classes.get(owner)?._meta.javaFields ?? []) {
      if (field.shared !== shared) continue
      let value: any = null
      if (field.type === 'boolean') value = false
      if (['byte', 'short', 'int', 'long', 'char', 'float', 'double'].includes(field.type)) value = 0
      obj.fields.set(field.name, value)
    }
  }

  /** Initialize a Java class once per path, including recursive access.
   * @param owner Class name
   * @returns {Instance} Static storage
   */
  initialize(owner: string): Instance {
    const current = this.statics.get(owner)
    if (current) return current
    const obj = new Instance(`${owner}$static`, 0, [])
    this.statics.set(owner, obj)
    this.defaults(obj, owner, true)
    const base = this.classes.get(owner)?._meta.kotlinSupers?.[0]?.split('<')[0]
    if (this.classes.get(base)?._meta.javaFields) this.initialize(base)
    const key = `${owner}.<clinit>()`
    if (this.symbols.has(key)) this.invoke(key, obj, [])
    return obj
  }

  suspension: any[] = []

  continuations = new Map<object, { state: string; value: any }>()

  paused = false

  writes: any[] = []

  steps = 0

  depth = 0

  allocated = 0

  choices: boolean[] = []

  /** Initialize a replay of a branch prefix.
   * @param symbols Indexed callables
   * @param classes Class declarations
   * @param plan Chosen branch prefix
   * @param pending Unexplored alternatives
   * @param notices Coverage diagnostics
   * @param analyzer Owning source analyzer
   */
  constructor(
    readonly symbols: Map<string, any>,
    readonly classes: Map<string, any>,
    readonly plan: boolean[],
    readonly pending: boolean[][],
    readonly notices: Set<string>,
    readonly analyzer: any
  ) {}

  /** Schedule the other outcome of a previously unseen unknown branch.
   * @param value Input value
   * @returns {any} Result of the analysis step
   */
  choose(value: any): boolean {
    if (value !== unknown) return Boolean(value)
    const i = this.choices.length
    if (i >= this.plan.length) {
      if (this.pending.length >= 32 || i >= 64) throw new Limit('branch budget')
      this.pending.push([...this.choices, true])
    }
    const choice = this.plan[i] ?? false
    this.choices.push(choice)
    return choice
  }

  /** Close the known classifier set over source and built-in exception parents.
   * @param v Analyzed object
   * @param types Classifiers to expand
   */
  addParents(v: any, types: Set<string>) {
    if (v instanceof Instance) for (const base of v.ancestry) types.add(base)
    for (const t of types) {
      for (const parent of parents(t, this.classes)) types.add(parent)
    }
  }

  /** Test a Kotlin classifier using compiler-supplied ancestry.
   * @param v Analyzed value
   * @param type Qualified class name
   * @returns {any} Result of the analysis step
   */
  matches(v: any, type: string): any {
    if (v === unknown) return unknown
    if (v === null) return type.endsWith('?')
    const primitive: Record<string, string> = {
      string: 'kotlin.String',
      number: 'kotlin.Int',
      boolean: 'kotlin.Boolean',
    }
    const actual = v instanceof Instance ? v.type : primitive[typeof v]
    if (v instanceof Instance && v.ancestry.includes(type)) return true
    const types = new Set([actual, 'kotlin.Any'])
    if (type === 'java.lang.Throwable') type = throwable
    this.addParents(v, types)
    if (types.has(type.replace(/\?$/, ''))) return true
    if (v instanceof Instance && !this.classes.has(v.type) && !v.ancestry.length) return unknown
    return false
  }

  /** Select mutable collection entries without re-evaluating the index.
   * @param obj Collection value
   * @param index Evaluated key or offset
   * @returns {object} Entry operations
   */
  indexReference(obj: any, index: any) {
    if (obj instanceof Map) {
      if (index === unknown || index instanceof Instance) throw new Limit('unsupported map key')
      return {
        read: () => (obj.has(index) ? obj.get(index) : null),
        write: (v: any) => {
          obj.set(index, v)
        },
      }
    }
    if (!Array.isArray(obj) || !Number.isInteger(index)) throw new Limit('unsupported indexed receiver')
    if (index < 0 || index >= obj.length) throw this.failure('IndexOutOfBoundsException')
    return {
      read: () => obj[index],
      write: (v: any) => {
        obj[index] = v
      },
    }
  }

  /** Resolve an assignment receiver once before evaluating the RHS.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  reference(n: any, f: Frame) {
    const field = n.type === 'MemberAccess'
    const obj = field ? this.eval(n.object, f) : undefined
    if (field && n.computed) {
      const index = this.eval(n.property, f)
      const ref = this.indexReference(obj, index)
      return {
        read: ref.read,
        write: (v: any) => {
          ref.write(v)
          this.trace?.store(obj, JSON.stringify(index), v, f, 'index_write')
        },
      }
    }
    const key = field ? n.property.name : n.name
    let vars: Map<string, any> | undefined
    if (!field) vars = f.owner(key).vars
    else if (obj instanceof Instance) vars = obj.fields
    return {
      read: () => (vars?.has(key) ? vars.get(key) : unknown),
      write: (v: any) => {
        if (vars) {
          vars.set(key, v)
          this.trace?.store(vars, key, v, f, field ? 'field_write' : 'assign')
        } else this.notices.add('unknown write receiver')
        if (field) this.writes.push({ owner: describe(obj), field: key, value: describe(v), caller: f.caller })
      },
    }
  }

  /** Honor short circuit and Elvis evaluation order.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  binary(n: any, f: Frame): any {
    const a = this.eval(n.left, f)
    const op = n.operator
    if (op === '??') return this.choose(a === unknown ? unknown : a === null) ? this.eval(n.right, f) : a
    if (op === '&&') return this.choose(a) ? this.eval(n.right, f) : false
    if (op === '||') return this.choose(a) ? true : this.eval(n.right, f)
    if (op === 'instanceof') return this.matches(a, n.right.name)
    const b = this.eval(n.right, f)
    if ((op === '/' || op === '%') && b === 0 && Number.isInteger(a)) throw this.failure('ArithmeticException')
    return compute(op, a, b)
  }

  /** Bind arguments and consume the return at the function boundary.
   * @param target Callable signature
   * @param self Receiver
   * @param args Argument values
   * @returns {any} Result of the analysis step
   */
  invoke(target: string, self: any, args: any[]): any {
    const fn = this.symbols.get(target)
    const owner = target.split('(')[0].split('.').slice(0, -1).join('.')
    if (this.classes.get(owner)?._meta.javaFields) this.initialize(owner)
    if (!fn || fn._meta.kotlinAbstract || fn._meta.kotlinExternal) {
      this.notices.add(`external or abstract call: ${target}`)
      if (fn?._meta.kotlinExternal === 'kotlin.Boolean') return this.choose(unknown)
      return unknown
    }
    if (++this.depth > 32) throw new Limit('call depth')
    const frame = new Frame(target, self)
    fn.parameters.forEach((p: any, i: number) => {
      const fallback = () => (p.init ? this.eval(p.init, frame) : unknown)
      frame.vars.set(p.id.name, i in args ? args[i] : fallback())
      this.trace?.parameter(frame, p, i)
    })
    try {
      this.eval(fn.body, frame)
      return unit
    } catch (exit) {
      if (exit instanceof Jump && exit.kind === 'return') return exit.value
      throw exit
    } finally {
      this.depth--
    }
  }

  /** Model Kotlin standard scope functions and their result conventions.
   * @param kind Operation kind
   * @param receiver Dispatch receiver
   * @param args Argument values
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  scope(kind: string, receiver: any, args: any[], f: Frame): any {
    const lambda = args[args.length - 1]
    if (!lambda?.lambda) throw new Limit('unsupported scope argument')
    const subject = kind === 'with' ? args[0] : receiver
    const byArg = kind === 'let' || kind === 'also'
    const child = new Frame(f.caller, byArg ? lambda.frame.self : subject, lambda.frame)
    if (byArg) child.vars.set(lambda.lambda.parameters[0].id.name, subject)
    const result = this.eval(lambda.lambda.body, child)
    return kind === 'also' || kind === 'apply' ? subject : result
  }

  /** Evaluate receiver, arguments and allocation in source order.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  call(n: any, f: Frame): any {
    const m = n._meta
    const explicit = n.callee.type === 'MemberAccess'
    const receiver = explicit ? this.eval(n.callee.object, f) : f.self
    if (m.kotlinSafe && this.choose(receiver === unknown ? unknown : receiver === null)) return null
    if (m.kotlinTarget === 'kotlin.CharSequence:kotlin.text.isNotEmpty()' && typeof receiver === 'string')
      return receiver.length > 0
    const supplied = n.arguments.map((a: any) => this.eval(a, f))
    if (m.kotlinTarget.startsWith('kotlin.coroutines.suspendCoroutine(')) return this.suspend(f, n, supplied[0])
    if (/:kotlin\.coroutines\.resume(WithException)?\(/.test(m.kotlinTarget)) {
      const result = this.resume(receiver, supplied[0], m.kotlinTarget.includes('.resumeWithException('))
      this.trace?.deliver(receiver, 'resume', supplied[0], n, f.caller)
      return result
    }
    return this.boundCall(n, f, receiver, supplied)
  }

  /** Dispatch arguments to the compiler-selected model.
   * @param n Invocation
   * @param f Frame
   * @param receiver Object or implicit context
   * @param supplied Evaluated operands
   * @returns {any} Call result
   */
  boundCall(n: any, f: Frame, receiver: any, supplied: any[]): any {
    const m = n._meta
    const binding = m.kotlinBinding
    const key = m.kotlinTarget.split('(')[0].split(':').pop()
    if (
      /^kotlinx\.coroutines\.(withTimeoutOrNull|withTimeout|runBlocking|coroutineScope|supervisorScope|launch|async|yield|delay|Job\.(join|cancel)|Deferred\.(await|cancel|join)|cancelAndJoin)$/.test(
        key
      )
    ) {
      const value = this.scheduler.invoke(this, key, receiver, supplied)
      if (key.endsWith('.await')) this.trace?.receive(receiver, 'await', value, n, f)
      return value
    }
    if (binding.collection) {
      const v = this.collection(binding.collection, receiver, supplied)
      this.trace?.collection(binding.collection, v, supplied, f, receiver)
      return v
    }
    const args: any[] = []
    supplied.forEach((arg: any, i: number) => {
      args[binding?.order?.[i] ?? i] = arg
    })
    const callable = binding?.invoke ? f.get(binding.invoke) : receiver
    if (callable?.functionRef && (binding?.invoke || n.callee.property?.name === 'invoke'))
      return this.invokeSite(
        { ...n, _meta: { ...m, kotlinTarget: callable.functionRef, kotlinDispatch: 'static' } },
        f,
        unknown,
        args
      )
    if (binding?.invoke) return this.applyLambda(callable, args)
    if (binding?.generated) return this.generated(binding.generated, receiver, args)
    if (receiver?.lambda && n.callee.property?.name === 'invoke') return this.applyLambda(receiver, args)
    if (m.kotlinScope) return this.scope(m.kotlinScope, receiver, args, f)
    return this.invokeSite(n, f, receiver, args)
  }

  /** A synchronous resumption becomes observable only after the registration block exits.
   * @param frame Caller
   * @param node Suspension site
   * @param block Continuation registration
   * @returns {any} Resumed value
   */
  suspend(frame: Frame, node: any, block: any): any {
    const token = {}
    const slot = { state: 'pending', value: unknown as any }
    this.continuations.set(token, slot)
    const event = { caller: frame.caller, line: node.loc.start.line, state: 'pending' }
    this.suspension.push(event)
    try {
      this.applyLambda(block, [token])
    } catch (exit) {
      event.state = 'aborted'
      throw exit
    }
    if (slot.state === 'pending') this.scheduler.drain(() => slot.state !== 'pending')
    event.state = slot.state
    if (slot.state === 'pending') {
      this.paused = true
      throw new Jump('suspended')
    }
    this.trace?.receive(token, 'suspend_result', slot.value, node, frame)
    if (slot.state === 'failed') throw new Jump('throw', slot.value)
    return slot.value
  }

  /** Omit coroutine traces on synchronous paths.
   * @returns {Array|undefined} Recorded suspension events
   */
  events() {
    return this.suspension.length ? this.suspension : undefined
  }

  /** Enforce single completion of a continuation.
   * @param token Continuation identity
   * @param value Result or exception
   * @param failed Exceptional completion
   * @returns {symbol} Unit
   */
  resume(token: object, value: any, failed: boolean) {
    const slot = this.continuations.get(token)
    if (!slot) throw new Limit('unknown continuation')
    if (slot.state !== 'pending') throw this.failure('IllegalStateException')
    slot.state = failed ? 'failed' : 'resumed'
    slot.value = value
    return unit
  }

  /** Publish source call checkpoints and retain the matching post-call context.
   * @param node Bound invocation
   * @param frame Caller
   * @param target Resolved source symbol
   * @param receiver Dispatch receiver
   * @param args Values in declaration order
   * @returns {Function} Completion notifier
   */
  startCall(node: any, frame: Frame, target: string, receiver: any, args: any[]) {
    const manager = this.analyzer.checkerManager
    const fn = this.symbols.get(target)
    const state = { caller: frame.caller, choices: this.choices }
    const info = {
      pairByCallId: true,
      ...this.checkerValues.info(node, fn, frame.caller, target, receiver, args),
      analyzer: this.analyzer,
      state,
    }
    this.trace?.begin(node, frame, target, info.callInfo)
    manager?.checkAtFunctionCallBefore(this.analyzer, frame, node, state, info)
    return (value: any, error?: any) => {
      let exit = error ? 'limited' : 'return'
      if (error instanceof Jump) exit = error.kind
      const result = error ? error.value : value
      const wrapped = this.checkerValues.wrap(result, node, frame.caller)
      this.trace?.end(node, frame, wrapped, error)
      manager?.checkAtFunctionCallAfter(this.analyzer, frame, node, state, {
        ...info,
        exit,
        res: value,
        ret: error ? undefined : wrapped,
        thrown: error ? wrapped : undefined,
        exception: error?.value,
      })
    }
  }

  /** Record a resolved call and bind the constructed receiver.
   * @param n Call site
   * @param f Caller frame
   * @param receiver Evaluated receiver
   * @param args Supplied arguments in declaration order
   * @returns {any} Function result or allocation
   */
  invokeSite(n: any, f: Frame, receiver: any, args: any[]): any {
    const m = n._meta
    const explicit = n.callee.type === 'MemberAccess'
    const target = this.dispatch(m, receiver)
    if (!target) return unknown
    const allocation = m.kotlinDispatch === 'new'
    if (allocation) receiver = new Instance(target.split('.<init>')[0], ++this.allocated, m.kotlinAncestry ?? [])
    if (allocation) for (const base of [...receiver.ancestry].reverse()) this.defaults(receiver, base, false)
    const event: any = { caller: f.caller, line: n.loc.start.line, column: n.loc.start.column, target }
    if (receiver instanceof Instance && (explicit || allocation || m.kotlinDispatch))
      event.receiver = describe(receiver)
    if (this.symbols.get(target)?._meta.kotlinSuspend) event.suspend = true
    this.calls.push(event)
    const finish = this.startCall(n, f, target, receiver, args)
    let failure: any
    let value: any
    try {
      const result = this.crossing(event, receiver, args)
      value = allocation ? receiver : result
      event.result = describe(value)
      return value
    } catch (exit) {
      failure = exit
      throw exit
    } finally {
      finish(value, failure)
    }
  }

  /** Record how control transfers back across a Java/Kotlin source boundary.
   * @param event Resolved call
   * @param receiver Dispatch receiver
   * @param args Bound parameters
   * @returns {any} Normal completion value
   */
  crossing(event: any, receiver: any, args: any[]): any {
    const source = this.symbols.get(event.caller)?.loc.sourcefile
    const dest = this.symbols.get(event.target)?.loc.sourcefile
    if (!source || !dest || source.endsWith('.java') === dest.endsWith('.java'))
      return this.invoke(event.target, receiver, args)
    const from = source.endsWith('.java') ? 'java' : 'kotlin'
    const to = from === 'java' ? 'kotlin' : 'java'
    const edge: any = { from, to, entry: this.symbols.get(event.target).loc.start.line }
    event.boundary = edge
    try {
      const value = this.invoke(event.target, receiver, args)
      edge.exit = 'return'
      return value
    } catch (exit) {
      edge.exit = exit instanceof Jump ? exit.kind : 'limited'
      if (exit instanceof Jump && exit.value instanceof Instance) edge.exception = exit.value.type
      throw exit
    }
  }

  /** Apply a function value against its captured lexical scope.
   * @param closure Saved function and frame
   * @param args Supplied parameters
   * @returns {any} Final expression
   */
  applyLambda(closure: any, args: any[]): any {
    if (closure?.functionRef) return this.invoke(closure.functionRef, unknown, args)
    if (!closure?.lambda) throw new Limit('unknown function value')
    if (++this.depth > 32) throw new Limit('call depth')
    const frame = new Frame(closure.frame.caller, closure.frame.self, closure.frame)
    closure.lambda.parameters.forEach((p: any, i: number) => frame.vars.set(p.id.name, i in args ? args[i] : unknown))
    try {
      return this.eval(closure.lambda.body, frame)
    } finally {
      this.depth--
    }
  }

  /** Resolve generated members using primary constructor order.
   * @param name Compiler-selected member
   * @param receiver Data object
   * @param args Explicit overrides
   * @returns {any} Component value or shallow copy
   */
  generated(name: string, receiver: any, args: any[]): any {
    const primary = this.classes.get(receiver?.type)?._meta.kotlinPrimary
    if (!primary) throw new Limit('unknown data receiver')
    const values = primary.fields.map((field: string, i: number) => (i in args ? args[i] : receiver.fields.get(field)))
    if (/^component[0-9]+$/.test(name)) return values[Number(name.slice(9)) - 1]
    if (name !== 'copy') throw new Limit('unsupported generated method')
    const copy = new Instance(receiver.type, ++this.allocated, receiver.ancestry)
    this.invoke(primary.key, copy, values)
    return copy
  }

  /** Evaluate eager list operations on abstract values.
   * @param name Resolved standard library function
   * @param receiver List value
   * @param args Arguments in source order
   * @returns {any} Collection or aggregate
   */
  collection(name: string, receiver: any, args: any[]): any {
    if (['listOf', 'mutableListOf', 'arrayListOf', 'emptyList'].includes(name)) return [...args]

    if (['mapOf', 'mutableMapOf', 'emptyMap'].includes(name)) {
      if (args.some((pair) => !Array.isArray(pair) || pair[0] === unknown || pair[0] instanceof Instance))
        throw new Limit('unsupported map key')
      return new Map(args)
    }
    if (['setOf', 'mutableSetOf', 'emptySet'].includes(name)) {
      if (args.some((x) => x === unknown || x instanceof Instance)) throw new Limit('unsupported set element')
      return new Set(args)
    }
    if (receiver instanceof Map && name === 'get') return this.indexReference(receiver, args[0]).read()
    if (receiver instanceof Set && name === 'add') {
      if (args.length !== 1 || args[0] === unknown || args[0] instanceof Instance)
        throw new Limit('unsupported set element')
      const before = receiver.size
      receiver.add(args[0])
      return before !== receiver.size
    }
    return this.listOperation(name, receiver instanceof Set ? [...receiver] : receiver, args)
  }

  /** Apply eager operations, preserving the original backing array for mutable lists.
   * @param name Standard operation name
   * @param receiver Ordered elements
   * @param args Supplied arguments
   * @returns {any} Aggregate or transformed elements
   */
  listOperation(name: string, receiver: any, args: any[]): any {
    if (name === 'add' && args.length !== 1) throw new Limit('unsupported add overload')
    if (name === 'firstOrNull' && args.length) throw new Limit('unsupported predicate overload')
    if (!Array.isArray(receiver)) throw new Limit('unsupported collection receiver')
    const callback = args[args.length - 1]
    const apply = (v: any) => this.applyLambda(callback, [v])
    const ops: Record<string, () => any> = {
      map: () => receiver.map(apply),
      filter: () => receiver.filter((v) => this.choose(apply(v))),
      fold: () => receiver.reduce((acc, v) => this.applyLambda(callback, [acc, v]), args[0]),
      forEach: () => {
        receiver.forEach(apply)
        return unit
      },
      sum: () => receiver.reduce((a, b) => compute('+', a, b), 0),
      add: () => {
        receiver.push(args[0])
        return true
      },
      isEmpty: () => receiver.length === 0,
      firstOrNull: () => (receiver.length ? receiver[0] : null),
      toList: () => [...receiver],
      toMutableList: () => [...receiver],
    }
    if (!Object.hasOwnProperty.call(ops, name)) throw new Limit(`unsupported collection operation ${name}`)
    return ops[name]()
  }

  /** Select a receiver-specific implementation or explore conservative candidates.
   * @param m Compiler call metadata
   * @param receiver Dispatch receiver
   * @returns {any} Result of the analysis step
   */
  dispatch(m: any, receiver: any): string | undefined {
    let target = m.kotlinTarget
    if (m.kotlinDispatch === 'virtual') {
      target = receiver instanceof Instance ? m.kotlinImplementations[receiver.type] : undefined
      if (!target) {
        this.notices.add(`unknown dispatch: ${m.kotlinTarget}`)
        const options = m.kotlinCandidates
        if (!options.length) return undefined
        ;[target] = options
        for (let i = 1; i < options.length; i++)
          if (this.choose(unknown)) {
            target = options[i]
            break
          }
      }
    }
    return target
  }

  /** Evaluate a when subject once and select the first matching entry.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  switchValue(n: any, f: Frame): any {
    const v = this.eval(n.discriminant, f)
    for (const branch of n.cases) {
      if (!branch.test) return this.eval(branch.body, f)
      const tests = branch.test.type === 'Sequence' ? branch.test.expressions : [branch.test]
      for (const t of tests) {
        const pattern = t._meta.kotlinPattern
        const match = pattern ? this.matches(v, t.name) : compute('==', v, this.eval(t, f))
        if (this.choose(match) !== (pattern === 'not-is')) {
          if (branch._meta.kotlinGuard && !this.choose(this.eval(branch._meta.kotlinGuard, f))) break
          return this.eval(branch.body, f)
        }
      }
    }
    return unit
  }

  /** Handle local break and continue while preserving other jumps.
   * @param body Loop body
   * @param frame Iteration scope
   * @returns {any} Whether iteration can continue
   */
  loopBody(body: any, frame: Frame) {
    try {
      this.eval(body, frame)
    } catch (exit) {
      if (!(exit instanceof Jump)) throw exit
      if (exit.kind === 'break') return false
      if (exit.kind !== 'continue') throw exit
    }
    return true
  }

  /** Visit an inclusive integer range.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  range(n: any, f: Frame) {
    if (!n.right._meta.kotlinRange) {
      const iterable = this.eval(n.right, f)
      const values = iterable instanceof Set ? [...iterable] : iterable
      if (!Array.isArray(values)) throw new Limit('unknown iterable')
      for (const value of values) {
        const child = new Frame(f.caller, f.self, f)
        child.vars.set(n.value.id.name, value)
        if (!this.loopBody(n.body, child)) break
      }
      return unit
    }
    const [start, end] = n.right.expressions.map((e: any) => this.eval(e, f))
    if (!Number.isInteger(start) || !Number.isInteger(end)) throw new Limit('unknown range')
    for (let i = start; i <= end; i++) {
      const child = new Frame(f.caller, f.self, f)
      child.vars.set(n.value.id.name, i)
      if (!this.loopBody(n.body, child)) break
    }
    return unit
  }

  /** Select a matching catch and run finally on every exit.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  attempt(n: any, f: Frame): any {
    try {
      return this.eval(n.body, f)
    } catch (exit) {
      if (!(exit instanceof Jump) || exit.kind !== 'throw') throw exit
      for (const h of n.handlers) {
        if (!this.choose(this.matches(exit.value, h._meta.kotlinCatch))) continue
        const child = new Frame(f.caller, f.self, f)
        child.vars.set(h.parameter[0].id.name, exit.value)
        this.trace?.caught(child, h.parameter[0].id.name, exit, h)
        return this.eval(h.body, child)
      }
      throw exit
    } finally {
      if (!this.paused && n.finalizer) this.eval(n.finalizer, f)
    }
  }

  /** Dispatch a UAST node and charge one analysis step.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  eval(n: any, f: Frame): any {
    if (this.trace && n) return this.trace.evaluate(n, f, () => this.evaluate(n, f))
    return this.evaluate(n, f)
  }

  /** Evaluate one operation.
   * @param n Expression
   * @param f Frame
   * @returns {any} Path value
   */
  evaluate(n: any, f: Frame): any {
    if (++this.steps > 10000) throw new Limit('step budget')
    if (!n) return unit
    switch (n.type) {
      case 'Literal':
        return n.value
      case 'Identifier':
        if (n._meta.functionRef)
          return { functionRef: n._meta.functionRef, lambda: this.symbols.get(n._meta.functionRef) }
        if (n._meta.javaClass) return this.initialize(n._meta.javaClass)
        return ['this', 'super'].includes(n.name) ? f.self : f.get(n.name)
      case 'VariableDeclaration':
        f.vars.set(n.id.name, this.eval(n.init, f))
        if (n.init) this.trace?.store(f.vars, n.id.name, f.get(n.id.name), f, 'assign')
        return unit
      case 'MemberAccess':
        return this.member(n, f)
      default:
        return this.mutation(n, f)
    }
  }

  /** Read a field or a bounded list element.
   * @param n Member expression
   * @param f Caller frame
   * @returns {any} Read value
   */
  member(n: any, f: Frame): any {
    const obj = this.eval(n.object, f)
    if (n._meta.kotlinSafe && this.choose(obj === unknown ? unknown : obj === null)) return null
    if (n.computed) {
      const index = this.eval(n.property, f)
      const value = this.indexReference(obj, index).read()
      this.trace?.field(obj, JSON.stringify(index), value, f, 'index_read')
      return value
    }
    if (n.property.name === 'size') {
      if (Array.isArray(obj)) return obj.length
      if (obj instanceof Set || obj instanceof Map) return obj.size
    }
    if (!(obj instanceof Instance) || !obj.fields.has(n.property.name)) return unknown
    const result = obj.fields.get(n.property.name)
    this.trace?.field(obj.fields, n.property.name, result, f)
    return result
  }

  /** Preserve prefix and postfix results when changing a binding.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  mutation(n: any, f: Frame): any {
    switch (n.type) {
      case 'AssignmentExpression': {
        const ref = this.reference(n.left, f)
        const before = ref.read()
        const v = this.eval(n.right, f)
        ref.write(n.operator === '=' ? v : compute(n.operator[0], before, v))
        return unit
      }
      case 'UnaryExpression': {
        if (['++', '--'].includes(n.operator)) {
          const ref = this.reference(n.argument, f)
          const before = ref.read()
          const v = compute(n.operator[0], before, 1)
          ref.write(v)
          return n.isSuffix ? before : v
        }
        const v = this.eval(n.argument, f)
        if (v === unknown) return unknown
        if (n.operator === '!') return !v
        return n.operator === '-' ? -v : v
      }
      default:
        return this.expression(n, f)
    }
  }

  /** Construct a modeled Kotlin runtime exception.
   * @param name Exception class
   * @returns {Jump} Abrupt completion
   */
  failure(name: string) {
    return new Jump(
      'throw',
      new Instance(`java.lang.${name}`, ++this.allocated, [runtimeException, exceptionType, throwable])
    )
  }

  /** Preserve identity on success and return null only for a failed safe cast.
   * @param n Cast expression
   * @param f Current frame
   * @returns {any} Cast result
   */
  cast(n: any, f: Frame) {
    const value = this.eval(n.expression, f)
    if (this.choose(this.matches(value, n._meta.kotlinCast))) return value
    if (n._meta.kotlinSafe) return null
    throw this.failure('ClassCastException')
  }

  /** Evaluate nested expressions in lexical order.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  expression(n: any, f: Frame): any {
    switch (n.type) {
      case 'CastExpression':
        return this.cast(n, f)
      case 'BinaryExpression':
        return this.binary(n, f)
      case 'FunctionDefinition':
        return { lambda: n, frame: f }
      case 'NewExpression':
      case 'CallExpression':
        return this.call(n, f)
      case 'ExpressionStatement':
        return this.eval(n.expression, f)
      case 'Sequence':
      case 'ScopedStatement':
        return this.sequence(n, f)
      default:
        return this.control(n, f)
    }
  }

  /** Evaluate a block in order and bind destructuring targets once.
   * @param n Block or sequence
   * @param f Current frame
   * @returns {any} Last expression
   */
  sequence(n: any, f: Frame): any {
    if (n._meta.kotlinPair) return n.expressions.map((element: any) => this.eval(element, f))
    const child = n.type === 'Sequence' ? f : new Frame(f.caller, f.self, f)
    let value: any = unit
    for (const stmt of n.body ?? n.expressions) value = this.eval(stmt, child)
    if (n._meta.kotlinDestructure) {
      n._meta.kotlinDestructure.forEach((name: string, i: number) => {
        if (name !== '_') f.vars.set(name, this.generated(`component${i + 1}`, value, []))
      })
      return unit
    }
    if (n._meta.kotlinNotNull && this.choose(value === unknown ? unknown : value === null))
      throw this.failure('NullPointerException')
    return value
  }

  /** Propagate abrupt completion to the nearest handler.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  control(n: any, f: Frame): any {
    switch (n.type) {
      case 'ReturnStatement':
        throw new Jump('return', this.eval(n.argument, f))
      case 'ThrowStatement':
        throw new Jump('throw', this.eval(n.argument, f))
      case 'BreakStatement':
        throw new Jump('break')
      case 'ContinueStatement':
        throw new Jump('continue')
      default:
        return this.branch(n, f)
    }
  }

  /** Use a generic normal-state proof only when the runtime model has no answer.
   * @param n Conditional
   * @param f Frame
   * @returns {boolean} Selected arm
   */
  private condition(n: any, f: Frame) {
    const value = this.eval(n.test, f)
    if (value === unknown && n.loc?.start) {
      const key = [f.caller, n.loc.start.line, n.loc.start.column].join(':')
      const decision = this.analyzer.decisions?.get(key)
      if (decision !== undefined) {
        this.analyzer.pruned++
        return decision
      }
    }
    return this.choose(value)
  }

  /** Evaluate conditional statements, loops and try expressions.
   * @param n UAST node
   * @param f Evaluation frame
   * @returns {any} Result of the analysis step
   */
  branch(n: any, f: Frame): any {
    switch (n.type) {
      case 'IfStatement':
      case 'ConditionalExpression':
        return this.eval(this.condition(n, f) ? n.consequent : n.alternative, f)
      case 'SwitchStatement':
        return this.switchValue(n, f)
      case 'ForStatement': {
        const frame = new Frame(f.caller, f.self, f)
        this.eval(n.init, frame)
        while (this.choose(this.eval(n.test, frame))) {
          if (!this.loopBody(n.body, frame)) break
          this.eval(n.update, frame)
        }
        return unit
      }
      case 'WhileStatement': {
        let first = n.isPostTest
        while (first || this.choose(this.eval(n.test, f))) {
          first = false
          if (!this.loopBody(n.body, f)) break
        }
        return unit
      }
      case 'RangeStatement':
        return this.range(n, f)
      case 'TryStatement':
        return this.attempt(n, f)
      default:
        throw new Limit(`unsupported node ${n.type}`)
    }
  }
}

/** Execute one branch plan.
 * @param path Replay
 * @param root Entry
 * @param notices Diagnostics
 * @returns {string} Completion status
 */
function runPath(path: Path, root: string, notices: Set<string>) {
  let status = 'returned'
  try {
    path.invoke(root, unknown, [])
  } catch (exit) {
    if (exit instanceof Limit) {
      notices.add(exit.message)
      status = 'limited'
    } else if (exit instanceof Jump) status = exit.kind === 'suspended' ? 'suspended' : `uncaught ${exit.kind}`
    else throw exit
  }
  return status
}

/** Enumerate alternatives independently to avoid sharing mutable fields across paths.
 * @param analyzer Indexed Kotlin declarations
 * @returns {object} Bounded observations and explicit coverage limits
 */
export default function explore(analyzer: any) {
  const notices = new Set<string>()
  const paths: any[] = []
  const reached = new Set<string>()
  for (const root of analyzer.roots) {
    const entry = analyzer.symbols.get(root)
    const request = { root, icfg: analyzer.icfg, collectValues: false }
    analyzer.checkerManager?.checkAtSymbolInterpretOfEntryPointBefore(analyzer, null, entry, null, request)
    const observations = request.collectValues ? new Observations(root) : undefined
    const pending: boolean[][] = [[]]
    reached.add(root)
    while (pending.length && paths.length < 32) {
      const path = new Path(analyzer.symbols, analyzer.classes, pending.shift()!, pending, notices, analyzer)
      if (observations) path.trace = new ValueFlow(observations, paths.length, path.checkerValues)
      const status = runPath(path, root, notices)
      for (const call of path.calls) if (analyzer.symbols.has(call.target)) reached.add(call.target)
      paths.push({
        root,
        status,
        suspension: path.events(),
        jobs: path.scheduler.events(),
        choices: path.choices,
        calls: path.calls,
        writes: path.writes,
      })
    }
    if (pending.length) notices.add('path budget')
    analyzer.checkerManager?.checkAtSymbolInterpretOfEntryPointAfter(analyzer, null, entry, null, {
      root,
      valueFlow: observations?.finish(
        Boolean(pending.length) || paths.some((p) => p.root === root && p.status !== 'returned')
      ),
      paths: paths.filter((p) => p.root === root),
    })
  }
  const sites = new Map<string, Set<string>>()
  for (const path of paths)
    for (const event of path.calls) {
      if (event.result === undefined) continue
      const site = [event.caller, event.line, event.column].join(':')
      if (!sites.has(site)) sites.set(site, new Set())
      sites.get(site)!.add(JSON.stringify(event.result))
    }
  const results = Object.fromEntries(
    [...sites].map(([site, values]) => [site, [...values].sort().map((v) => JSON.parse(v))])
  )
  return {
    results,
    paths,
    pruned: analyzer.pruned || undefined,
    observed: [...reached].sort(),
    notices: [...notices].sort(),
  }
}

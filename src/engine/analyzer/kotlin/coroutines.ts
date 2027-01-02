import type ValueFlow from './value-flow'
import Frame from './frame'
import Jump from './jump'
import Limit from './limit'
import Instance from './instance'
import { unit, unknown } from './values'

interface Host {
  trace?: ValueFlow
  startCall(node: any, frame: Frame, target: string, receiver: any, args: any[]): (result: any, error?: any) => void
  symbols: Map<string, any>
  calls: any[]
  dispatch(m: any, receiver: any): string | undefined
  describe(value: any): any
  reference(n: any, f: Frame): any
  steps: number
  eval(n: any, f: Frame): any
  applyLambda(c: any, args: any[]): any
  matches(v: any, type: string): any
  choose(v: any): boolean
}
interface Task {
  host: Host
  closure: any
  parent?: number
  depends?: Task
  scope: object
  id: number
  kind: string
  body: Generator<number | Task, any, unknown>
  due: number
  order: number
  state: string
  result?: any
  failure?: Jump
}

/** Path-local single-dispatcher approximation. Time advances only at cooperative boundaries. */
export default class Coroutines {
  private tasks: Task[] = []

  private scope: object = {}

  private clock = 0

  private timer?: { deadline: number; exit: Jump; host: Host }

  private timers = 0

  private order = 0

  private ticks = 0

  private running = 0

  private current?: Task

  private nesting = 0

  trace: any[] = []

  /** Omit scheduling metadata on sequential paths.
   * @returns {Array|undefined} Recorded events
   */
  events() {
    return this.trace.length ? this.trace : undefined
  }

  /** Record observable transitions without exposing mutable task frames.
   * @param job Job
   * @param state New state
   */
  private transition(job: Task, state: string) {
    job.state = state
    this.trace.push({ job: job.id, parent: job.parent, kind: job.kind, state, time: this.clock })
  }

  /** Recognize transparent sequences around statement expressions.
   * @param node UAST node
   * @returns {boolean} Whether to enter a block
   */
  private block(node: any) {
    return (
      node.type === 'ScopedStatement' ||
      (node.type === 'Sequence' &&
        node.expressions.length === 1 &&
        !node._meta.kotlinNotNull &&
        !node._meta.kotlinDestructure)
    )
  }

  /** Suspend at direct delay/yield statements, retaining the lexical stack.
   * @param host Path evaluator
   * @param node Source node
   * @param f Lexical frame
   * @returns {Generator} Timed waits and final value
   */
  private *execute(host: Host, node: any, f: Frame): Generator<number | Task, any, unknown> {
    if (!node) return unit
    if (++host.steps > 10000) throw new Limit('coroutine step budget')
    if (this.block(node)) {
      const child = new Frame(f.caller, f.self, f)
      let value: any = unit
      for (const stmt of node.body ?? node.expressions) value = yield* this.execute(host, stmt, child)
      return value
    }
    if (node.type === 'TryStatement') return yield* this.attempt(host, node, f)
    const key = node._meta?.kotlinTarget?.split('(')[0]
    if (key === 'kotlinx.coroutines.delay' || key === 'kotlinx.coroutines.yield') {
      const delta = node.arguments.length ? host.eval(node.arguments[0], f) : 0
      if (!Number.isSafeInteger(delta)) throw new Limit('unknown coroutine delay')
      if (delta > 0 || key.endsWith('.yield')) yield delta
      return unit
    }
    return yield* this.expression(host, node, f)
  }

  /** Preserve evaluation order around a suspended operand.
   * @param host Path evaluator
   * @param node Source expression
   * @param f Frame
   * @returns {Generator} Result after resumption
   */
  private *expression(host: Host, node: any, f: Frame): Generator<number | Task, any, unknown> {
    switch (node.type) {
      case 'ExpressionStatement':
        return yield* this.execute(host, node.expression, f)
      case 'ReturnStatement': {
        const result = yield* this.execute(host, node.argument, f)
        host.trace?.suspendedReturn()
        throw new Jump('return', result)
      }
      case 'ThrowStatement':
        throw new Jump('throw', yield* this.execute(host, node.argument, f))
      case 'VariableDeclaration':
        f.vars.set(node.id.name, yield* this.execute(host, node.init, f))
        host.trace?.store(f.vars, node.id.name, f.get(node.id.name), f, 'assign', host.trace.last, node)
        return unit
      case 'IfStatement':
      case 'ConditionalExpression':
        return yield* this.execute(
          host,
          host.choose(yield* this.execute(host, node.test, f)) ? node.consequent : node.alternative,
          f
        )
      case 'CallExpression':
        return yield* this.call(host, node, f)
      case 'AssignmentExpression': {
        const ref = host.reference(node.left, f)
        const before = ref.read()
        const right = yield* this.execute(host, node.right, f)
        ref.write(
          node.operator === '='
            ? right
            : host.eval(
                {
                  type: 'BinaryExpression',
                  operator: node.operator[0],
                  left: { type: 'Literal', value: before },
                  right: { type: 'Literal', value: right },
                },
                f
              )
        )
        return unit
      }
      case 'BinaryExpression':
        return yield* this.binary(host, node, f)
      default:
        return host.eval(node, f)
    }
  }

  /** Evaluate operands across suspensions without repeating side effects.
   * @param host Evaluator
   * @param node Binary expression
   * @param f Lexical frame
   * @returns {Generator} Suspensions and value
   */
  private *binary(host: Host, node: any, f: Frame): Generator<number | Task, any, unknown> {
    const a = yield* this.execute(host, node.left, f)
    const leftOrigin = host.trace?.last
    if (node.operator === 'instanceof') return host.matches(a, node.right.name)
    if (node.operator === '&&' && !host.choose(a)) return false
    if (node.operator === '||' && host.choose(a)) return true
    if (node.operator === '??' && !host.choose(a === unknown ? unknown : a === null)) return a
    const b = yield* this.execute(host, node.right, f)
    if (['&&', '||', '??'].includes(node.operator)) return b
    return host.eval(
      {
        ...node,
        left: { type: 'Literal', value: a, origin: leftOrigin },
        right: { type: 'Literal', value: b, origin: host.trace?.last },
      },
      f
    )
  }

  /** Retain the suspended caller until an awaited child or source function finishes.
   * @param host Path evaluator
   * @param node Call
   * @param f Caller frame
   * @returns {Generator} Timed waits or a task dependency
   */
  private *call(host: Host, node: any, f: Frame): Generator<number | Task, any, unknown> {
    const explicit = node.callee.type === 'MemberAccess'
    const self = explicit ? yield* this.execute(host, node.callee.object, f) : f.self
    if (node._meta.kotlinSafe && host.choose(self === unknown ? unknown : self === null)) return null
    const values: any[] = []
    const origins: Array<ValueFlow['last']> = []
    for (const arg of node.arguments) {
      values.push(yield* this.execute(host, arg, f))
      origins.push(host.trace?.last)
    }
    const key = node._meta.kotlinTarget
    if (/^kotlinx\.coroutines\.(Deferred|Job)\.(join|await)\(/.test(key) && this.tasks.includes(self)) {
      if (this.active(self)) yield self
      if (key.includes('.join(')) return unit
      if (self.failure) throw self.failure
      host.trace?.receive(self, 'await', self.result, node, f)
      return self.result
    }
    if (host.symbols.get(key)?._meta.kotlinSuspend) {
      return yield* this.sourceCall(host, { ...node, origins }, f, self, values)
    }
    const callee = explicit ? { ...node.callee, object: { type: 'Literal', value: self } } : node.callee
    return host.eval(
      { ...node, callee, arguments: values.map((value, i) => ({ type: 'Literal', value, origin: origins[i] })) },
      f
    )
  }

  /** Enter a source-defined suspend call with paired checker notifications.
   * @param host Path evaluator
   * @param node Invocation
   * @param f Caller
   * @param self Receiver
   * @param values Source-order arguments
   * @returns {Generator} Suspend call result
   */
  private *sourceCall(
    host: Host,
    node: any,
    f: Frame,
    self: any,
    values: any[]
  ): Generator<number | Task, any, unknown> {
    const target = host.dispatch(node._meta, self)
    const fn = host.symbols.get(target!)
    if (!fn || fn._meta.kotlinAbstract) throw new Limit('unresolved suspend target')
    const args: any[] = []
    values.forEach((v, i) => {
      args[node._meta.kotlinBinding.order?.[i] ?? i] = v
    })
    const event: any = {
      caller: f.caller,
      line: node.loc.start.line,
      column: node.loc.start.column,
      target,
      suspend: true,
    }
    host.calls.push(event)
    const finish = host.startCall(node, f, target!, self, args)
    let result: any
    let failure: any
    try {
      result = yield* this.nested(host, fn, self, args)
      event.result = host.describe(result)
      return result
    } catch (exit) {
      failure = exit
      throw exit
    } finally {
      finish(result, failure)
    }
  }

  /** Model a nested suspend declaration using an independent lexical frame.
   * @param host Path evaluator
   * @param fn Bound function
   * @param self Receiver
   * @param args Supplied arguments
   * @returns {Generator} Function result
   */
  private *nested(host: Host, fn: any, self: any, args: any[]): Generator<number | Task, any, unknown> {
    if (this.nesting >= 32) throw new Limit('suspend call depth')
    this.nesting++
    const frame = new Frame(fn._meta.kotlinSymbol, self)
    try {
      for (const [i, p] of fn.parameters.entries()) {
        frame.vars.set(p.id.name, i in args ? args[i] : host.eval(p.init, frame))
        host.trace?.parameter(frame, p, i)
      }
      yield* this.execute(host, fn.body, frame)
      return unit
    } catch (exit) {
      if (exit instanceof Jump && exit.kind === 'return') return exit.value
      throw exit
    } finally {
      this.nesting--
    }
  }

  /** Determine whether completion must still be awaited.
   * @param job Task
   * @returns {boolean} Unfinished task
   */
  private active(job: Task) {
    return ['queued', 'waiting', 'joining', 'completing', 'running'].includes(job.state)
  }

  /** Wake continuations and complete parents after their final child.
   * @param job Completed child
   */
  private settle(job: Task) {
    for (const waiter of this.tasks)
      if (waiter.depends === job && waiter.state === 'joining') {
        waiter.depends = undefined
        waiter.due = this.clock
        waiter.order = ++this.order
        this.transition(waiter, 'queued')
      }
    const parent = this.tasks.find((t) => t.id === job.parent)
    if (
      job.state === 'failed' &&
      parent &&
      parent.scope === job.scope &&
      this.active(parent) &&
      parent.state !== 'running'
    ) {
      this.cancel(parent)
      parent.failure = job.failure
      this.transition(parent, 'failed')
      return
    }
    if (parent?.state === 'completing' && !this.tasks.some((t) => t.parent === parent.id && this.active(t))) {
      this.transition(parent, 'completed')
      this.settle(parent)
    }
  }

  /** Propagate cancellation to descendants before completing the owning job.
   * @param job Cancellation root
   */
  private cancel(job: Task) {
    if (!this.active(job)) return
    if (job.state === 'running') throw new Limit('running job cancellation')
    this.transition(job, 'cancelling')
    for (const child of this.tasks.filter((t) => t.parent === job.id)) this.cancel(child)
    this.step(job, true)
  }

  /** Inject cancellation into a suspended try and unwind its cleanup.
   * @param host Path evaluator
   * @param n Try statement
   * @param f Scope
   * @returns {Generator} Suspended body
   */
  private *attempt(host: Host, n: any, f: Frame): Generator<number | Task, any, unknown> {
    try {
      return yield* this.execute(host, n.body, f)
    } catch (exit) {
      if (!(exit instanceof Jump) || exit.kind !== 'throw') throw exit
      for (const h of n.handlers) {
        if (!host.choose(host.matches(exit.value, h._meta.kotlinCatch))) continue
        const child = new Frame(f.caller, f.self, f)
        child.vars.set(h.parameter[0].id.name, exit.value)
        return yield* this.execute(host, h.body, child)
      }
      throw exit
    } finally {
      if (n.finalizer) host.eval(n.finalizer, f)
    }
  }

  /** Run a ready job up to its next suspension.
   * @param job Scheduled child
   * @param cancel Cancellation request
   */
  private step(job: Task, cancel = false) {
    if (++this.ticks > 512 || this.running >= 32) throw new Limit('coroutine budget')
    const restore = job.host.trace?.activate(job)
    const previousTask = this.current
    this.current = job
    const previous = this.scope
    this.scope = job.scope
    this.running++
    this.transition(job, 'running')
    try {
      const stop = new Instance('java.util.concurrent.CancellationException', -job.id, [
        'java.lang.IllegalStateException',
        'java.lang.RuntimeException',
        'kotlin.coroutines.cancellation.CancellationException',
        'kotlinx.coroutines.CancellationException',
      ])
      const result = cancel ? job.body.throw(new Jump('throw', stop)) : job.body.next()
      if (cancel) throw new Jump('throw', stop)
      if (result.done) {
        job.result = result.value
        if (job.kind === 'async')
          job.host.trace?.deliver(job, 'task_result', job.result, job.closure.lambda, job.closure.frame.caller)
        this.transition(job, this.tasks.some((t) => t.parent === job.id && this.active(t)) ? 'completing' : 'completed')
      } else if (typeof result.value !== 'number') {
        job.depends = result.value
        this.transition(job, 'joining')
      } else {
        job.due = this.clock + result.value
        job.order = ++this.order
        this.transition(job, 'waiting')
      }
    } catch (e) {
      if (!(e instanceof Jump) || e.kind !== 'throw') throw e
      job.failure = e
      this.transition(job, cancel ? 'cancelled' : 'failed')
    } finally {
      restore?.()
      this.current = previousTask
      this.scope = previous
      this.running--
      if (!this.active(job)) this.settle(job)
    }
  }

  /** Advance virtual time in stable deadline order.
   * @param done Stop condition
   * @param deadline Optional time limit
   */
  drain(done: () => boolean, deadline = Infinity) {
    while (!done()) {
      const next = this.tasks
        .filter((j) => ['queued', 'waiting'].includes(j.state) && j.due <= deadline)
        .sort((a, b) => a.due - b.due || a.order - b.order)[0]
      const wake = next?.due ?? deadline
      if (
        this.timer &&
        this.timer.deadline <= wake &&
        (this.timer.deadline < wake || !this.timer.host.choose(unknown))
      ) {
        this.clock = Math.max(this.clock, this.timer.deadline)
        throw this.timer.exit
      }
      if (!next) break
      this.clock = Math.max(this.clock, next.due)
      this.step(next)
    }
  }

  /** Keep child failures local to their owning scope.
   * @param host Evaluator
   * @param closure Scope body
   * @param supervised Whether failures remain on deferred results
   * @returns {any} Scope value
   */
  private enter(host: Host, closure: any, supervised: boolean) {
    const parent = this.scope
    const scope = {}
    this.scope = scope
    const children = () => this.tasks.filter((j) => j.scope === scope)
    const active = (j: Task) => this.active(j)
    try {
      const value = host.applyLambda(closure, [])
      this.drain(() => !children().some(active) || (!supervised && children().some((j) => j.state === 'failed')))
      const failure = children().find((j) => j.state === 'failed')
      if (failure && !supervised) throw failure.failure!
      if (children().some(active)) throw new Limit('blocked coroutine dependency')
      return value
    } catch (exit) {
      if (exit instanceof Jump && exit.kind === 'throw') for (const job of children().filter(active)) this.cancel(job)
      throw exit
    } finally {
      this.scope = parent
    }
  }

  /** Run a structured deadline. Only its own timer can be converted to null.
   * @param host Evaluator
   * @param args Milliseconds and body
   * @param nullable Return null for local expiration
   * @returns {any} Block result or timeout
   */
  private timed(host: Host, args: any[], nullable: boolean) {
    const [ms, block] = args
    if (!Number.isSafeInteger(ms) || !block?.lambda) throw new Limit('unknown timeout duration or body')
    const parent = this.timer
    const deadline = this.clock + Math.max(0, ms)
    const exit = new Jump(
      'throw',
      new Instance('kotlinx.coroutines.TimeoutCancellationException', -1000 - ++this.timers, [
        'java.util.concurrent.CancellationException',
        'kotlin.coroutines.cancellation.CancellationException',
        'kotlinx.coroutines.CancellationException',
      ])
    )
    if (!parent || deadline < parent.deadline) this.timer = { deadline, exit, host }
    try {
      if (ms <= 0) throw exit
      return this.enter(host, block, false)
    } catch (e) {
      if (e !== exit) throw e
      this.trace.push({ kind: 'timeout', state: 'expired', time: this.clock })
      if (nullable) return null
      throw exit
    } finally {
      this.timer = parent
    }
  }

  /** Interpret a call with an exact kotlinx.coroutines owner.
   * @param host Evaluator
   * @param key Bound callable without parameters
   * @param receiver Job or deferred
   * @param args Supplied arguments
   * @returns {any} Value or modeled handle
   */
  invoke(host: Host, key: string, receiver: any, args: any[]): any {
    const name = key.split('.').pop()!
    if (name === 'withTimeout' || name === 'withTimeoutOrNull')
      return this.timed(host, args, name === 'withTimeoutOrNull')
    if (['runBlocking', 'coroutineScope', 'supervisorScope'].includes(name)) {
      return this.enter(host, args[args.length - 1], name === 'supervisorScope')
    }
    if (name === 'async' || name === 'launch') {
      const closure = args[args.length - 1]
      if (!closure?.lambda || args.length !== 1 || this.tasks.length >= 64)
        throw new Limit('unsupported coroutine builder or job budget')
      const job = {
        scope: this.scope,
        parent: this.current?.id,
        id: this.tasks.length + 1,
        kind: name,
        body: this.execute(host, closure.lambda.body, closure.frame),
        due: this.clock,
        order: ++this.order,
        state: 'queued',
      } as Task
      Object.defineProperties(job, { host: { value: host }, closure: { value: closure } })
      this.tasks.push(job)
      this.transition(job, 'queued')
      return job
    }
    return this.control(name, receiver, args)
  }

  /** Synchronize a parent with queued children.
   * @param name Operation
   * @param job Target
   * @param args Arguments
   * @returns {any} Deferred result or Unit
   */
  private control(name: string, job: Task, args: any[]) {
    if (name === 'yield') {
      const ready = this.tasks.filter((j) => ['queued', 'waiting'].includes(j.state) && j.due <= this.clock)
      for (const j of ready) if (['queued', 'waiting'].includes(j.state)) this.step(j)
      return unit
    }
    if (name === 'delay') {
      if (!Number.isSafeInteger(args[0])) throw new Limit('unknown coroutine delay')
      const end = this.clock + Math.max(0, args[0])
      if (end > this.clock) this.drain(() => false, end)
      this.clock = Math.max(end, this.clock)
      return unit
    }
    if (!this.tasks.includes(job)) throw new Limit('unknown coroutine handle')
    if (name === 'cancel' || name === 'cancelAndJoin') {
      this.cancel(job)
      return unit
    }
    this.drain(() => !this.active(job))
    if (this.active(job)) throw new Limit('cyclic coroutine wait')
    if (name === 'join') return unit
    if (job.failure) throw job.failure
    return job.result
  }
}

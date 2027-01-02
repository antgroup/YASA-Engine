import type { Observations, Point } from '../common/value-observations'
import type Frame from './frame'
import type CheckerValues from './checker-values'
import { unit } from './values'
import Jump from './jump'

type Eval = { node: any; inputs: Point[]; result?: Point }
type Invocation = {
  args: (Point | undefined)[]
  returned?: Point
  site: Eval | undefined
  target: string
  receiver?: Point
  context: string
}
const calls = ['CallExpression', 'NewExpression']

/** Track def-use edges by lexical storage and object identity, never scalar equality. */
export default class ValueFlow {
  private slots = new WeakMap<object, Map<string, Point>>()

  private stack: Eval[] = []

  last?: Point

  private channels = new WeakMap<object, Point>()

  private tasks = new WeakMap<object, { stack: Eval[]; calls: Invocation[]; last?: Point }>()

  /** Restore the task's producer stack without borrowing another task's operands.
   * @param task Resuming job
   * @returns {Function} Restore the caller after yield or completion
   */
  activate(task: object) {
    const saved = { stack: this.stack, calls: this.invocations, last: this.last }
    const local = this.tasks.get(task)
    this.stack = local?.stack ?? []
    this.invocations = local?.calls ?? []
    this.last = local?.last
    return () => {
      this.tasks.set(task, { stack: this.stack, calls: this.invocations, last: this.last })
      this.stack = saved.stack
      this.invocations = saved.calls
      this.last = saved.last
    }
  }

  /** Save the producer at successful completion or continuation delivery.
   * @param key Job or continuation identity
   * @param kind Transfer kind
   * @param value Delivered value
   * @param node Delivery site
   * @param owner Caller
   */
  deliver(key: object, kind: string, value: any, node: any, owner: string) {
    const point = this.graph.point(this.path, owner, node, kind, this.values.wrap(value, node, owner))
    this.graph.edge(this.last, point, kind)
    this.channels.set(key, point)
    this.last = point
  }

  /** Consume only the producer associated with this handle.
   * @param key Job or continuation
   * @param kind Operation
   * @param value Resumed value
   * @param node Consumer
   * @param f Scope
   */
  receive(key: object, kind: string, value: any, node: any, f: Frame) {
    const out = this.graph.point(this.path, f.caller, node, kind, this.values.wrap(value, node, f.caller))
    this.graph.edge(this.channels.get(key), out, kind)
    this.last = out
    const ctx = this.stack[this.stack.length - 1]
    if (ctx?.node === node) ctx.result = out
  }

  private invocations: Invocation[] = []

  private thrown = new WeakMap<Jump, Point>()

  /** Isolate a replay.
   * @param graph Entry observations
   * @param path Replay index
   * @param values Shared value adapter
   */
  constructor(
    private graph: Observations,
    private path: number,
    private values: CheckerValues
  ) {}

  /** Evaluate once, retaining only actually evaluated operands.
   * @param n Expression
   * @param f Frame
   * @param run Evaluator
   * @returns {any} Concrete value
   */
  evaluate(n: any, f: Frame, run: () => any) {
    const ctx: Eval = { node: n, inputs: [] }
    this.stack.push(ctx)
    try {
      const value = run()
      if (!ctx.result && value !== unit) ctx.result = this.expression(ctx, f, value)
      return value
    } catch (e) {
      if (e instanceof Jump) this.abrupt(ctx, e)
      throw e
    } finally {
      this.stack.pop()
      this.last = ctx.result
      if (ctx.result) this.stack[this.stack.length - 1]?.inputs.push(ctx.result)
    }
  }

  /** Track explicit return and throw operands separately from finally expressions.
   * @param ctx Evaluation
   * @param exit Transfer
   */
  private abrupt(ctx: Eval, exit: Jump) {
    const last = ctx.inputs[ctx.inputs.length - 1]
    if (!last) return
    const call = this.invocations[this.invocations.length - 1]
    if (ctx.node.type === 'ReturnStatement' && call) call.returned = last
    if (ctx.node.type === 'ThrowStatement') this.thrown.set(exit, last)
  }

  /** Record an expression and its direct producers.
   * @param ctx Evaluation
   * @param f Scope
   * @param value Path value
   * @returns {object} Expression observation
   */
  private expression(ctx: Eval, f: Frame, value: any) {
    const { node: n, inputs } = ctx
    const out = this.graph.point(this.path, f.caller, n, n.type, this.values.wrap(value, n, f.caller), n.name)
    if (n.origin) this.graph.edge(n.origin, out, 'resume_operand')
    else if (n.type === 'Identifier' && n.name === 'this')
      this.graph.edge(this.invocations[this.invocations.length - 1]?.receiver, out, 'receiver')
    else if (n.type === 'Identifier') this.graph.edge(this.slots.get(f.owner(n.name).vars)?.get(n.name), out, 'read')
    else if (!calls.includes(n.type)) {
      const operands = ['BinaryExpression', 'UnaryExpression', 'CastExpression'].includes(n.type)
        ? inputs
        : inputs.slice(-1)
      for (const p of operands) this.graph.edge(p, out, 'operand')
    }
    return out
  }

  /** Commit a store after evaluating its RHS.
   * @param storage Actual variable or field map
   * @param name Key
   * @param value Bound value
   * @param frame Caller
   * @param kind Operation
   * @param source Explicit producer
   * @param node Binding declaration
   */
  store(storage: object, name: string, value: any, frame: Frame, kind: string, source?: Point, node?: any) {
    const ctx = this.stack[this.stack.length - 1]
    const site = node ?? ctx?.node
    const context = this.invocations.map((item) => item.context).join('>')
    const out = this.graph.point(
      this.path,
      frame.caller,
      site,
      kind,
      this.values.wrap(value, site, frame.caller),
      name,
      context
    )
    const prior = this.slots.get(storage)?.get(name)
    const op = ctx?.node.operator
    const update = op === '++' || op === '--'
    if (update || (ctx?.node.type === 'AssignmentExpression' && op !== '=')) this.graph.edge(prior, out, 'update')
    if (update) ctx.inputs.push((ctx.node.isSuffix ? prior : out) ?? out)
    else this.graph.edge(source ?? ctx?.inputs[ctx.inputs.length - 1], out, kind)
    if (!this.slots.has(storage)) this.slots.set(storage, new Map())
    this.slots.get(storage)!.set(name, out)
  }

  /** Load a member through an alias.
   * @param storage Field map
   * @param name Member
   * @param value Loaded value
   * @param f Frame
   * @param kind Read operation
   */
  field(storage: object, name: string, value: any, f: Frame, kind = 'field_read') {
    const ctx = this.stack[this.stack.length - 1]
    const out = this.graph.point(this.path, f.caller, ctx.node, kind, this.values.wrap(value, ctx.node, f.caller), name)
    this.graph.edge(this.slots.get(storage)?.get(name), out, kind)
    if (kind === 'field_read') this.graph.edge(ctx.inputs[0], out, 'receiver')
    ctx.result = out
  }

  /** Pair actual parameters in source order with the shared call event.
   * @param n Call
   * @param frame Caller
   * @param target Callee
   * @param data Shared call data
   */
  begin(n: any, frame: Frame, target: string, data: any) {
    const ctx = this.stack[this.stack.length - 1]
    const args: Point[] = []
    const actual = data.callArgs.args
    const inputs = n.origins ?? (ctx?.node.loc === n.loc ? ctx.inputs.slice(ctx.inputs.length - actual.length) : [])
    for (const a of actual) {
      const index = n._meta.kotlinBinding?.order?.[a.index] ?? a.index
      const arg = this.graph.point(this.path, frame.caller, a.node, 'argument', a.value, String(index))
      this.graph.edge(inputs[a.index], arg, 'argument')
      args[index] = arg
    }
    const receiver = this.bindReceiver(ctx, n, frame, data)
    this.invocations.push({
      receiver,
      args,
      target,
      context: [frame.caller, n.loc.start.line, n.loc.start.column].join(':'),
      site: ctx?.node.loc === n.loc ? ctx : undefined,
    })
  }

  /** Resolve explicit and implicit receiver provenance.
   * @param ctx Evaluation
   * @param n Call
   * @param f Scope
   * @param data Invocation
   * @returns {object|undefined} Receiver
   */
  private bindReceiver(ctx: Eval, n: any, f: Frame, data: any) {
    const self = data.callArgs.receiver
    if (!self || n._meta.kotlinDispatch === 'new') return undefined
    const explicit = n.callee.type === 'MemberAccess'
    const prior = explicit ? ctx?.inputs[0] : this.invocations[this.invocations.length - 1]?.receiver
    if (!prior) return undefined
    const kind = explicit ? 'receiver' : 'implicit_receiver'
    const point = this.graph.point(this.path, f.caller, n, kind, self)
    this.graph.edge(prior, point, kind)
    return point
  }

  /** Initialize container slots from corresponding arguments.
   * @param name Library operation
   * @param result Collection
   * @param args Arguments
   * @param f Frame
   * @param receiver Original collection
   */
  collection(name: string, result: any, args: any[], f: Frame, receiver: any) {
    const ctx = this.stack[this.stack.length - 1]
    const inputs = ctx.inputs.slice(ctx.inputs.length - args.length)
    if (name === 'get') this.field(receiver, JSON.stringify(args[0]), result, f, 'index_read')
    if (name === 'add' && Array.isArray(receiver))
      this.store(receiver, JSON.stringify(receiver.length - 1), args[0], f, 'index_write')
    if (Array.isArray(result) && ['listOf', 'mutableListOf', 'arrayListOf'].includes(name))
      args.forEach((v, i) => this.store(result, JSON.stringify(i), v, f, 'index_write', inputs[i]))
    if (result instanceof Map)
      args.forEach(([key, v], i) => this.store(result, JSON.stringify(key), v, f, 'index_write', inputs[i]))
  }

  /** Bind actuals to formals, including evaluated defaults.
   * @param f Callee
   * @param p Declaration
   * @param i Formal index
   */
  parameter(f: Frame, p: any, i: number) {
    const call = this.invocations[this.invocations.length - 1]
    if (call?.target !== f.caller) return
    this.store(f.vars, p.id.name, f.get(p.id.name), f, 'parameter', call.args[i], p)
  }

  /** Preserve a suspended function's result across its return jump. */
  suspendedReturn() {
    const call = this.invocations[this.invocations.length - 1]
    if (call) call.returned = this.last
  }

  /** Associate a completed site with its own callee exit.
   * @param n Call
   * @param f Caller
   * @param value Symbolic result
   * @param error Abrupt exit
   */
  end(n: any, f: Frame, value: any, error?: any) {
    const call = this.invocations.pop()!
    if (!value) return
    const out = this.graph.point(
      this.path,
      f.caller,
      n,
      error ? 'throw' : 'call',
      value,
      call.target,
      this.invocations.map((item) => item.context).join('>')
    )
    this.graph.edge(error ? this.thrown.get(error) : call.returned, out, error ? 'exception_return' : 'return')
    if (error) this.thrown.set(error, out)
    else if (call.site) call.site.result = out
    this.last = out
  }

  /** Bind a caught exception.
   * @param f Catch scope
   * @param name Binding
   * @param exit Throw transfer
   * @param node Handler
   */
  caught(f: Frame, name: string, exit: Jump, node: any) {
    this.store(f.vars, name, exit.value, f, 'catch', this.thrown.get(exit), node)
  }
}

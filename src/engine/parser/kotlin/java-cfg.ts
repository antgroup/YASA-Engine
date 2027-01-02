/** Shared source control flow. Targets are continuation indices, including distinct
 * finally copies for normal completion, exceptions and non-local exits. */
type Targets = { ret: number; fail: number; stop?: number; again?: number }
type Instruction = { op: string; next: number[]; at: any; end: any; [key: string]: any }
/**
 *
 */
class Graph {
  nodes: Instruction[] = []

  callbacks = new Map<string, any>()

  /** Track a closure separately from the expression that creates it.
   * @param e Closure
   * @returns {string} Local symbol
   */
  closure(e: any) {
    const name = `<lambda@${e.start.line}:${e.start.column}>`
    this.callbacks.set(name, {
      ...e,
      body: [e.body],
      params: e.params.map((param: string) => ({ start: e.start, end: e.end, name: param })),
    })
    return name
  }

  /** Build ordered tests with short circuit and optional guards.
   * @param e When expression
   * @param next Successor
   * @param t Exits
   * @returns {number} Entry
   */
  when(e: any, next: number, t: Targets) {
    let rest = next
    for (const branch of [...e.entries].reverse()) {
      let yes = this.build(branch.body, next, t)
      if (!branch.tests) {
        rest = yes
        continue
      }
      if (branch.guard) yes = this.build(branch.guard, this.emit(branch, 'Guard', [yes, rest]), t)
      for (const test of [...branch.tests].reverse()) rest = this.build(test, this.emit(test, 'Case', [yes, rest]), t)
    }
    return this.build(e.subject, rest, t)
  }

  /** Allocate a graph instruction.
   * @param e Source descriptor
   * @param op Operation
   * @param next Successors
   * @param data Extra instruction fields
   * @returns {number} Node index
   */
  emit(e: any, op: string, next: number[], data: object = {}) {
    if (this.nodes.length >= 50000) throw Error('Source CFG budget exceeded')
    const id = this.nodes.push({ op, next: [...new Set(next)], at: e.start, end: e.end, ...data }) - 1
    Object.defineProperty(this.nodes[id], 'source', { value: e })
    return id
  }

  /** Resolve lexical slots supplied by javac.
   * @param e Local or parameter
   * @param op Read or write
   * @param next Successor
   * @returns {number} Node index
   */
  local(e: any, op: string, next: number) {
    const id = this.emit(e, op, [next], {
      local: e.name,
      slot: e.slot,
      alias: e.init?.kind === 'ref' ? e.init.name : undefined,
    })
    if (e.init) Object.defineProperty(this.nodes[id], 'initial', { value: e.init })
    return id
  }

  /** Evaluate operands from left to right.
   * @param items Statements or arguments
   * @param next Normal successor
   * @param t Abrupt exits
   * @returns {number} Entry
   */
  list(items: any[], next: number, t: Targets): number {
    return items.reduceRight((dest, e) => this.build(e, dest, t), next)
  }

  /** Route abrupt exits through the right copy of finally.
   * @param e Try expression
   * @param next Successor
   * @param t Outer exits
   * @returns {number} Entry
   */
  attempt(e: any, next: number, t: Targets) {
    const through = (id: number) => this.build(e.finally, id, t)
    const done = through(next)
    let failThrough = t.fail
    if (e.finally) {
      const resume = this.emit(e, 'RestoreException', [t.fail])
      failThrough = this.emit(e, 'SaveException', [through(resume)], { resume })
    }
    const inner: Targets = { ret: through(t.ret), fail: failThrough }
    if (t.stop !== undefined) inner.stop = through(t.stop)
    if (t.again !== undefined) inner.again = through(t.again)
    const handlers = e.handlers.map((h: any) => {
      const leave = this.emit(h, 'LeaveCatch', [done], { binding: h.name })
      const body = this.build(h.body, leave, inner)
      return this.emit(h, 'EnterCatch', [body], { binding: h.name, leave })
    })
    const fail = handlers.length
      ? this.emit(e, 'CatchDispatch', [...handlers, inner.fail], {
          types: e.handlers.map((h: any) => h.type),
          catchNames: e.handlers.map((h: any) => h.name),
          handlers,
          escape: inner.fail,
        })
      : inner.fail
    return this.build(e.body, done, { ...inner, fail })
  }

  /** Model backedges, updates and unlabelled jumps.
   * @param e Loop
   * @param next Successor
   * @param t Outer exits
   * @returns {number} Entry
   */
  loop(e: any, next: number, t: Targets): number {
    const branch = this.emit(e, 'ConditionalJump', [], { loop: true })
    Object.defineProperty(this.nodes[branch], 'guard', { value: e.test })
    const test = this.build(e.test, branch, t)
    const update = this.list(e.update ?? [], test, t)
    let body = this.build(e.body, update, { ...t, again: update, stop: next })
    if (e.kind === 'for') body = this.local(e, 'WriteValue', body)
    Object.assign(this.nodes[branch], { yes: body, no: next, next: [body, next] })
    if (e.post) return body
    return this.build(e.range, this.list(e.init ?? [], test, t), t)
  }

  /** Keep short-circuit branches and mutation order.
   * @param e Expression
   * @param next Successor
   * @param t Exits
   * @returns {number} Entry
   */
  operator(e: any, next: number, t: Targets): number {
    const lhs = e.left ?? e.expr
    if (['&&', '||'].includes(e.op)) {
      const rhs = this.build(e.right, next, t)
      const [yes, no] = e.op === '&&' ? [rhs, next] : [next, rhs]
      return this.build(lhs, this.emit(e, 'ConditionalJump', [yes, no], { yes, no }), t)
    }
    if (e.op === '!!') next = this.emit(e, 'NotNull', [next, t.fail])
    const write = ['=', '+=', '-=', '*=', '/=', '%=', '++', '--'].includes(e.op)
    if (write && lhs.kind === 'ref') {
      next = this.local(lhs, 'WriteValue', next)
      Object.defineProperty(this.nodes[next], 'operation', { value: e })
    }
    if (write && lhs.kind === 'member') next = this.emit(e, 'FieldWrite', [next])
    if (['/', '%', '/=', '%='].includes(e.op)) next = this.emit(e, 'Arithmetic', [next, t.fail])
    const right = this.build(e.right, next, t)
    return e.op === '=' && lhs.kind === 'ref' ? right : this.build(lhs, right, t)
  }

  /** Translate one Java control construct.
   * @param e Source node
   * @param next Fallthrough
   * @param t Exits
   * @returns {number} Entry
   */
  build(e: any, next: number, t: Targets): number {
    if (!e) return next
    switch (e.kind) {
      case 'block':
        return this.list(e.body, next, t)
      case 'if': {
        const yes = this.build(e.yes, next, t)
        const no = this.build(e.no, next, t)
        const jump = this.emit(e, 'ConditionalJump', [yes, no], { yes, no })
        Object.defineProperty(this.nodes[jump], 'guard', { value: e.test })
        return this.build(e.test, jump, t)
      }
      case 'while':
      case 'javaFor':
      case 'for':
        return this.loop(e, next, t)
      case 'break':
        return this.emit(e, 'Break', [t.stop!])
      case 'continue':
        return this.emit(e, 'Continue', [t.again!])
      case 'return':
        return this.build(e.expr, this.emit(e, 'Return', [t.ret]), t)
      case 'throw':
        return this.build(
          e.expr,
          this.emit(e, 'Throw', [t.fail], {
            thrown: e.expr?.dispatch === 'new' ? e.expr.target.split('.<init>')[0] : undefined,
            rethrow: e.expr?.kind === 'ref' ? e.expr.name : undefined,
          }),
          t
        )
      case 'try':
        return this.attempt(e, next, t)
      default:
        return this.expression(e, next, t)
    }
  }

  /** Attribute calls and local data flow.
   * @param e Source descriptor
   * @param next Successor
   * @param t Exits
   * @returns {number} Entry
   */
  expression(e: any, next: number, t: Targets): number {
    switch (e.kind) {
      case 'binary':
      case 'unary':
        return this.operator(e, next, t)
      case 'call': {
        const callbacks = e.args.filter((a: any) => a.kind === 'lambda').map((a: any) => this.closure(a))
        const call = this.emit(e, 'Call', [next, t.fail], {
          call: e.name,
          target: e.target,
          targets: e.targets,
          dispatch: e.dispatch,
          callbacks,
          normal: next,
          exceptional: t.fail,
        })
        const args = this.list(e.args, call, t)
        return this.build(e.receiver, e.safe ? this.emit(e, 'SafeCall', [args, next]) : args, t)
      }
      case 'member':
        return this.build(e.receiver, this.emit(e, 'Field', [next, t.fail]), t)
      case 'ref':
        return this.local(e, 'ReadValue', next)
      case 'local':
        return this.build(e.init, this.local(e, 'WriteValue', next), t)
      default:
        return this.extra(e, next, t)
    }
  }

  /** Preserve Kotlin-specific evaluation order.
   * @param e Source
   * @param next Successor
   * @param t Exits
   * @returns {number} Entry
   */
  extra(e: any, next: number, t: Targets): number {
    switch (e.kind) {
      case 'lambda':
        return this.emit(e, 'Closure', [next], { closure: this.closure(e) })
      case 'when':
        return this.when(e, next, t)
      case 'elvis':
        return this.build(e.left, this.emit(e, 'Elvis', [next, this.build(e.right, next, t)]), t)
      case 'index':
        return this.list([e.receiver, e.index], this.emit(e, 'Index', [next, t.fail]), t)
      case 'cast':
        return this.build(e.expr, e.safe ? next : this.emit(e, 'Cast', [next, t.fail]), t)
      case 'destructure':
        return this.build(e.init, next, t)
      case 'pair':
        return this.list([e.left, e.right], next, t)
      case 'is':
        return this.build(e.left, next, t)
      default:
        return next
    }
  }
}

/** Build a procedure and register nested closures.
 * @param fn Callable descriptor
 * @param nested Nested closures
 * @returns {Array} Entry and instructions
 */
export default function javaCFG(fn: any, nested = new Map<string, any>()) {
  const graph = new Graph()
  graph.callbacks = nested
  const entry = graph.emit(fn, 'FunctionEnter', [])
  const ret = graph.emit(fn, 'FunctionExit', [])
  const fail = graph.emit(fn, 'ExceptionalExit', [])
  let start = graph.list(fn.body, ret, { ret, fail })
  for (const p of [...fn.params].reverse()) {
    start = graph.local(p, 'WriteValue', start)
    if (p.defaultValue)
      start = graph.emit(p, 'DefaultArgument', [start, graph.build(p.defaultValue, start, { ret, fail })])
  }
  graph.nodes[entry].next = [start]
  const live = new Set([entry])
  for (const id of live) for (const dest of graph.nodes[id].next) live.add(dest)
  return graph.nodes.map((n, i) => (live.has(i) ? n : { ...n, dead: true }))
}

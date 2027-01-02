import { assume, evaluate, merge, top, type State, type Range } from './intervals'

type Aliases = Map<string, string>
type Summary = { output: Range; heap: State; invalidated: boolean; writes: Set<string> }
type Context = {
  name: string
  ir: any
  graph: any[]
  refs: Aliases
  states: State[]
  writes: Set<string>
  invalidated: boolean
}
const resultKey = (e: any) => `@${e.start.line}:${e.start.column}`
const isHeap = (k: string) => k.startsWith('#')
const heapOf = (s: State) => new Map([...s].filter(([k]) => isHeap(k)))
const encode = (s: State) =>
  Object.fromEntries([...s].sort(([a], [b]) => a.localeCompare(b)).map(([k, r]) => [k, [...r]]))
const field = (e: any, refs: Aliases) => {
  if (e?.kind === 'this') return refs.get('this')
  const base = e?.kind === 'ref' ? e.name : undefined
  return refs.get(base)
}

/** Replace calls and direct field reads by their already evaluated slots.
 * @param e Expression
 * @param refs Receiver identities
 * @returns {object} Pure interval expression
 */
function lower(e: any, refs: Aliases): any {
  if (!e) return undefined
  switch (e.kind) {
    case 'call':
      return { kind: 'ref', name: resultKey(e) }
    case 'member': {
      return { kind: 'ref', name: `read${resultKey(e)}` }
    }
    case 'binary':
      return { ...e, left: lower(e.left, refs), right: lower(e.right, refs) }
    case 'unary':
      return { ...e, expr: lower(e.expr, refs) }
    default:
      return e
  }
}

const unsupportedOps = new Set([
  'Closure',
  'CatchDispatch',
  'SafeCall',
  'Guard',
  'Case',
  'DefaultArgument',
  'Elvis',
  'Index',
  'Throw',
  'SaveException',
  'FirstActiveUse',
  'Cast',
  'NotNull',
])
const unsupported = (n: any) => n.loop || unsupportedOps.has(n.op) || n.source?.receiver?.kind === 'call'

// A must-fact: losing the marker on either predecessor widens it to top.
const privateKey = (obj: string) => `${obj}!private`
const scalar = /^(kotlin\.)?(Int|Boolean|Byte|Short|Long|Char|Float|Double)$/
const scalarExpression = (e: any, ir: any) =>
  ['number', 'boolean'].includes(e.kind) ||
  (e.kind === 'ref' && ir.params.some((p: any) => p.name === e.name && scalar.test(p.type))) ||
  (e.kind === 'call' && scalar.test(e.result))

/** Only constructors consisting entirely of direct scalar property initialization qualify.
 * @param target Resolved Kotlin declaration
 * @returns {boolean} Fresh receiver cannot have escaped during construction
 */
function simpleConstructor(target: any) {
  return (
    target.name === '<init>' &&
    target.params.every((p: any) => scalar.test(p.type)) &&
    target.body.every(
      (e: any) =>
        e.kind === 'binary' &&
        e.op === '=' &&
        e.left?.receiver?.kind === 'this' &&
        e.right?.kind === 'ref' &&
        target.params.some((p: any) => p.name === e.right.name)
    )
  )
}

/** Determine the receivers exposed by a direct opaque call. A missing binding,
 * callback or unknown argument can expose the entire heap.
 * @param e Call expression
 * @param refs Object identities
 * @returns {Set|undefined} Exposed receiver identities when known
 */
function exposed(e: any, refs: Aliases): Set<string> | undefined {
  if (refs.has('this')) return undefined
  if (!e?.target || e.receiver || e.invoke || e.dispatch === 'virtual' || e.dispatch === 'new') return undefined
  const signature = /\(([^()]*)\)$/.exec(e.target)
  if (!signature) return undefined
  const types = signature[1] ? signature[1].split(',') : []
  if (types.length !== e.args.length) return undefined
  const objects = new Set<string>()
  for (const [i, arg] of e.args.entries()) {
    if (scalar.test(types[e.order?.[i] ?? i])) continue
    const obj = field(arg, refs)
    if (!obj) return undefined
    objects.add(obj)
  }
  return objects
}

/** Drop escaped objects and every receiver that is not provably private.
 * @param state Incoming state
 * @param objects Receivers passed to the opaque call
 * @returns {Map} Unaffected fields and locals
 */
function retainPrivate(state: State, objects?: Set<string>): State {
  return new Map(
    [...state].filter(([key]) => {
      if (!isHeap(key)) return true
      const obj = key.split(/[.!]/, 1)[0]
      return objects && !objects.has(obj) && state.get(privateKey(obj))?.[0] === 1
    })
  )
}

/** Only non-shadowed, acyclic first-order bodies participate in proofs.
 * @param ir Declaration
 * @param graph CFG
 * @returns {boolean} Eligibility
 */
function eligible(ir: any, graph: any[]) {
  if (!ir || ir.suspend || ir.external || graph.length > 500) return false
  if (ir.params.some((p: any) => /^(kotlin\.)?(Double|Float|Long|Char|UInt|ULong)/.test(p.type))) return false
  const names = new Set<string>()
  if (graph.some(unsupported)) return false
  for (const n of graph) {
    if (n.op === 'WriteValue') {
      if (n.operation || names.has(n.local)) return false
      names.add(n.local)
    }
    if (n.op === 'FieldWrite' && n.source.op !== '=') return false
  }
  return true
}

/** Resolve immutable local aliases and distinguish allocation sites in the active context.
 * @param graph Instructions
 * @param refs Incoming identities
 * @param prefix Context key
 */
function aliases(graph: any[], refs: Aliases, prefix: string) {
  for (const n of [...graph].reverse()) {
    if (n.op !== 'WriteValue' || !n.initial) continue
    if (n.initial.dispatch === 'new') refs.set(n.local, prefix + resultKey(n.initial))
    if (n.alias && refs.has(n.alias)) refs.set(n.local, refs.get(n.alias)!)
  }
}

/** Object stores may expose a receiver indirectly through another object.
 * @param out Updated environment
 */
function revokePrivacy(out: State) {
  for (const key of out.keys()) if (key.endsWith('!private')) out.delete(key)
}

/** Apply the normal postcondition and attach freshness at allocation sites only.
 * @param c Caller
 * @param state Pre-call facts
 * @param result Callee summary
 * @param e Call site
 * @param target Declaration
 * @param refs Actual identities
 * @returns {Map} Updated state
 */
function applySummary(c: Context, state: State, result: Summary, e: any, target: any, refs: Aliases) {
  result.writes.forEach((slot) => c.writes.add(slot))
  if (result.invalidated) c.invalidated = true
  const out = new Map([...state].filter(([k]) => !isHeap(k)))
  for (const [k, v] of result.heap) out.set(k, v)
  if (e.dispatch === 'new' && simpleConstructor(target)) out.set(privateKey(refs.get('this')!), [1, 1])
  out.set(resultKey(e), result.output)
  return out
}

/** Context-sensitive normal-return summaries over source CFGs. Recursive,
 * opaque calls return top and invalidate all possibly exposed objects.
 */
export default class Summaries {
  private cache = new Map<string, Summary>()

  private active = new Set<string>()

  private fuel = 50000

  hits = 0

  private serial = 0

  private symbols: Map<string, any>

  facts = new Map<string, any[]>()

  records: any[] = []

  /** Index declarations.
   * @param symbols Source symbols
   */
  constructor(symbols: Map<string, any>) {
    this.symbols = symbols
  }

  /** Solve each declaration under unknown formals before considering call contexts.
   * @returns {object} Analysis object
   */
  run() {
    for (const [name, fn] of this.symbols) {
      const refs: Aliases = new Map()
      const initial: State = new Map()
      for (const p of fn._meta.sourceIR?.params ?? []) {
        initial.set(p.name, top)
      }
      this.solve(name, initial, refs, true)
    }
    return this
  }

  /** Compute or reuse a summary for an abstract input. Cache keys preserve alias equivalence.
   * @param name Callee
   * @param input Parameters and visible heap
   * @param refs Alias map
   * @param generic Record source facts for unknown parameters
   * @returns {object} Result summary
   */
  private solve(name: string, input: State, refs: Aliases, generic = false): Summary | undefined {
    const fn = this.symbols.get(name)
    const ir = fn?._meta.sourceIR
    const graph = fn?._meta.sourceGraph
    if (
      !fn?.loc.sourcefile.endsWith('.kt') ||
      !eligible(ir, graph) ||
      this.active.has(name) ||
      this.active.size >= 16 ||
      this.fuel <= 0
    )
      return undefined
    const key = JSON.stringify([name, encode(input), [...refs]])
    if (!generic && this.cache.has(key)) {
      this.hits++
      return this.cache.get(key)
    }
    const prefix = `#${++this.serial}`
    aliases(graph, refs, prefix)
    const c: Context = { name, ir, graph, refs, states: [], writes: new Set(), invalidated: false }
    this.active.add(name)
    const summary = this.walk(c, input, prefix)
    this.active.delete(name)
    if (!summary) return undefined
    this.cache.set(key, summary)
    if (generic)
      this.facts.set(
        name,
        graph.map((_: any, i: number) => {
          const state = c.states[i]
          if (!state) return { reachable: false }
          const node = graph[i]
          const guard = lower(node.guard, c.refs)
          const branch =
            node.op === 'ConditionalJump' && guard
              ? { yes: !!assume(state, guard, true), no: !!assume(state, guard, false) }
              : undefined
          return { reachable: true, values: encode(state), branch }
        })
      )
    this.records.push({
      name,
      generic,
      input: encode(input),
      result: summary.output,
      writes: [...summary.writes].sort(),
      effects: encode(new Map([...summary.heap].filter(([slot]) => summary.writes.has(slot)))),
      invalidated: summary.invalidated,
    })
    return summary
  }

  /** Propagate normal returns and field updates, dropping infeasible branches.
   * @param c Invocation
   * @param input Entry state
   * @param prefix Fresh allocation scope
   * @returns {object} Exit state
   */
  private walk(c: Context, input: State, prefix: string): Summary | undefined {
    const queue = new Set([0])
    c.states[0] = input
    const send = (id: number, state?: State) => {
      if (!state) return
      const next = merge(c.states[id], state)
      if (next) {
        c.states[id] = next
        queue.add(id)
      }
    }
    for (const id of queue) {
      queue.delete(id)
      this.fuel -= 1 + Math.floor(c.states[id].size / 32)
      if (this.fuel < 0) return undefined
      const n = c.graph[id]
      const state = c.states[id]
      if (n.op === 'ConditionalJump') {
        const guard = lower(n.guard, c.refs)
        send(n.yes, assume(state, guard, true))
        send(n.no, assume(state, guard, false))
      } else if (n.next.length) send(n.next[0], this.step(c, n, state, prefix))
    }
    const exit = c.states[1]
    if (!exit) return undefined
    const output = c.ir.block ? (exit.get('@return') ?? top) : evaluate(lower(c.ir.body[0], c.refs), exit)
    return { output, heap: heapOf(exit), writes: c.writes, invalidated: c.invalidated }
  }

  /** Apply a local normal-edge transfer.
   * @param c Invocation
   * @param n Instruction
   * @param state Input
   * @param prefix Allocation scope
   * @returns {Map} Output
   */
  private step(c: Context, n: any, state: State, prefix: string) {
    const out = new Map(state)
    const e = n.source
    if (n.op === 'Call') return this.call(c, e, state, prefix)
    if (n.op === 'WriteValue' && n.initial) out.set(n.local, evaluate(lower(n.initial, c.refs), state))
    if (n.op === 'Return') out.set('@return', evaluate(lower(e.expr, c.refs), state))
    if (n.op === 'Field') {
      const receiver = field(e.receiver, c.refs)
      const key = `${receiver}.${e.name}`
      out.set(`read${resultKey(e)}`, receiver ? (state.get(key) ?? top) : top)
    }
    if (n.op === 'FieldWrite') {
      const obj = field(e.left.receiver, c.refs)
      if (!obj) return this.forget(c, state)
      if (!scalarExpression(e.right, c.ir)) revokePrivacy(out)
      c.writes.add(`${obj}.${e.left.name}`)
      out.set(`${obj}.${e.left.name}`, evaluate(lower(e.right, c.refs), state))
    }
    return out
  }

  /** Invalidate all possibly aliased receiver state at opaque boundaries.
   * @param c Invocation
   * @param state Incoming state
   * @param e Opaque call when available
   * @returns {Map} Preserved facts
   */
  private forget(c: Context, state: State, e?: any) {
    c.invalidated = true
    return retainPrivate(state, exposed(e, c.refs))
  }

  /** Bind actuals once in compiler order. Apply a summary only on a normal continuation.
   * @param c Invocation
   * @param e Call descriptor
   * @param state Input state
   * @param prefix Receiver scope
   * @returns {Map} Normal continuation
   */
  private call(c: Context, e: any, state: State, prefix: string): State {
    const target = this.symbols.get(e.target)?._meta.sourceIR
    const unknown = () => this.forget(c, state, e).set(resultKey(e), top)
    if (!target || target.params.length !== e.args.length || e.dispatch === 'virtual' || e.invoke) return unknown()
    const input = heapOf(state)
    const refs: Aliases = new Map()
    if (e.dispatch === 'new') refs.set('this', prefix + resultKey(e))
    else if (e.receiver) {
      const obj = field(e.receiver, c.refs)
      if (!obj) return unknown()
      refs.set('this', obj)
    }
    for (const [i, arg] of e.args.entries()) {
      const param = target.params[e.order?.[i] ?? i]
      if (!param) return unknown()
      input.set(param.name, evaluate(lower(arg, c.refs), state))
      const obj = field(arg, c.refs)
      if (obj) refs.set(param.name, obj)
    }
    const result = this.solve(e.target, input, refs)
    if (!result) return unknown()
    return applySummary(c, state, result, e, target, refs)
  }
}

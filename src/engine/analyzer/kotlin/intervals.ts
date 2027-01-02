type Range = [number, number, number?]
type State = Map<string, Range>
const top: Range = [-Infinity, Infinity]
const negate: Record<string, string> = { '<': '>=', '>': '<=', '<=': '>', '>=': '<', '==': '!=', '!=': '==' }
const reverse: Record<string, string> = { '<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!=' }

/** A singleton contributes no variation to the congruence.
 * @param range Interval
 * @returns {number} Lattice spacing
 */
function stride(range: Range) {
  return range[0] === range[1] ? 0 : (range[2] ?? 1)
}

/** Compute the spacing shared by two sets of values.
 * @param left First spacing
 * @param right Second spacing
 * @returns {number} Common divisor
 */
function gcd(left: number, right: number): number {
  if (!Number.isSafeInteger(left) || !Number.isSafeInteger(right)) return 1
  return right === 0 ? Math.abs(left) : gcd(right, left % right)
}

/** Round the filtered endpoints inward to reachable residues.
 * @param old Input range
 * @param bound Filtered range
 * @returns {Array} Reduced range
 */
function align(old: Range, bound: Range): Range {
  const d = stride(old)
  if (d <= 1) return bound
  const [base] = old
  return [base + Math.ceil((bound[0] - base) / d) * d, base + Math.floor((bound[1] - base) / d) * d, d]
}

/** Join a pair of congruence classes, widening only outward.
 * @param previous Earlier interval
 * @param incoming Predecessor interval
 * @param limits Optional widening thresholds
 * @returns {Array} Upper approximation
 */
function hull(previous: Range, incoming: Range, limits?: number[]): Range {
  const [lo, hi] = previous
  const [a, b] = incoming
  let lower = Math.min(lo, a)
  let upper = Math.max(hi, b)
  const d = gcd(gcd(stride(previous), stride(incoming)), lo - a) || 1
  if (limits && lower < lo) {
    const threshold = limits.filter((x) => x < lower + d).pop() ?? -Infinity
    lower = lo + Math.floor((threshold - lo) / d) * d
  }
  if (limits && upper > hi) {
    const threshold = limits.find((x) => x > upper - d) ?? Infinity
    upper = hi + Math.ceil((threshold - hi) / d) * d
  }
  return [lower, upper, Number.isFinite(lower) && Number.isFinite(upper) ? d : 1]
}

/** Retain only JVM Int arithmetic whose whole range avoids wraparound.
 * @param a Left operand
 * @param op Binary operator
 * @param b Right operand
 * @returns {Array} Interval
 */
function arithmetic(a: Range, op: string, b: Range): Range {
  const low = op === '+' ? a[0] + b[0] : a[0] - b[1]
  const high = op === '+' ? a[1] + b[1] : a[1] - b[0]
  return low >= -2147483648 && high <= 2147483647 ? [low, high, gcd(stride(a), stride(b)) || 1] : top
}

/** Evaluate pure source expressions, forgetting unsupported operations.
 * @param e Expression
 * @param state Incoming environment
 * @returns {Array} Possible values
 */
function evaluate(e: any, state: State): Range {
  if (!e) return top
  switch (e.kind) {
    case 'ref':
      return state.get(e.name) ?? top
    case 'boolean':
      return e.value ? [1, 1] : [0, 0]
    case 'number':
      return Number.isSafeInteger(e.value) ? [e.value, e.value] : top
    case 'binary':
      if (['+', '-'].includes(e.op)) return arithmetic(evaluate(e.left, state), e.op, evaluate(e.right, state))
      break
    default:
      return top
  }
  return top
}

/** Refine one integer interval along a comparison.
 * @param a Old bounds
 * @param op Relation
 * @param b Other bounds
 * @returns {Array} Possibly empty interval
 */
function narrow(a: Range, op: string, b: Range): Range {
  const [lo, hi] = a
  switch (op) {
    case '<':
      return [lo, Math.min(hi, b[1] - 1)]
    case '<=':
      return [lo, Math.min(hi, b[1])]
    case '>':
      return [Math.max(lo, b[0] + 1), hi]
    case '>=':
      return [Math.max(lo, b[0]), hi]
    case '==':
      return [Math.max(lo, b[0]), Math.min(hi, b[1])]
    case '!=':
      if (b[0] === b[1]) return [lo === b[0] ? lo + 1 : lo, hi === b[0] ? hi - 1 : hi]
      break
    default:
      return a
  }
  return a
}

/** Intersect the environment with one branch predicate.
 * @param state Incoming environment
 * @param e Source condition
 * @param yes Chosen edge
 * @returns {Map|undefined} Undefined denotes bottom
 */
function assume(state: State, e: any, yes: boolean): State | undefined {
  if (!e) return state
  if (e.kind === 'unary' && e.op === '!') return assume(state, e.expr, !yes)
  if (e.kind === 'boolean') return yes === e.value ? state : undefined
  if (e.kind === 'ref') return assume(state, { op: '==', left: e, right: { kind: 'boolean', value: yes } }, true)
  if (!Object.hasOwnProperty.call(negate, e.op)) return state
  const op = yes ? e.op : negate[e.op]
  const result = new Map(state)
  for (const [left, right, relation] of [
    [e.left, e.right, op],
    [e.right, e.left, reverse[op]],
  ]) {
    const old = evaluate(left, state)
    const bound = align(old, narrow(old, relation, evaluate(right, state)))
    if (bound[0] > bound[1]) return undefined
    if (left?.kind === 'ref') result.set(left.name, bound)
  }
  return result
}

/** Update the written local and kill stale constraints.
 * @param state Environment
 * @param n Instruction
 * @returns {Map} Result
 */
function transfer(state: State, n: any): State {
  if (n.op !== 'WriteValue' || !n.local) return state
  const result = new Map(state)
  const e = n.operation
  let value = evaluate(e?.right ?? n.initial, state)
  if (e && e.op !== '=') {
    if (e.op === '++' || e.op === '--') value = [1, 1]
    value = ['+=', '-=', '++', '--'].includes(e.op) ? arithmetic(state.get(n.local) ?? top, e.op[0], value) : top
  }
  result.set(n.local, value)
  return result
}

/** Join predecessors, using guard thresholds to accelerate expanding loop bounds.
 * @param before Previous input
 * @param next Incoming state
 * @param limits Thresholds when widening
 * @returns {Map|undefined} Changed state only
 */
function merge(before: State | undefined, next: State, limits?: number[]) {
  if (!before) return new Map(next)
  const result = new Map(before)
  let changed = false
  for (const [name, range] of before) {
    const joined = hull(range, next.get(name) ?? top, limits)
    if (range[0] !== joined[0] || range[1] !== joined[1] || stride(range) !== stride(joined)) {
      result.set(name, joined)
      changed = true
    }
  }
  return changed ? result : undefined
}

/** Compute a forward post-fixpoint independently for each source procedure.
 * @param graph Local instructions with source transfers
 * @returns {Array} Per-instruction state and branch feasibility
 */
export default function intervals(graph: any[]) {
  const states: State[] = []
  const visits = graph.map(() => 0)
  const limits = Array.from(
    new Set<number>(
      graph
        .flatMap((n) => [n.guard?.left?.value, n.guard?.right?.value])
        .filter(Number.isSafeInteger)
        .flatMap((x) => [x - 1, x, x + 1])
    )
  ).sort((a, b) => a - b)
  const queue = new Set<number>([0])
  states[0] = new Map()
  const send = (to: number, state?: State) => {
    if (!state) return
    const change = merge(states[to], state, graph[to].loop && visits[to] >= 2 ? limits : undefined)
    if (change) {
      states[to] = change
      queue.add(to)
    }
  }
  for (const id of queue) {
    queue.delete(id)
    const n = graph[id]
    visits[id]++
    const out = transfer(states[id], n)
    if (n.op === 'ConditionalJump') {
      send(n.yes, assume(out, n.guard, true))
      send(n.no, assume(out, n.guard, false))
    } else for (const to of n.next) send(to, out)
  }
  return graph.map((n, id) => {
    const state = states[id]
    if (!state) return { reachable: false }
    const ranges = Object.fromEntries(
      [...state].map(([name, [a, b]]) => [name, [Number.isFinite(a) ? a : null, Number.isFinite(b) ? b : null]])
    )
    const branch =
      n.op === 'ConditionalJump'
        ? { yes: !!assume(state, n.guard, true), no: !!assume(state, n.guard, false) }
        : undefined
    const strides = Object.fromEntries(
      [...state].filter(([, range]) => stride(range) > 1).map(([name, range]) => [name, stride(range)])
    )
    return { reachable: true, ranges, strides, branch, visits: visits[id], loop: n.loop }
  })
}

export { assume, evaluate, merge, top }
export type { Range, State }

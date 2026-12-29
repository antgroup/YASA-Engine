const throwable = 'kotlin.Throwable'
const hierarchy = new Map<string, string>()
for (const [base, children] of Object.entries({
  [throwable]: ['Exception', 'Error'],
  'java.lang.Exception': ['RuntimeException', 'java.io.IOException', 'InterruptedException'],
  'java.io.IOException': ['java.io.FileNotFoundException', 'java.io.EOFException'],
  'java.lang.RuntimeException': [
    'IllegalArgumentException',
    'IllegalStateException',
    'NullPointerException',
    'ClassCastException',
    'ArithmeticException',
    'IndexOutOfBoundsException',
    'UnsupportedOperationException',
    'java.util.NoSuchElementException',
  ],
  'java.lang.IllegalArgumentException': ['NumberFormatException'],
  'java.lang.IllegalStateException': ['java.util.concurrent.CancellationException'],
  'java.lang.IndexOutOfBoundsException': ['ArrayIndexOutOfBoundsException', 'StringIndexOutOfBoundsException'],
  'java.util.concurrent.CancellationException': ['kotlinx.coroutines.TimeoutCancellationException'],
  'java.lang.Error': ['AssertionError'],
}))
  for (const child of children) hierarchy.set(child.includes('.') ? child : `java.lang.${child}`, base)

/** Normalize Kotlin JVM aliases.
 * @param type Classifier
 * @returns {string} Canonical name
 */
function canonical(type: string) {
  if (type === 'java.lang.Throwable') return throwable
  const jvm = type.replace(/^kotlin\./, 'java.lang.')
  return hierarchy.has(jvm) ? jvm : type
}

/** Share exception hierarchy with path evaluation.
 * @param type Classifier
 * @param classes Project declarations
 * @returns {Array} Direct parents
 */
export function parents(type: string, classes: Map<string, any>): string[] {
  if (canonical(type) !== type) return [canonical(type)]
  const base = hierarchy.get(type)
  return base ? [base] : (classes.get(type)?._meta.kotlinSupers ?? []).map((s: string) => s.split('<')[0])
}

/** Unknown external ancestry permits both handler and escape.
 * @param type Active exception
 * @param filter Handler classifier
 * @param classes Class index
 * @returns {boolean|undefined} Subtyping decision
 */
function accepts(type: string, filter: string, classes: Map<string, any>) {
  const seen = new Set([canonical(type)])
  let incomplete = false
  for (const key of seen) {
    if (key === canonical(filter) || canonical(filter) === throwable) return true
    if (!hierarchy.has(key) && !classes.has(key) && ![throwable, 'kotlin.Any', 'java.lang.Object'].includes(key))
      incomplete = true
    for (const parent of parents(key, classes)) seen.add(canonical(parent))
  }
  return incomplete ? undefined : false
}

type State = { id: number; error: string; caught: Record<string, string> }
const implicit: Record<string, string> = {
  Arithmetic: 'ArithmeticException',
  Field: 'NullPointerException',
  Cast: 'ClassCastException',
  NotNull: 'NullPointerException',
  Index: 'IndexOutOfBoundsException',
}

/** Attach feasible types to structural handlers.
 * @param nodes Instructions
 * @param edges Edges
 * @param routed Types by handler index
 */
function annotate(nodes: any[], edges: any[], routed: Map<string, Set<string>>) {
  for (const edge of edges) {
    const n = nodes[edge.from]
    if (n.op !== 'CatchDispatch') continue
    const index = edge.kind === 'uncaught' ? -1 : n.types.indexOf(edge.type)
    edge.exceptionTypes = [...(routed.get(`${n.id}:${index}`) ?? [])].sort()
  }
}
/** Saturate typed exits and replay them at subscribed call sites.
 * @param nodes Global graph
 * @param methods Procedure table
 * @param calls Bound calls
 * @param classes Class index
 * @param edges Structural edges
 * @returns {Map} Escaping types and normal completion per procedure
 */
export default function typedFlow(
  nodes: any[],
  methods: Map<string, any>,
  calls: Map<number, any>,
  classes: Map<string, any>,
  edges: any[]
) {
  const outcomes = new Map<string, Set<string>>()
  const waiting = new Map<string, Set<(type: string) => void>>()
  const queue: State[] = []
  const seen = new Set<string>()
  const routed = new Map<string, Set<string>>()
  const push = (id: number, error: string, caught: Record<string, string>) => {
    const key = JSON.stringify([id, error, caught])
    if (seen.has(key)) return
    seen.add(key)
    queue.push({ id, error, caught })
  }
  for (const [name, fn] of methods) {
    outcomes.set(name, new Set())
    waiting.set(name, new Set())
    push(fn.entry, '', {})
  }
  const dispatch = (id: number, n: any, error: string, caught: Record<string, string>) => {
    const record = (index: number) => {
      const key = `${id}:${index}`
      if (!routed.has(key)) routed.set(key, new Set())
      routed.get(key)!.add(error)
    }
    let escape = true
    for (const [i, type] of n.types.entries()) {
      const match = accepts(error, type, classes)
      if (match === false) continue
      record(i)
      push(n.handlers[i], error, caught)
      if (match) {
        escape = false
        break
      }
    }
    if (escape) {
      record(-1)
      push(n.escape, error, caught)
    }
  }
  const subscribe = (site: any, n: any, error: string, caught: Record<string, string>) => {
    const resume = (type: string) => push(type ? site.exceptional : site.normal, type || error, caught)
    if (site.external) {
      resume('')
      if (!hierarchy.has(canonical(n.target.split('.<init>(')[0])) || !n.target.includes('.<init>(')) resume('*')
    }
    for (const target of site.targets) {
      waiting.get(target)!.add(resume)
      for (const type of outcomes.get(target)!) resume(type)
    }
  }
  const context = (n: any, error: string, caught: Record<string, string>) => {
    const next = n.next[0]
    const key = `@${n.id}`
    const get = (name: string) => (Object.prototype.hasOwnProperty.call(caught, name) ? caught[name] : '*')
    switch (n.op) {
      case 'Throw':
        push(
          n.next[0],
          canonical(n.thrown || (Object.prototype.hasOwnProperty.call(caught, n.rethrow) ? caught[n.rethrow] : '*')),
          caught
        )
        break

      case 'SaveException':
        push(next, '', { ...caught, [`@${n.resume}`]: error })
        break
      case 'RestoreException':
        push(next, get(key), caught)
        break
      case 'EnterCatch':
        push(next, '', { ...caught, [`@${n.leave}`]: get(n.binding), [n.binding]: error })
        break
      case 'LeaveCatch':
        push(next, error, { ...caught, [n.binding]: get(key) })
        break
      case 'WriteValue':
        if (!n.local || (!n.alias && !caught[n.local])) return false
        push(next, error, { ...caught, [n.local]: n.alias ? get(n.alias) : '*' })
        break
      default:
        return false
    }
    return true
  }
  for (const { id, error, caught } of queue) {
    const n = nodes[id]
    n.typedReachable = true
    const fn = methods.get(n.owner)
    if (id === fn.normal || id === fn.exceptional) {
      const exit = id === fn.normal ? '' : error || '*'
      const out = outcomes.get(n.owner)!
      if (!out.has(exit)) {
        out.add(exit)
        for (const resume of waiting.get(n.owner)!) resume(exit)
      }
      continue
    }
    if (context(n, error, caught)) continue
    const site = calls.get(id)
    if (site) {
      subscribe(site, n, error, caught)
      continue
    }
    if (n.op === 'CatchDispatch') {
      dispatch(id, n, error, caught)
      continue
    }
    const pending = n.op === 'Return' ? '' : error
    n.next.forEach((to: number, i: number) =>
      push(to, i === 1 && implicit[n.op] ? `java.lang.${implicit[n.op]}` : pending, caught)
    )
  }
  annotate(nodes, edges, routed)
  return outcomes
}

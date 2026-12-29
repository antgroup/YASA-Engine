import Summaries from './summaries'
import intervals from './intervals'
import linkOrigins from './links'
import typedFlow from './typed-flow'

type Exit = 'normal' | 'exceptional'
interface Site {
  id: number
  caller: string
  targets: string[]
  normal: number
  exceptional: number
  external: boolean
}
interface Procedure {
  entry: number
  normal: number
  exceptional: number
  file: string
}
interface Edge {
  from: number
  to: number
  kind: string
  site?: number
  type?: string
}

/** Summarize each procedure independently. Propagate a callee exit only
 * to reachable call sites that reference that callee. Recursive components
 * converge without a depth cutoff.
 * @param nodes Global nodes
 * @param methods Procedures
 * @param calls Calls indexed by node
 * @returns {object} Possible exits per procedure
 */
function summarize(nodes: any[], methods: Map<string, Procedure>, calls: Map<number, Site>) {
  const reached = new Set<number>()
  const exits = new Map<string, Set<Exit>>()
  const waiting = new Map<string, Set<Site>>()
  for (const [name, fn] of methods) {
    reached.add(fn.entry)
    exits.set(name, new Set())
    waiting.set(name, new Set())
  }
  for (const id of reached) {
    const node = nodes[id]
    const site = calls.get(id)
    if (site) {
      if (site.external) {
        reached.add(site.normal)
        reached.add(site.exceptional)
      }
      for (const target of site.targets) {
        waiting.get(target)!.add(site)
        for (const exit of exits.get(target)!) reached.add(site[exit])
      }
    } else for (const next of node.next) reached.add(next)
    const proc = methods.get(node.owner)!
    let exit: Exit | undefined
    if (id === proc.normal) exit = 'normal'
    if (id === proc.exceptional) exit = 'exceptional'
    if (exit) {
      exits.get(node.owner)!.add(exit)
      for (const caller of waiting.get(node.owner)!) reached.add(caller[exit])
    }
  }
  return { reached, exits }
}

/** Resolve ordinary source calls; retain boundaries for unknown code.
 * @param n Call node
 * @param methods Project procedures
 * @returns {object} Bound continuation pair
 */
function bind(n: any, methods: Map<string, Procedure>): Site {
  const closures = n.callbacks.map((key: string) => `${n.owner.split('#')[0]}#${key}`)
  const inline =
    /^(?:kotlinx\.coroutines\.(?:runBlocking|coroutineScope|supervisorScope)|(?:.*:)?kotlin\.(?:let|run|also|apply|with))\(/.test(
      n.target
    )
  const names: string[] = inline && closures.length ? closures : (n.targets ?? [n.target])
  const targets = names.filter((key) => methods.has(key))
  return {
    id: n.id,
    caller: n.owner,
    targets,
    normal: n.normal,
    exceptional: n.exceptional,
    external: !targets.length || targets.length !== names.length,
  }
}

/** Emit stack-matched transitions. A return pops only the site pushed on call.
 * @param site Call site
 * @param methods Procedure endpoints
 * @param edges Output
 */
function connect(site: Site, methods: Map<string, Procedure>, edges: Edge[]) {
  const { id } = site
  for (const name of site.targets) {
    const fn = methods.get(name)!
    edges.push(
      { from: id, to: fn.entry, kind: 'call', site: id },
      { from: fn.normal, to: site.normal, kind: 'return', site: id },
      { from: fn.exceptional, to: site.exceptional, kind: 'exception-return', site: id }
    )
  }
  if (site.external)
    edges.push(
      { from: id, to: site.normal, kind: 'external-return', site: id },
      { from: id, to: site.exceptional, kind: 'external-throw', site: id }
    )
}

/** Distinguish a queued task from a normal synchronous invocation.
 * @param methods Project methods
 * @param node Builder site
 * @param site Bound call
 * @param edges Global edges
 */
function callbackEdges(methods: Map<string, Procedure>, node: any, site: Site, edges: Edge[]) {
  for (const closure of node.callbacks) {
    const name = `${node.owner.split('#')[0]}#${closure}`
    const fn = methods.get(name)
    if (!fn || site.targets.includes(name)) continue
    const async = /:kotlinx\.coroutines\.(async|launch)\(/.test(node.target)
    edges.push({ from: node.id, to: fn.entry, kind: async ? 'spawn' : 'callback', site: node.id })
  }
}

/** Prefix Java entry with a guarded class initialization call.
 * @param owner Function
 * @param symbols Project functions
 * @param graph Source instructions
 * @returns {Array} Instructions with a first-use guard if required
 */
function initialized(owner: string, symbols: Map<string, any>, graph: any[]) {
  const init = `${owner.split('(')[0].split('.').slice(0, -1).join('.')}.<clinit>()`
  if (init === owner || !symbols.has(init)) return graph
  const [entry, ...rest] = graph
  const [normal] = entry.next
  return [
    { ...entry, next: [graph.length] },
    ...rest,
    { ...entry, op: 'FirstActiveUse', next: [graph.length + 1, normal] },
    { ...entry, op: 'Call', next: [normal, 2], target: init, normal, exceptional: 2, callbacks: [] },
  ]
}

/** Restrict call graph walks to sites reachable by balanced local returns.
 * @param roots Entrypoints
 * @param edges Program edges
 * @param nodes Global instructions
 * @param reached Locally reachable nodes
 * @returns {Set} Root-visible methods
 */
function reachableMethods(roots: Set<string>, edges: Edge[], nodes: any[], reached: Set<number>) {
  const next = new Map<string, Set<string>>()
  for (const edge of edges) {
    if (!['call', 'spawn', 'callback'].includes(edge.kind) || !reached.has(edge.from)) continue
    const caller = nodes[edge.from].owner
    if (!next.has(caller)) next.set(caller, new Set())
    next.get(caller)!.add(nodes[edge.to].owner)
  }
  const selected = new Set(roots)
  for (const key of selected) for (const target of next.get(key) ?? []) selected.add(target)
  return selected
}

/** Keep branch polarity, handler order and uncaught propagation visible to clients.
 * @param node Normalized graph instruction
 * @param edges Program transitions
 */
function localEdges(node: any, edges: Edge[]) {
  const from = node.id
  if (node.op === 'CatchDispatch') {
    node.handlers.forEach((to: number, i: number) => edges.push({ from, to, kind: 'catch', type: node.types[i] }))
    edges.push({ from, to: node.escape, kind: 'uncaught' })
    return
  }
  if (node.op === 'ConditionalJump') {
    edges.push({ from, to: node.yes, kind: 'true' }, { from, to: node.no, kind: 'false' })
    return
  }
  const labels: Record<string, string[]> = {
    FirstActiveUse: ['initialize', 'already-initialized'],
    DefaultArgument: ['supplied', 'omitted'],
    Throw: ['throw'],
    Return: ['return-value'],
    Break: ['break'],
    Continue: ['continue'],
    SafeCall: ['non-null', 'null'],
    Elvis: ['non-null', 'null'],
    Case: ['match', 'miss'],
    Guard: ['true', 'false'],
  }
  const implicit = ['Arithmetic', 'Field', 'Cast', 'NotNull', 'Index'].includes(node.op)
  node.next.forEach((to: number, i: number) => {
    const kind = implicit && i === 1 ? 'implicit-throw' : (labels[node.op]?.[i] ?? 'local')
    edges.push({ from, to, kind })
  })
}

/** Retain impossible structural edges with an explicit feasibility bit.
 * @param nodes Instructions
 * @param edges Transitions
 */
function annotateFeasibility(nodes: any[], edges: Edge[]) {
  for (const edge of edges) {
    const branch = nodes[edge.from].normalState?.branch
    if (branch && ['true', 'false'].includes(edge.kind))
      Object.assign(edge, { feasible: edge.kind === 'true' ? branch.yes : branch.no })
  }
}

/** Construct a global source graph without flattening the native compiler CFGs.
 * @param symbols Indexed source functions
 * @param roots Entrypoints
 * @param classes Source classifiers
 * @returns {object} Procedure and site tables, transitions and balanced summaries
 */
export default function buildICFG(symbols: Map<string, any>, roots: Set<string>, classes: Map<string, any>) {
  const summaries = new Summaries(symbols).run()
  const nodes: any[] = []
  const methods = new Map<string, Procedure>()
  const edges: Edge[] = []
  const calls = new Map<number, Site>()
  const add = (owner: string, file: string, graph: any[]) => {
    const start = nodes.length
    const states = intervals(graph)
    methods.set(owner, { entry: start, normal: start + 1, exceptional: start + 2, file })
    for (const n of graph) {
      const id = nodes.length
      const row: any = {
        id,
        owner,
        abstractState: states[id - start],
        normalState: summaries.facts.get(owner)?.[id - start],
        op: n.op,
        at: n.at,
        end: n.end,
        next: n.next.map((v: number) => v + start),
        types: n.types,
        alias: n.alias,
        local: n.local,
        binding: n.binding,
        resume: n.resume === undefined ? undefined : start + n.resume,
        leave: n.leave === undefined ? undefined : start + n.leave,
        catchNames: n.catchNames,
        thrown: n.thrown,
        rethrow: n.rethrow,
        typedReachable: false,
      }
      if (n.op === 'CatchDispatch')
        Object.assign(row, { handlers: n.handlers.map((local: number) => local + start), escape: n.escape + start })
      if (n.op === 'ConditionalJump') Object.assign(row, { yes: n.yes + start, no: n.no + start })
      if (n.op === 'Call')
        Object.assign(row, {
          target: n.target,
          targets: n.targets,
          normal: start + n.normal,
          exceptional: start + n.exceptional,
          callbacks: n.callbacks,
        })
      nodes.push(row)
    }
  }
  for (const key of [...symbols.keys()].sort()) {
    const fn = symbols.get(key)
    if (!fn._meta.sourceGraph) continue
    add(key, fn.loc.sourcefile, initialized(key, symbols, fn._meta.sourceGraph))
    for (const [closure, g] of fn._meta.closures) add(`${key}#${closure}`, fn.loc.sourcefile, g)
  }
  linkOrigins(symbols, nodes)
  for (const node of nodes) {
    if (node.op !== 'Call') {
      localEdges(node, edges)
      continue
    }
    const site = bind(node, methods)
    calls.set(node.id, site)
    connect(site, methods, edges)
    callbackEdges(methods, node, site, edges)
    for (const name of node.tasks ?? []) {
      const task = methods.get(name)
      if (!task) continue
      const join = node.target.includes('.join(')
      edges.push(
        { from: task.normal, to: site.normal, kind: join ? 'join-complete' : 'await-complete', site: site.id },
        {
          from: task.exceptional,
          to: join ? site.normal : site.exceptional,
          kind: join ? 'join-failure' : 'await-failure',
          site: site.id,
        }
      )
    }
  }
  annotateFeasibility(nodes, edges)
  const { reached, exits } = summarize(nodes, methods, calls)
  const typed = typedFlow(nodes, methods, calls, classes, edges)
  const fromRoots = reachableMethods(roots, edges, nodes, reached)
  const procedures = Object.fromEntries(
    [...methods].map(([name, fn]) => [
      name,
      {
        ...fn,
        typedExits: { normal: typed.get(name)!.has(''), throws: [...typed.get(name)!].filter(Boolean).sort() },
        reachableFromRoots: fromRoots.has(name),
        exits: [...exits.get(name)!].sort(),
      },
    ])
  )
  for (const node of nodes) {
    node.reachableFromEntry = reached.has(node.id)
    delete node.next
  }
  return {
    summaries: summaries.records,
    summaryHits: summaries.hits,
    roots: [...roots].filter((r) => methods.has(r)),
    procedures,
    nodes,
    edges,
    sites: [...calls.values()],
  }
}

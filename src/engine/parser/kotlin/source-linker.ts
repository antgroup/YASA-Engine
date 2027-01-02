import path from 'node:path'

const intType = 'kotlin.Int'

const aliases = new Map(
  Object.entries({
    int: intType,
    boolean: 'kotlin.Boolean',
    long: 'kotlin.Long',
    double: 'kotlin.Double',
    float: 'kotlin.Float',
    'java.lang.Integer': intType,
    'java.lang.String': 'kotlin.String',
    'java.lang.Boolean': 'kotlin.Boolean',
    'java.lang.Object': 'kotlin.Any',
  })
)

/** Normalize compiler type spelling while retaining overload parameter order.
 * @param text Type or signature
 * @param env Inherited type arguments
 * @returns {string} Comparable signature
 */
function normalize(text: string, env = new Map<string, string>()) {
  return text.replace(/[\w.]+/g, (t) => env.get(t) ?? aliases.get(t) ?? t).replace(/[!?\s]/g, '')
}

/** Split only top-level generic arguments.
 * @param name Parameterized superclass
 * @returns {string[]} Actual arguments
 */
function argumentsOf(name: string) {
  if (!name.includes('<')) return []
  const body = name.slice(name.indexOf('<') + 1, -1)
  let depth = 0
  let start = 0
  const args: string[] = []
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '<') depth++
    if (body[i] === '>') depth--
    if (!depth && body[i] === ',') {
      args.push(body.slice(start, i))
      start = i + 1
    }
  }
  return [...args, body.slice(start)]
}

/** Walk concrete class and supertypes with substituted parameters.
 * @param cls Concrete declaration
 * @param classes Project declarations
 * @returns {Map} Type bindings by ancestor
 */
function lineage(cls: any, classes: Map<string, any>) {
  const result = new Map<string, Map<string, string>>([[cls.id, new Map()]])
  for (const [id, env] of result) {
    for (const base of classes.get(id)?.supers ?? []) {
      const name = base.split('<')[0]
      if (result.has(name)) continue
      const args = argumentsOf(normalize(base, env))
      const params = classes.get(name)?.parameters ?? []
      result.set(name, new Map(params.map((p: string, i: number) => [p, args[i] ?? p])))
    }
  }
  return result
}

/** Map Java references to generated Kotlin property accessors.
 * @param call Resolved Java invocation
 * @param cls Kotlin declaration
 * @param name Accessor name
 */
function adaptAccessor(call: any, cls: any, name: string) {
  if (!cls || !call.receiver || !/^(get|set)[A-Z]/.test(name)) return
  const field = name[3].toLowerCase() + name.slice(4)
  if (
    !cls.members.some((m: any) =>
      m.kind === 'field' ? m.name === field : m.params?.some((p: any) => p.property && p.name === field)
    )
  )
    return
  const member = { kind: 'member', receiver: call.receiver, name: field, start: call.start, end: call.end }
  if (name.startsWith('get') && !call.args.length) Object.assign(call, member)
  if (name.startsWith('set') && call.args.length === 1)
    Object.assign(call, { kind: 'binary', left: member, right: call.args[0], op: '=' })
}

interface SourceIndex {
  classes: Map<string, any>
  functions: Map<string, any[]>
  graphs: Map<string, ReturnType<typeof lineage>>
}

/** Match compiler signatures, including specialized class type variables.
 * @param index Source symbol index
 * @param call Invocation
 * @param raw Normalized call
 * @param owner Declaring classifier
 * @param name Member name
 * @returns {object} Bound declaration when available
 */
function find(index: SourceIndex, call: any, raw: string, owner: string, name: string) {
  const { classes, functions } = index
  const matches = functions.get(raw) ?? []
  let fn = matches.length === 1 ? matches[0] : matches.find((m) => m.key === call.target)
  if (matches.length > 1 && !fn) throw Error(`Ambiguous JVM overload ${call.target}`)
  if (!fn && classes.has(owner)) {
    const options = classes
      .get(owner)
      .members.filter((m: any) => m.name === name && m.params?.length === call.args.length)
    const params: string[] = classes.get(owner).parameters ?? []
    const args = argumentsOf(normalize(call.receiverType ?? ''))
    const env = new Map(params.map((t, i) => [t, args[i] ?? t]))
    const specialized = options.filter((m: any) => normalize(m.key, env) === raw)
    if (specialized.length === 1) [fn] = specialized
    else if (name === '<init>' && options.length === 1 && params.length) [fn] = options
  }
  return fn
}
/** Compare known source classifiers. Unresolved hierarchies stay possible.
 * @param index Source declarations
 * @param sub Candidate subtype
 * @param sup Expected supertype
 * @returns {boolean} Possible subtype relation
 */
function subtype(index: SourceIndex, sub: string, sup: string) {
  if (sub === sup || sup === 'kotlin.Any') return true
  if (sub.includes('<') || sup.includes('<')) return true
  if (index.graphs.has(sub)) return index.graphs.get(sub)!.has(sup)
  if ([intType, 'kotlin.Long', 'kotlin.Double', 'kotlin.Float'].includes(sub) && sup === 'kotlin.Number') return true
  if (sub === 'kotlin.String' && sup === 'kotlin.CharSequence') return true
  return !sub.startsWith('kotlin.')
}

/** Test an invariant, projected or declaration-site argument.
 * @param index Source declarations
 * @param expected Use-site type
 * @param bound Substituted argument
 * @param variance Declaration-site variance
 * @returns {boolean} Compatibility
 */
function accepts(index: SourceIndex, expected: string, bound: string, variance: string) {
  if (!bound || expected === '*' || !bound.includes('.') || !expected.includes('.')) return true
  const projection = expected.match(/^(out|in)\s+(.+)$/)
  const mode = projection?.[1] ?? variance
  const type = normalize(projection?.[2] ?? expected)
  if (mode === 'out') return subtype(index, bound, type)
  if (mode === 'in') return subtype(index, type, bound)
  return bound === type
}

/** Rebuild dispatch tables across compilation boundaries.
 * @param index Source symbol index
 * @param call Invocation
 * @param owner Declaring classifier
 * @param fn Bound declaration
 */
function virtual(index: SourceIndex, call: any, owner: string, fn: any) {
  const { classes, graphs } = index
  const implementations = new Map<string, string>()
  for (const [id, chain] of graphs) {
    if (!chain.has(owner) || classes.get(id).isInterface || ['ABSTRACT', 'SEALED'].includes(classes.get(id).modality))
      continue
    const receiver = normalize(call.receiverType ?? owner)
    const declared = receiver.split('<')[0]
    if (classes.has(declared) && !chain.has(declared)) continue
    const actual = argumentsOf(call.receiverType ?? owner).map((t) => t.trim())
    const bindings = chain.get(declared)
    if (
      actual.some((t, i) => {
        const param = classes.get(declared)?.parameters?.[i]
        const bound = bindings?.get(param)
        return !accepts(index, t, bound ?? '', classes.get(declared)?.variance?.[i])
      })
    )
      continue
    const expected = normalize(fn.key.slice(owner.length), chain.get(owner))
    for (const [base, env] of chain) {
      const member = classes
        .get(base)
        ?.members.find(
          (m: any) => m.key && m.modality !== 'ABSTRACT' && normalize(m.key.slice(base.length), env) === expected
        )
      if (member) {
        implementations.set(id, member.key)
        break
      }
    }
  }
  call.dispatch = 'virtual'
  call.implementations = Object.fromEntries(implementations)
  call.targets = [...new Set(implementations.values())].sort()
}
/** Resolve a source call or retain its external binding.
 * @param index Source symbol index
 * @param call Invocation
 */
function resolve(index: SourceIndex, call: any) {
  const { classes, graphs } = index
  const raw = normalize(call.target)
  const prefix = raw.slice(0, raw.indexOf('('))
  const owner = prefix.slice(0, prefix.lastIndexOf('.'))
  const name = prefix.slice(owner.length + 1)
  const fn = find(index, call, raw, owner, name)
  if (call.dispatch === 'new') call.ancestry = [...(graphs.get(owner)?.keys() ?? call.ancestry ?? [])]
  if (!fn) {
    adaptAccessor(call, classes.get(owner), name)
    return
  }
  call.target = fn.key
  if (!classes.has(owner) || fn.modality === 'FINAL' || ['new', 'super', 'delegate', 'static'].includes(call.dispatch))
    return
  virtual(index, call, owner, fn)
}
/** Traverse source bodies once, excluding compiler graphs.
 * @param index Source declarations
 * @param v Descriptor or nested expression
 */
function walk(index: SourceIndex, v: any) {
  if (!v || typeof v !== 'object') return
  if (v.kind === 'call') resolve(index, v)
  for (const [key, value] of Object.entries(v)) if (key !== 'cfg') walk(index, value)
}

/** Include Java file facade aliases for ordinary Kotlin top-level functions.
 * @param functions Overload sets
 * @param item Top-level declaration
 * @param u Source file
 * @param facade Default file facade
 */
function indexFunctions(functions: SourceIndex['functions'], item: any, u: any, facade: string) {
  for (const fn of item.members ?? [item]) {
    if (fn.kind !== 'function') continue
    const keys = [fn.key]
    if (item === fn && !u.javaSource)
      keys.push([u.pkg, facade, fn.key.slice(u.pkg ? u.pkg.length + 1 : 0)].filter(Boolean).join('.'))
    for (const key of keys) {
      const id = normalize(key)
      functions.set(id, [...(functions.get(id) ?? []), fn])
    }
  }
}

/** Link source declarations after independent module attribution.
 * @param units Per-file frontend results
 */
export default function linkSources(units: Array<[string, any]>) {
  if (
    !units.some(
      ([, u]) => u.javaSource || u.moduleInfo || (u.frontend && u.body.some((c: any) => c.parameters?.length))
    )
  )
    return
  const classes = new Map<string, any>()
  const functions = new Map<string, any[]>()
  const graphs = new Map<string, ReturnType<typeof lineage>>()
  for (const [file, u] of units) {
    const basename = path.basename(file, '.kt')
    const facade = `${basename.charAt(0).toUpperCase() + basename.slice(1)}Kt`
    for (const item of u.body) {
      if (item.kind === 'class') {
        if (classes.has(item.id)) throw Error(`Duplicate source classifier ${item.id}`)
        classes.set(item.id, item)
      }
      indexFunctions(functions, item, u, facade)
    }
  }
  for (const cls of classes.values()) graphs.set(cls.id, lineage(cls, classes))
  const index = { classes, functions, graphs }
  for (const [, unit] of units) walk(index, unit.body)
}

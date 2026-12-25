/** Structured, forward must-analysis. Only facts dominating a particular write survive a join. */
export type ZipNode = { type?: string; [key: string]: any }

const ARCHIVE_ENTRIES = new Set([
  'java.util.zip.ZipEntry', 'java.util.jar.JarEntry',
  'org.apache.commons.compress.archivers.ArchiveEntry',
  'org.apache.commons.compress.archivers.tar.TarArchiveEntry',
  'org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry',
])
const NEXT_ENTRY_TYPES: Record<string, string> = {
  'java.util.zip.ZipInputStream': 'java.util.zip.ZipEntry',
  'java.util.jar.JarInputStream': 'java.util.jar.JarEntry',
  'org.apache.commons.compress.archivers.ArchiveInputStream': 'org.apache.commons.compress.archivers.ArchiveEntry',
  'org.apache.commons.compress.archivers.tar.TarArchiveInputStream': 'org.apache.commons.compress.archivers.tar.TarArchiveEntry',
  'org.apache.commons.compress.archivers.sevenz.SevenZFile': 'org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry',
}
const PATH = 'java.nio.file.Path'
const FILE = 'java.io.File'
export function zipNodeKey(node: ZipNode | undefined): string {
  const loc = node?.loc
  return loc
    ? `${String(loc.sourcefile ?? '').replace(/\\/g, '/')}:${loc.start?.line}:${loc.start?.column}:${loc.end?.line}:${loc.end?.column}:${node?.type}`
    : String(node?._meta?.nodehash ?? '')
}

function name(node: ZipNode | undefined): string {
  if (!node) return ''
  if (node.type === 'MemberAccess') return `${name(node.object)}.${name(node.property)}`
  if (node.type === 'ScopedType') return [name(node.scope), name(node.id)].filter(Boolean).join('.')
  return node.name ?? node.id?.name ?? ''
}

function children(node: ZipNode): ZipNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta', 'comments'].includes(key)) return []
    return (Array.isArray(value) ? value : [value]).filter((v) => v && typeof v.type === 'string')
  })
}

function ancestor(node: ZipNode, type: string): ZipNode | undefined {
  const seen = new Set<ZipNode>()
  for (let current: ZipNode | undefined = node; current && !seen.has(current); current = current.parent) {
    if (current.type === type) return current
    seen.add(current)
  }
  return undefined
}

interface Value {
  key: string
  subject: string
  type: string
  parts: Value[]
  sources: Set<string>
  safe: boolean
  normalized: boolean
  canonical: boolean
  boundary: boolean
  base?: string
}
interface State { env: Map<string, Value>; facts: Set<string> }
interface WriteContext { args: Value[]; facts: Set<string> }

function value(key: string, type = '', parts: Value[] = [], flags: Partial<Value> = {}): Value {
  return {
    key, subject: key, type, parts, sources: new Set(parts.flatMap((p) => [...p.sources])),
    safe: false, normalized: false, canonical: false, boundary: false, ...flags,
  }
}
function copy(state: State): State { return { env: new Map(state.env), facts: new Set(state.facts) } }
function intersect(a: Set<string>, b: Set<string>): Set<string> { return new Set([...a].filter((k) => b.has(k))) }

/** Facts are tied to immutable value identities, so assignment cannot validate a replacement path. */
export class JavaZipSlipGuards {
  readonly sources = new Set<string>()
  private readonly callees = new Map<string, { owner: string; method: string; constructor: boolean }>()
  private readonly writes = new Map<string, WriteContext[]>()
  private readonly imports = new Map<string, string>()
  private readonly wildcards = new Set<string>()
  private readonly localTypes = new Set<string>()
  private readonly parameterKeys = new Map<string, number>()

  constructor(readonly method: ZipNode) {
    const unit = ancestor(method, 'CompileUnit')
    const collectClasses = (node: ZipNode): void => {
      if (node.type === 'ClassDefinition') this.localTypes.add(name(node.id))
      children(node).forEach(collectClasses)
    }
    if (unit) collectClasses(unit)
    for (const statement of unit?.body ?? []) {
      const imp = statement.type === 'SpreadElement' ? statement.argument : statement.type === 'VariableDeclaration' ? statement.init : statement
      if (imp?.type !== 'ImportExpression') continue
      const from = String(imp.from?.value ?? '')
      if (statement.type === 'SpreadElement') this.wildcards.add(from)
      else {
        const imported = name(imp.imported)
        this.imports.set(name(imp.local) || imported, imported ? `${from}.${imported}` : from)
      }
    }
    const state: State = { env: new Map(), facts: new Set() }
    const fields = ancestor(method, 'ClassDefinition')?.body ?? []
    for (const declaration of [...fields, ...(method.parameters ?? [])]) {
      if (declaration.type !== 'VariableDeclaration') continue
      state.env.set(name(declaration.id), value(zipNodeKey(declaration), this.resolveType(name(declaration.varType))))
    }
    for (const [index, parameter] of (method.parameters ?? []).entries()) this.parameterKeys.set(zipNodeKey(parameter), index)
    this.statement(method.body, state)
  }

  private resolveType(type: string): string {
    if (type.includes('.')) return type
    if (this.localTypes.has(type)) return `local.${type}`
    const imported = this.imports.get(type)
    if (imported) return imported
    const known = [...ARCHIVE_ENTRIES, ...Object.keys(NEXT_ENTRY_TYPES), FILE, PATH,
      'java.nio.file.Paths', 'java.nio.file.Files', 'java.io.FileOutputStream',
      'org.apache.commons.io.FilenameUtils', 'org.apache.commons.io.FileUtils']
    return known.find((t) => t.endsWith(`.${type}`) && this.wildcards.has(t.slice(0, -type.length - 1))) ?? type
  }

  private join(a: State | undefined, b: State | undefined): State | undefined {
    if (!a) return b
    if (!b) return a
    const env = new Map<string, Value>()
    for (const key of new Set([...a.env.keys(), ...b.env.keys()])) {
      const left = a.env.get(key)
      const right = b.env.get(key)
      if (left && right) env.set(key, left.key === right.key ? left : value(`join:${left.key}:${right.key}`, left.type === right.type ? left.type : '', [left, right]))
    }
    return { env, facts: intersect(a.facts, b.facts) }
  }

  private expression(node: ZipNode | undefined, state: State): Value {
    if (!node) return value('unknown')
    const key = zipNodeKey(node)
    if (node.type === 'Identifier') return state.env.get(node.name) ?? value(`identifier:${node.name}`, this.resolveType(node.name))
    if (node.type === 'Literal') return value(key, node.literalType === 'string' ? 'String' : '', [], { safe: true, boundary: /[\\/]$/.test(String(node.value)) })
    if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
      const target = name(node.id ?? node.left)
      const init = node.init ?? node.right
      const evaluated = init ? this.expression(init, state) : value(key)
      const result = node.varType ? { ...evaluated, type: this.resolveType(name(node.varType)) } : evaluated
      state.env.set(target.replace(/^this\./, ''), result)
      return result
    }
    if (node.type === 'MemberAccess') {
      const field = name(node).replace(/^this\./, '')
      if (state.env.has(field)) return state.env.get(field)!
      const object = this.expression(node.object, state)
      return value(key, '', [object], { boundary: object.type === FILE && node.property?.name === 'separator', safe: object.type === FILE && node.property?.name === 'separator' })
    }
    if (node.type === 'CastExpression') {
      const result = this.expression(node.expression ?? node.argument, state)
      return { ...result, type: this.resolveType(name(node.asType ?? node.castType ?? node.varType)) || result.type }
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const receiver = node.callee?.type === 'MemberAccess' ? this.expression(node.callee.object, state) : undefined
      const args: Value[] = (node.arguments ?? []).map((arg: ZipNode) => this.expression(arg, state))
      const parts = receiver ? [receiver, ...args] : args
      const method = name(node.callee?.property ?? node.callee)
      this.callees.set(key, {
        owner: node.type === 'NewExpression' ? this.resolveType(name(node.callee)) : receiver?.type ?? '',
        method: method.split('.').pop() ?? method,
        constructor: node.type === 'NewExpression',
      })
      const contexts = this.writes.get(key) ?? []
      contexts.push({ args, facts: new Set(state.facts) })
      this.writes.set(key, contexts)
      if (method === 'getName' && receiver && ARCHIVE_ENTRIES.has(receiver.type)) {
        this.sources.add(key)
        return value(key, 'String', [], { sources: new Set([key]) })
      }
      const basename = (method === 'getName' && receiver?.type === 'org.apache.commons.io.FilenameUtils') ||
        (method === 'getFileName' && receiver?.type === PATH)
      if (basename) {
        return value(key, method === 'getFileName' ? PATH : 'String', parts, { safe: true })
      }
      if (node.type === 'NewExpression') {
        const type = this.resolveType(name(node.callee))
        return value(key, type, args, { base: type === FILE && args.length > 1 ? args[0].subject : undefined })
      }
      if (receiver && ['getNextEntry', 'getNextJarEntry', 'getNextTarEntry'].includes(method)) {
        return value(key, NEXT_ENTRY_TYPES[receiver.type] ?? '', parts)
      }
      if (method === 'get' && receiver?.type === 'java.nio.file.Paths') return value(key, PATH, args, { base: args.length > 1 ? args[0].subject : undefined })
      if (method === 'resolve' && receiver?.type === PATH) return value(key, PATH, parts, { base: receiver.subject })
      if (receiver && ((method === 'getCanonicalPath' && receiver.type === FILE) || (method === 'getCanonicalFile' && receiver.type === FILE) || (['normalize', 'toRealPath'].includes(method) && receiver.type === PATH))) {
        return value(key, method === 'getCanonicalPath' ? 'String' : receiver.type, parts, {
          normalized: true, canonical: method.startsWith('getCanonical'), subject: receiver.subject, base: receiver.base,
        })
      }
      if (receiver && ((method === 'toPath' && receiver.type === FILE) || (method === 'toFile' && receiver.type === PATH) || method === 'toString')) {
        return value(key, method === 'toPath' ? PATH : method === 'toFile' ? FILE : 'String', parts, {
          subject: receiver.subject, normalized: receiver.normalized, canonical: receiver.canonical, base: receiver.base,
        })
      }
      return value(key, '', parts)
    }
    const parts = children(node).map((child) => this.expression(child, state))
    return value(key, parts.some((p) => p.type === 'String') ? 'String' : '', parts, {
      boundary: node.operator === '+' && Boolean(parts[parts.length - 1]?.boundary),
      canonical: node.operator === '+' && Boolean(parts[0]?.canonical),
      normalized: node.operator === '+' && Boolean(parts[0]?.normalized),
      subject: node.operator === '+' ? parts[0]?.subject ?? key : key,
    })
  }

  private conditionFacts(node: ZipNode | undefined, truth: boolean, state: State): Set<string> {
    if (!node) return new Set()
    if (node.type === 'UnaryExpression' && node.operator === '!') return this.conditionFacts(node.argument, !truth, state)
    if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator)) {
      const left = this.conditionFacts(node.left, truth, state)
      const right = this.conditionFacts(node.right, truth, state)
      return (node.operator === '&&') === truth ? new Set([...left, ...right]) : intersect(left, right)
    }
    if (node.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') return new Set()
    const receiver = this.expression(node.callee.object, state)
    const method = node.callee.property?.name
    if (!truth && method === 'contains' && node.arguments?.[0]?.type === 'Literal' && node.arguments[0].value === '..') return new Set([receiver.key])
    if (!truth || method !== 'startsWith' || !receiver.normalized) return new Set()
    const prefix = this.expression(node.arguments?.[0], state)
    if (prefix.sources.size || (receiver.base && receiver.base !== prefix.subject)) return new Set()
    // String.startsWith needs an actual separator; Path.startsWith compares whole path components.
    const confined = (receiver.type === PATH && prefix.type === PATH) ||
      (receiver.type === 'String' && prefix.boundary && (prefix.canonical || prefix.normalized))
    return confined ? new Set([receiver.subject]) : new Set()
  }

  private branch(state: State, test: ZipNode, truth: boolean): State {
    const result = copy(state)
    for (const key of this.conditionFacts(test, truth, result)) result.facts.add(key)
    return result
  }

  private statement(node: ZipNode | undefined, state: State): State | undefined {
    if (!node) return state
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') return state
    if (node.type === 'ScopedStatement' || node.type === 'Sequence') {
      let result: State | undefined = state
      const body: ZipNode[] = node.body ?? node.expressions ?? []
      const declarations = body.filter((n) => n.type === 'VariableDeclaration').map((n) => name(n.id))
      const previous = new Map(declarations.map((n) => [n, state.env.get(n)]))
      for (const child of body) {
        if (!result) break
        result = this.statement(child, result)
      }
      if (result) for (const [key, old] of previous) {
        if (old) result.env.set(key, old)
        else result.env.delete(key)
      }
      return result
    }
    if (node.type === 'IfStatement') {
      this.expression(node.test, state)
      return this.join(this.statement(node.consequent, this.branch(state, node.test, true)), this.statement(node.alternative, this.branch(state, node.test, false)))
    }
    if (['ReturnStatement', 'ThrowStatement', 'ContinueStatement', 'BreakStatement'].includes(node.type ?? '')) {
      this.expression(node.argument, state)
      return undefined
    }
    if (['WhileStatement', 'ForStatement', 'RangeStatement'].includes(node.type ?? '')) {
      if (node.init) this.expression(node.init, state)
      const iteration = copy(state)
      // A loop back edge can replace outer locals. Discard inherited facts and identities for those bindings.
      const invalidate = (child: ZipNode): void => {
        if (child.type === 'FunctionDefinition' || child.type === 'ClassDefinition') return
        if (child.type === 'AssignmentExpression') {
          const key = name(child.left).replace(/^this\./, '')
          const old = iteration.env.get(key)
          if (old) iteration.env.set(key, value(`loop:${zipNodeKey(child)}`, old.type))
        }
        children(child).forEach(invalidate)
      }
      if (node.body) invalidate(node.body)
      this.expression(node.test ?? node.iterable, iteration)
      this.statement(node.body, node.isPostTest ? iteration : this.branch(iteration, node.test, true))
      // No body fact dominates the zero-iteration/loop-exit path.
      return this.join(state, iteration)
    }
    if (node.type === 'TryStatement') {
      let result = this.statement(node.body ?? node.block, copy(state))
      for (const handler of node.handlers ?? node.catchClauses ?? []) result = this.join(result, this.statement(handler.body, copy(state)))
      const finalizer = node.finalizer ?? node.finally
      return finalizer ? this.statement(finalizer, this.join(result, copy(state))!) : result
    }
    if (node.type === 'SwitchStatement' || node.type === 'LabeledStatement') {
      // Unsupported multi-way transfers never establish a must-fact after the construct.
      for (const child of children(node)) this.statement(child, copy(state))
      state.facts.clear()
      return state
    }
    this.expression(node.type === 'ExpressionStatement' ? node.expression : node, state)
    return state
  }

  private safeFor(v: Value, facts: Set<string>, source: string): boolean {
    if (v.safe || facts.has(v.key) || facts.has(v.subject)) return true
    const relevant = v.parts.filter((part) => part.sources.has(source))
    return relevant.length > 0 && relevant.every((part) => this.safeFor(part, facts, source))
  }

  protects(call: ZipNode, argIndex: number, source: ZipNode | undefined): boolean {
    const contexts = this.writes.get(zipNodeKey(call))
    const sourceKey = zipNodeKey(source)
    return Boolean(contexts?.length && contexts.every((context) => {
      const arg = context.args[argIndex]
      if (!arg) return false
      if (context.facts.has(arg.key) || context.facts.has(arg.subject)) return true
      return sourceKey && arg.sources.has(sourceKey) && this.safeFor(arg, context.facts, sourceKey)
    }))
  }

  /** Imported library classes may be absent from the Java symbol table (notably wildcard imports). */
  matchesCallee(call: ZipNode, rule: { calleeType?: string; fsig?: string }): boolean {
    const callee = this.callees.get(zipNodeKey(call))
    return Boolean(callee && rule.calleeType === callee.owner && rule.fsig === callee.method)
  }

  calleeInfo(call: ZipNode): { owner: string; method: string } | undefined {
    return this.callees.get(zipNodeKey(call))
  }

  parameterDependencies(call: ZipNode, argIndex: number): Set<number> {
    const result = new Set<number>()
    const visit = (v: Value): void => {
      const index = this.parameterKeys.get(v.key)
      if (index !== undefined) result.add(index)
      v.parts.forEach(visit)
    }
    for (const context of this.writes.get(zipNodeKey(call)) ?? []) {
      if (context.args[argIndex]) visit(context.args[argIndex])
    }
    return result
  }

  propagatesPath(call: ZipNode): boolean {
    const callee = this.callees.get(zipNodeKey(call))
    if (!callee) return false
    if (callee.constructor) return callee.owner === FILE
    if (callee.owner === 'java.nio.file.Paths') return callee.method === 'get'
    if (callee.owner === PATH) return ['resolve', 'normalize', 'toRealPath', 'toFile', 'getFileName', 'toString'].includes(callee.method)
    return callee.owner === FILE && ['toPath', 'getCanonicalFile', 'getCanonicalPath', 'getPath', 'getAbsolutePath', 'toString'].includes(callee.method)
  }
}

/**
 * Static Litestar route registration and request-parameter discovery.
 * Only bindings originating in Litestar's public API are recognized.
 */
type Ast = any
type Scope = Map<string, Binding | undefined>
type Module = { filename: string; name: string; pkg: string; body: Ast[] }
type Handler = { filename: string; node: Ast; dependencies: string[] }
type Binding =
  | { kind: 'module' | 'api'; name: string }
  | {
      kind: 'routes' | 'app' | 'controller' | 'init' | 'pluginClass' | 'plugin'
      handlers: Handler[]
      dependencies: string[]
    }
type Index = Map<string, Scope>
export type LitestarRoute = { filename: string; node: Ast; parameters: number[]; requestNames: string[] }

const decorators = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'options',
  'route',
  'websocket',
  'websocket_listener',
  'websocket_stream',
])
const frameworkModules = new Set([
  'litestar',
  'litestar.handlers',
  'litestar.controller',
  'litestar.router',
  'litestar.app',
  'litestar.di',
  'litestar.plugins',
  'litestar.params',
  'starlite',
  'starlite.handlers',
  'starlite.controller',
  'starlite.router',
  'starlite.app',
  'starlite.di',
  'starlite.params',
])
const apis = new Set([
  'Litestar',
  'Starlite',
  'Router',
  'Controller',
  'NamedDependency',
  'Dependency',
  'InitPlugin',
  'InitPluginProtocol',
  ...decorators,
])
const nonInput = new Set(['self', 'cls', 'state', 'scope', 'socket', 'request', 'context'])

/**
 * Read the name of an identifier or string literal.
 * @param node UAST node.
 * @returns {*} The name, if present.
 */
function name(node: Ast): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
  return undefined
}

/**
 * Derive importable module and package names relative to the scan root.
 * @param filename Source filename.
 * @param root Project import root.
 * @param body UAST statement container.
 * @returns {*} Module metadata.
 */
function moduleFor(filename: string, root: string, body: Ast[]): Module {
  const file = filename.replace(/\\/g, '/')
  const prefix = root.replace(/\\/g, '/').replace(/\/+$/, '')
  const parts = (file.startsWith(`${prefix}/`) ? file.slice(prefix.length + 1) : file).replace(/\.py$/, '').split('/')
  const isPackage = parts[parts.length - 1] === '__init__'
  if (isPackage) parts.pop()
  return { filename, name: parts.join('.'), pkg: (isPackage ? parts : parts.slice(0, -1)).join('.'), body }
}

/**
 * Flatten statement containers emitted by the Python UAST parser.
 * @param body UAST statement container.
 * @returns {*} An ordered statement list.
 */
function statements(body: Ast): Ast[] {
  if (!body) return []
  if (Array.isArray(body)) return body.flatMap(statements)
  if (body.type === 'Sequence') return statements(body.expressions)
  if (body.type === 'BlockStatement' || body.type === 'ScopedStatement') return statements(body.body)
  return [body]
}

/**
 * Resolve relative import paths against the current package.
 * @param imported Imported module name.
 * @param file Current module.
 * @returns {*} The absolute module name, if valid.
 */
function absoluteModule(imported: string, file: Module): string | undefined {
  if (!imported.startsWith('.')) return imported
  const dots = imported.match(/^\.+/)![0].length
  const pkg = file.pkg ? file.pkg.split('.') : []
  if (dots > pkg.length) return undefined
  const tail = imported.slice(dots)
  return [...pkg.slice(0, pkg.length - dots + 1), ...(tail ? [tail] : [])].join('.')
}

/**
 * Resolve an exported symbol, preferring project modules over external API names.
 * @param module Module name.
 * @param key Requested symbol or argument name.
 * @param modules Module export index.
 * @returns {*} A known symbol binding.
 */
function member(module: string, key: string, modules: Index): Binding | undefined {
  const local = modules.get(module)
  if (local?.has(key)) return local.get(key)
  const child = `${module}.${key}`
  if (modules.has(child) || frameworkModules.has(child)) return { kind: 'module', name: child }
  if (!local && frameworkModules.has(module) && apis.has(key)) return { kind: 'api', name: key }
  return undefined
}

/**
 * Read a keyword or positional Python argument from UAST.
 * @param call Call expression.
 * @param key Requested symbol or argument name.
 * @param index Fallback positional argument index.
 * @returns {*} The argument expression.
 */
function argument(call: Ast, key: string, index = -1): Ast {
  const args = call?.arguments || []
  return (
    args.find((a: Ast) => a.type === 'VariableDeclaration' && name(a.id) === key)?.init ??
    args.filter((a: Ast) => a.type !== 'VariableDeclaration')[index]
  )
}

/**
 * Read properties of a UAST object expression.
 * @param node UAST node.
 * @returns {*} The property list.
 */
function properties(node: Ast): Ast[] {
  return node?.type === 'ObjectExpression' ? node.properties || [] : []
}

/**
 * Extract statically declared dependency injection names.
 * @param node UAST node.
 * @returns {*} Dependency identifiers.
 */
function dependencyKeys(node: Ast): string[] {
  return properties(node)
    .map((p) => name(p.key))
    .filter((key): key is string => key !== undefined)
}

/**
 * Apply enclosing dependency names without mutating shared handlers.
 * @param handlers Handler records.
 * @param keys Enclosing dependency names.
 * @returns {*} New route handler records.
 */
function withDependencies(handlers: Handler[], keys: string[]): Handler[] {
  return handlers.map((h) => ({ ...h, dependencies: [...new Set([...h.dependencies, ...keys])] }))
}

/**
 * Extract handlers from route, controller or application bindings.
 * @param binding Known symbol binding.
 * @returns {*} The registered handlers.
 */
function routeHandlers(binding: Binding | undefined): Handler[] {
  return binding?.kind === 'routes' || binding?.kind === 'controller' || binding?.kind === 'app' ? binding.handlers : []
}

/**
 * Resolve an import via the module index.
 * @param node UAST node.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} The imported binding.
 */
function resolveImport(node: Ast, file: Module, modules: Index): Binding | undefined {
  const imported = name(node.imported)
  if (!imported) return undefined
  if (!node.from) return { kind: 'module', name: imported }
  const from = name(node.from)
  const absolute = from === undefined ? undefined : absoluteModule(from, file)
  return absolute === undefined ? undefined : member(absolute, imported, modules)
}

/**
 * Resolve expression provenance without executing Python.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} The known static binding.
 */
function resolve(node: Ast, scope: Scope, file: Module, modules: Index): Binding | undefined {
  if (!node) return undefined
  switch (node.type) {
    case 'Identifier':
      return scope.get(node.name)
    case 'ImportExpression':
      return resolveImport(node, file, modules)
    case 'MemberAccess': {
      if (node.computed) return undefined
      const obj = resolve(node.object, scope, file, modules)
      const key = name(node.property)
      return obj?.kind === 'module' && key ? member(obj.name, key, modules) : undefined
    }
    case 'ObjectExpression': {
      const entries = properties(node)
      // UAST represents Python lists and tuples as numerically keyed objects.
      if (entries.some((p) => typeof p.key?.value !== 'number')) return undefined
      return {
        kind: 'routes',
        dependencies: [],
        handlers: entries.flatMap((p) => routeHandlers(resolve(p.value, scope, file, modules))),
      }
    }
    case 'CallExpression':
      // The constructor and expression resolvers are mutually recursive.
      // eslint-disable-next-line @typescript-eslint/no-use-before-define
      return resolveCall(node, scope, file, modules)
    default:
      return undefined
  }
}

/**
 * Interpret only known framework route and app constructors.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} A route, app or plugin binding.
 */
function resolveCall(node: Ast, scope: Scope, file: Module, modules: Index): Binding | undefined {
  const callee = resolve(node.callee, scope, file, modules)
  if (callee?.kind === 'pluginClass') return { ...callee, kind: 'plugin' }
  if (callee?.kind !== 'api' || !['Litestar', 'Starlite', 'Router'].includes(callee.name)) return undefined
  const deps = dependencyKeys(argument(node, 'dependencies'))
  const handlers = [...routeHandlers(resolve(argument(node, 'route_handlers', 0), scope, file, modules))]
  if (callee.name !== 'Router') {
    // Init hooks recursively resolve registered callback and plugin expressions.
    // eslint-disable-next-line @typescript-eslint/no-use-before-define
    handlers.push(...resolveInitHandlers(argument(node, 'on_app_init'), 'init', scope, file, modules))
    // eslint-disable-next-line @typescript-eslint/no-use-before-define
    handlers.push(...resolveInitHandlers(argument(node, 'plugins'), 'plugin', scope, file, modules))
  }
  return {
    kind: callee.name === 'Router' ? 'routes' : 'app',
    handlers: withDependencies(handlers, deps),
    dependencies: deps,
  }
}

/**
 * Discover a handler only when its decorator resolves to Litestar.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} The handler with explicit dependency names.
 */
function decorated(node: Ast, scope: Scope, file: Module, modules: Index): Handler | undefined {
  const matched = (node._meta?.decorators || []).filter((d: Ast) => {
    const binding = resolve(d.type === 'CallExpression' ? d.callee : d, scope, file, modules)
    return binding?.kind === 'api' && decorators.has(binding.name)
  })
  if (!matched.length) return undefined
  const deps: string[] = matched.flatMap((d: Ast) => dependencyKeys(argument(d, 'dependencies')))
  // NamedDependency[T] and legacy Dependency() are DI, not request parameters.
  for (const param of node.parameters || []) {
    const id = param.varType?.id
    const annotation = typeof id === 'string' ? scope.get(id) : resolve(id, scope, file, modules)
    const initializer = resolve(param.init?.callee, scope, file, modules)
    if (
      param.id?.name &&
      ((annotation?.kind === 'api' && annotation.name === 'NamedDependency') ||
        (initializer?.kind === 'api' && initializer.name === 'Dependency'))
    )
      deps.push(param.id.name)
  }
  return { filename: file.filename, node, dependencies: deps }
}

/**
 * Identify literal AppConfig route or dependency list mutations.
 * @param expr Configuration or call expression.
 * @param configName AppConfig parameter name.
 * @returns {*} The affected configuration field and value.
 */
function configMutation(expr: Ast, configName: string): { field: string; value: Ast } | undefined {
  if (expr?.type !== 'CallExpression' || expr.callee?.type !== 'MemberAccess') return undefined
  const method = name(expr.callee.property)
  const receiver = expr.callee.object
  if (receiver?.type !== 'MemberAccess' || name(receiver.object) !== configName) return undefined
  const field = name(receiver.property)
  if (
    (field === 'route_handlers' && (method === 'append' || method === 'extend')) ||
    (field === 'dependencies' && method === 'update')
  )
    return { field, value: argument(expr, 'value', 0) }
  return undefined
}

/**
 * Collect routes contributed by a statically defined initialization hook.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} Handlers registered in the hook.
 */
function initRoutes(node: Ast, scope: Scope, file: Module, modules: Index): Handler[] {
  // on_app_init receives AppConfig as its first (non-self) argument.
  const configName = node.parameters?.[0]?.id?.name
  if (!configName) return []
  const handlers: Handler[] = []
  const deps: string[] = []
  const child = new Map(scope)
  for (const param of node.parameters || []) if (param.id?.name) child.set(param.id.name, undefined)
  const isConfigField = (n: Ast, field: string) =>
    n?.type === 'MemberAccess' && name(n.object) === configName && name(n.property) === field
  for (const stmt of statements(node.body)) {
    if (stmt.type === 'AssignmentExpression') {
      if (isConfigField(stmt.left, 'route_handlers'))
        handlers.push(...routeHandlers(resolve(stmt.right, child, file, modules)))
      if (isConfigField(stmt.left, 'dependencies')) deps.push(...dependencyKeys(stmt.right))
    }
    const mutation = configMutation(stmt.expression, configName)
    if (mutation?.field === 'route_handlers')
      handlers.push(...routeHandlers(resolve(mutation.value, child, file, modules)))
    if (mutation?.field === 'dependencies') deps.push(...dependencyKeys(mutation.value))
    if (stmt.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier')
      child.set(stmt.left.name, resolve(stmt.right, child, file, modules))
  }
  return withDependencies(handlers, deps)
}

/**
 * Resolve callbacks or plugin instances explicitly passed to the application.
 * @param node Initializer expression.
 * @param kind Initializer binding kind.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} Routes registered by the initializer.
 */
function resolveInitHandlers(
  node: Ast,
  kind: 'init' | 'plugin',
  scope: Scope,
  file: Module,
  modules: Index
): Handler[] {
  if (!node) return []
  if (node.type === 'ObjectExpression') {
    return properties(node).flatMap((p) => resolveInitHandlers(p.value, kind, scope, file, modules))
  }
  const binding = resolve(node, scope, file, modules)
  return binding?.kind === kind ? binding.handlers : []
}

/**
 * Collect Litestar controller methods and initialization plugin hooks.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} The controller or plugin binding.
 */
function classBinding(node: Ast, scope: Scope, file: Module, modules: Index): Binding | undefined {
  const bases = (node.supers || []).map((base: Ast) => resolve(base, scope, file, modules))
  const body = statements(node.body)
  const controller = bases.some(
    (b: Binding | undefined) => b?.kind === 'controller' || (b?.kind === 'api' && b.name === 'Controller')
  )
  if (controller) {
    const deps = body.flatMap((s) => (name(s.left || s.id) === 'dependencies' ? dependencyKeys(s.right || s.init) : []))
    const overrides = new Set(body.filter((s) => s.type === 'FunctionDefinition').map((s) => s.id?.name))
    const inherited = bases
      .flatMap((b: Binding | undefined) => (b?.kind === 'controller' ? b.handlers : []))
      .filter((h: Handler) => !overrides.has(h.node.id?.name))
    const handlers = body.flatMap((s) => {
      const h = s.type === 'FunctionDefinition' ? decorated(s, scope, file, modules) : undefined
      return h ? [h] : []
    })
    return { kind: 'controller', handlers: withDependencies([...inherited, ...handlers], deps), dependencies: deps }
  }
  if (
    bases.some((b: Binding | undefined) => b?.kind === 'api' && ['InitPlugin', 'InitPluginProtocol'].includes(b.name))
  ) {
    const method = body.find((s) => s.type === 'FunctionDefinition' && s.id?.name === 'on_app_init')
    if (method) return { kind: 'pluginClass', handlers: initRoutes(method, scope, file, modules), dependencies: [] }
  }
  return undefined
}

/**
 * Update bindings in declaration order, including shadowing.
 * @param node UAST node.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 */
function declaration(node: Ast, scope: Scope, file: Module, modules: Index): void {
  if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left?.type === 'Identifier') {
    scope.set(node.left.name, resolve(node.right, scope, file, modules))
  } else if (node.type === 'VariableDeclaration' && node.id?.type === 'Identifier') {
    scope.set(node.id.name, resolve(node.init, scope, file, modules))
  } else if (node.type === 'FunctionDefinition' && node.id?.name) {
    const handler = decorated(node, scope, file, modules)
    if (handler) scope.set(node.id.name, { kind: 'routes', handlers: [handler], dependencies: [] })
    else {
      const hooks = initRoutes(node, scope, file, modules)
      scope.set(node.id.name, hooks.length ? { kind: 'init', handlers: hooks, dependencies: [] } : undefined)
    }
  } else if (node.type === 'ClassDefinition' && node.id?.name) {
    scope.set(node.id.name, classBinding(node, scope, file, modules))
  }
}

/**
 * Create a source-location identity for route deduplication.
 * @param h Handler record.
 * @returns {*} The handler identity.
 */
function handlerKey(h: Handler): string {
  return `${h.filename}:${h.node.id?.name}:${h.node.loc?.start?.line}`
}

/**
 * Compare bindings across import propagation passes.
 * @param binding Known symbol binding.
 * @returns {*} A deterministic binding summary.
 */
function fingerprint(binding: Binding | undefined): string {
  if (!binding) return ''
  if ('name' in binding) return `${binding.kind}:${binding.name}`
  const keys = binding.handlers.map((h) => [handlerKey(h), h.dependencies.join(',')].join(':')).join(';')
  return `${binding.kind}:${keys}`
}

/**
 * Propagate cross-module import aliases using a bounded fixed point.
 * @param files Project source modules.
 * @returns {*} The module export index.
 */
function indexModules(files: Module[]): Index {
  const modules: Index = new Map(files.map((f) => [f.name, new Map()]))
  // Bounded import propagation prevents non-termination with circular imports.
  for (let pass = 0; pass < 12; pass++) {
    let changed = false
    for (const file of files) {
      const scope: Scope = new Map()
      for (const node of statements(file.body)) declaration(node, scope, file, modules)
      const previous = modules.get(file.name)!
      if (
        scope.size !== previous.size ||
        [...scope].some(([k, v]) => !previous.has(k) || fingerprint(v) !== fingerprint(previous.get(k)))
      )
        changed = true
      modules.set(file.name, scope)
    }
    if (!changed) break
  }
  return modules
}

/**
 * Recognize explicit app.register calls on known applications.
 * @param expr Configuration or call expression.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @returns {*} Registered handlers.
 */
function registeredViaMethod(expr: Ast, scope: Scope, file: Module, modules: Index): Handler[] {
  if (
    expr?.type !== 'CallExpression' ||
    expr.callee?.type !== 'MemberAccess' ||
    name(expr.callee.property) !== 'register'
  )
    return []
  const receiver = resolve(expr.callee.object, scope, file, modules)
  if (receiver?.kind !== 'app') return []
  return withDependencies(
    routeHandlers(resolve(argument(expr, 'value', 0), scope, file, modules)),
    receiver.dependencies
  )
}

/**
 * Collect application registrations in lexical order including factory bodies.
 * @param body UAST statement container.
 * @param scope Current lexical bindings.
 * @param file Current module.
 * @param modules Module export index.
 * @param found Accumulated registered handlers.
 * @param depth Current recursion depth.
 */
function scan(body: Ast, scope: Scope, file: Module, modules: Index, found: Handler[], depth = 0): void {
  if (depth > 32) return
  for (const node of statements(body)) {
    const expr = node.expression || node.right || node.init || node.argument || node.value
    const b = resolve(expr, scope, file, modules)
    if (b?.kind === 'app') found.push(...b.handlers)
    found.push(...registeredViaMethod(expr, scope, file, modules))
    if (node.type === 'FunctionDefinition') {
      const child = new Map(scope)
      for (const p of node.parameters || []) if (p.id?.name) child.set(p.id.name, undefined)
      scan(node.body, child, file, modules, found, depth + 1)
    }
    declaration(node, scope, file, modules)
  }
}

/**
 * Discover registered handlers and their scoped sources.
 * @param files Project source modules.
 * @param root Project import root.
 * @returns {*} Unique registered routes.
 */
export function collectLitestarRoutes(files: Record<string, Ast>, root: string): LitestarRoute[] {
  const source = Object.entries(files)
    .filter(([, ast]) => Array.isArray(ast?.body))
    .map(([filename, ast]) => moduleFor(filename, root, ast.body))
  const modules = indexModules(source)
  const found: Handler[] = []
  for (const file of source) scan(file.body, new Map(), file, modules, found)
  const routes = new Map<string, LitestarRoute>()
  for (const handler of found) {
    const { filename, node, dependencies } = handler
    const id = handlerKey(handler)
    const route = routes.get(id) || { filename, node, parameters: [], requestNames: [] }
    ;(node.parameters || []).forEach((p: Ast, i: number) => {
      const n = p.id?.name
      if (!n || dependencies.includes(n)) return
      if (n === 'request' || n === 'socket') {
        if (!route.requestNames.includes(n)) route.requestNames.push(n)
      } else if (!nonInput.has(n) && !route.parameters.includes(i)) {
        route.parameters.push(i)
      }
    })
    routes.set(id, route)
  }
  return [...routes.values()]
}

/**
 * Build a location key that survives AST cloning in the interpreter.
 * @param node UAST node.
 * @returns {*} The identifier location key.
 */
export function receiverKey(node: Ast): string | undefined {
  const start = node?.loc?.start
  return start && node.type === 'Identifier'
    ? [node.loc.sourcefile?.replace(/\\/g, '/'), start.line, start.column, node.name].join(':')
    : undefined
}

/**
 * Update request aliases after a straight-line assignment.
 * @param node UAST node.
 * @param env Request alias environment.
 */
function updateAlias(node: Ast, env: Map<string, string>): void {
  const left = node.left || node.id
  const right = node.right || node.init
  if (left?.type !== 'Identifier') return
  const value = right?.type === 'Identifier' ? env.get(right.name) : undefined
  if (value && (node.type !== 'AssignmentExpression' || node.operator === '=')) env.set(left.name, value)
  else env.delete(left.name)
}

/**
 * Identify direct request/socket accesses and simple aliases without tainting their containers.
 * @param route Registered route.
 * @returns {*} Receiver identities indexed by source location.
 */
export function collectRequestReceivers(route: LitestarRoute): Map<string, string> {
  const uses = new Map<string, string>()
  const aliases = new Map(route.requestNames.map((n) => [n, n]))
  // The visitor mirrors UAST statement semantics and delegates assignment updates.
  // eslint-disable-next-line complexity
  const visit = (node: Ast, env: Map<string, string>, depth = 0): void => {
    if (!node || typeof node !== 'object' || depth > 64) return
    if (Array.isArray(node)) {
      for (const child of node) visit(child, env, depth + 1)
      return
    }
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') return
    if (node.type === 'Identifier') {
      const kind = env.get(node.name)
      const key = receiverKey(node)
      if (kind && key) uses.set(key, kind)
      return
    }
    if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      visit(node.right || node.init, env, depth + 1)
      if ((node.left || node.id)?.type !== 'Identifier') visit(node.left || node.id, env, depth + 1)
      updateAlias(node, env)
      return
    }
    // Do not let assignments inside one conditional branch shadow aliases in other branches.
    const branch = /^(If|Try|For|While|Switch|With)/.test(node.type || '')
    for (const [key, child] of Object.entries(node)) {
      if (['_meta', 'loc', 'parent', 'id', 'varType'].includes(key)) continue
      visit(child, branch ? new Map(env) : env, depth + 1)
    }
  }
  visit(route.node.body, aliases)
  return uses
}

/** Static Django Ninja route declaration metadata. Does not execute Python. */
type Node = {
  type?: string
  name?: string
  value?: unknown
  id?: Node
  init?: Node
  varType?: Node
  kind?: string
  left?: Node
  right?: Node
  operator?: string
  imported?: Node
  from?: Node
  object?: Node
  property?: Node
  computed?: boolean
  callee?: Node
  arguments?: Node[]
  properties?: Array<{ type?: string; key?: Node; value?: Node }>
  parameters?: Node[]
  supers?: Node[]
  body?: Node | Node[]
  expressions?: Node[]
  expression?: Node
  _meta?: { decorators?: Node[]; isAsync?: boolean; parameterKind?: string }
}

type Constructor = 'NinjaAPI' | 'Router'
type Binding =
  | { kind: 'module'; name: string }
  | { kind: 'constructor'; name: Constructor }
  | { kind: 'schema' }
  | { kind: 'instance'; name: Constructor; identity: Node }

export type DjangoNinjaRoute = {
  handler: string
  receiver: Constructor
  method: string
  declaredHttpMethods?: string[]
  parameterNames: string[]
  isAsync: boolean
  signature: DjangoNinjaParameter[]
}

export type DjangoNinjaParameter = {
  name: string
  kind: 'positional_only' | 'positional_or_keyword' | 'keyword_only' | 'var_positional' | 'var_keyword' | 'unknown'
  annotation: 'unannotated' | 'primitive' | 'structured'
  primitiveType?: string
  hasDefault: boolean
  defaultForm?: 'literal' | 'call' | 'expression'
  schemaDeclaration?: true
}

const parameterKinds: ReadonlySet<string> = new Set([
  'positional_only',
  'positional_or_keyword',
  'keyword_only',
  'var_positional',
  'var_keyword',
])

export type DjangoNinjaProjectRoute = DjangoNinjaRoute & {
  module: string
  registration: 'api-declared' | 'router-attached' | 'router-unattached'
}

type Instance = Extract<Binding, { kind: 'instance' }>
type Declaration = { metadata: DjangoNinjaRoute; instance: Instance; module: string }
type ModuleResult = { bindings: Map<string, Binding>; declarations: Declaration[]; mounts: [Instance, Instance][] }
type ResolveContext = {
  module: string
  isPackage: boolean
  localModules: ReadonlySet<string>
  load: (module: string) => ModuleResult | undefined
}

const methods = new Set(['get', 'post', 'put', 'patch', 'delete', 'api_operation'])
const standardHttpMethods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'])
const moduleNames = new Set(['ninja', 'ninja.main', 'ninja.router'])

/**
 * Return a literal or identifier name without evaluation.
 * @param node UAST name node.
 * @returns {string|undefined} Static name, if available.
 */
function name(node?: Node): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
  return undefined
}

/**
 * Limit recognition to documented constructors in their respective modules.
 * @param module Imported module name.
 * @param symbol Imported symbol name.
 * @returns {Binding|undefined} Known constructor binding, if available.
 */
function constructorBinding(module: string, symbol?: string): Binding | undefined {
  if (module === 'ninja' && symbol === 'Schema') return { kind: 'schema' }
  if ((module === 'ninja' || module === 'ninja.main') && symbol === 'NinjaAPI') {
    return { kind: 'constructor', name: 'NinjaAPI' }
  }
  if ((module === 'ninja' || module === 'ninja.router') && symbol === 'Router') {
    return { kind: 'constructor', name: 'Router' }
  }
  return undefined
}

/**
 * Resolve Python relative imports against the provided package, not the filesystem.
 * @param from Imported module expression.
 * @param context Current module context.
 * @returns {string|undefined} Absolute module name, if known.
 */
function importModule(from: string, context?: ResolveContext): string | undefined {
  if (!from.startsWith('.')) return from
  if (!context) return undefined
  const dots = from.length - from.replace(/^\.+/, '').length
  const parts = context.module.split('.')
  if (!context.isPackage) parts.pop()
  if (dots > parts.length) return undefined
  const suffix = from.slice(dots)
  return [...parts.slice(0, parts.length - dots + 1), ...(suffix ? [suffix] : [])].join('.')
}

/**
 * Resolve a project export first; do not mistake a local module for the external package.
 * @param from Imported module name.
 * @param symbol Requested export.
 * @param context Current module context.
 * @returns {Binding|undefined} Known export binding, if available.
 */
function importMember(from: string, symbol: string | undefined, context?: ResolveContext): Binding | undefined {
  const module = importModule(from, context)
  if (!module || !symbol) return undefined
  if (context?.localModules.has(module)) {
    const exports = context.load(module)?.bindings
    if (exports?.has(symbol)) return exports.get(symbol)
    if (context.localModules.has(`${module}.${symbol}`)) return { kind: 'module', name: `${module}.${symbol}` }
    return undefined
  }
  if (context?.localModules.has(`${module}.${symbol}`)) return { kind: 'module', name: `${module}.${symbol}` }
  if (context?.localModules.has('ninja') && (module === 'ninja' || module.startsWith('ninja.'))) return undefined
  return constructorBinding(module, symbol)
}

/**
 * Recognize an explicit import expression.
 * @param node Import expression.
 * @param context Current module context.
 * @returns {Binding|undefined} Known import binding, if available.
 */
function resolveImport(node: Node, context?: ResolveContext): Binding | undefined {
  const imported = name(node.imported)
  const from = name(node.from)
  if (from) return importMember(from, imported, context)
  if (imported && (context?.localModules.has(imported) || moduleNames.has(imported))) {
    return { kind: 'module', name: imported }
  }
  return undefined
}

/**
 * Resolve names through only the explicitly recognized import and assignment forms.
 * @param node UAST expression.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 * @returns {Binding|undefined} Known binding, if available.
 */
function resolve(
  node: Node | undefined,
  bindings: ReadonlyMap<string, Binding>,
  context?: ResolveContext
): Binding | undefined {
  if (!node) return undefined
  switch (node.type) {
    case 'Identifier':
      return bindings.get(node.name || '')
    case 'ImportExpression':
      return resolveImport(node, context)
    case 'MemberAccess': {
      if (node.computed) return undefined
      const object = resolve(node.object, bindings, context)
      return object?.kind === 'module' ? importMember(object.name, name(node.property), context) : undefined
    }
    case 'CallExpression': {
      const callee = resolve(node.callee, bindings, context)
      return callee?.kind === 'constructor' ? { kind: 'instance', name: callee.name, identity: node } : undefined
    }
    default:
      return undefined
  }
}

/**
 * Flatten the UAST's ordered module statement containers.
 * @param body UAST statement container.
 * @returns {Node[]} Ordered statements.
 */
function statements(body: Node | Node[] | undefined): Node[] {
  if (!body) return []
  if (Array.isArray(body)) return body.flatMap(statements)
  if (body.type === 'Sequence') return statements(body.expressions)
  if (body.type === 'BlockStatement' || body.type === 'ScopedStatement') return statements(body.body)
  return [body]
}

/**
 * Describe an annotation without copying its contents.
 * @param parameter UAST parameter declaration.
 * @returns {string} Annotation category.
 */
function annotationCategory(parameter: Node): DjangoNinjaParameter['annotation'] {
  if (!parameter.varType || parameter.varType.type === 'DynamicType') return 'unannotated'
  if (parameter.varType.type === 'PrimitiveType') return 'primitive'
  return 'structured'
}

/**
 * Describe only the syntactic form of a default, without inspecting its value or callee.
 * @param initializer UAST initialization expression.
 * @returns {string} Default expression category.
 */
function defaultForm(initializer: Node): NonNullable<DjangoNinjaParameter['defaultForm']> {
  if (initializer.type === 'Literal') return 'literal'
  if (initializer.type === 'CallExpression') return 'call'
  return 'expression'
}

/**
 * Describe signature shape without copying defaults or inferring external input control.
 * @param node UAST function declaration.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 * @returns {DjangoNinjaParameter[]} Signature parameter metadata.
 */
function signature(
  node: Node,
  bindings: ReadonlyMap<string, Binding>,
  context: ResolveContext
): DjangoNinjaParameter[] {
  const parameters: DjangoNinjaParameter[] = []
  for (const parameter of node.parameters || []) {
    const parameterName = name(parameter.id)
    if (!parameterName) continue
    const parserKind = parameter._meta?.parameterKind
    const kind = parserKind && parameterKinds.has(parserKind) ? (parserKind as DjangoNinjaParameter['kind']) : 'unknown'
    const annotation = annotationCategory(parameter)
    const declaredSchema =
      parameter.varType?.type === 'ScopedType' && resolve(parameter.varType.id, bindings, context)?.kind === 'schema'
    parameters.push({
      name: parameterName,
      kind,
      annotation,
      ...(annotation === 'primitive' && parameter.varType?.kind ? { primitiveType: parameter.varType.kind } : {}),
      hasDefault: parameter.init != null,
      ...(parameter.init != null ? { defaultForm: defaultForm(parameter.init) } : {}),
      ...(declaredSchema ? { schemaDeclaration: true as const } : {}),
    })
  }
  return parameters
}

/**
 * Decode a literal method list emitted as indexed ObjectProperty nodes by YASA-UAST.
 * Dynamic expressions and nonstandard verb names remain unresolved.
 * @param decorator Static decorator call.
 * @returns {string[]|undefined} Declared verbs, when all entries are recognized.
 */
function declaredOperationMethods(decorator: Node): string[] | undefined {
  const args = decorator.arguments || []
  const list = args.find((arg) => arg.type === 'VariableDeclaration' && name(arg.id) === 'methods')?.init ?? args[0]
  if (list?.type !== 'ObjectExpression' || !list.properties?.length) return undefined
  const values: string[] = []
  for (const [index, property] of list.properties.entries()) {
    if (property.type !== 'ObjectProperty' || property.key?.type !== 'Literal' || property.key.value !== index)
      return undefined
    const value = property.value
    if (value?.type !== 'Literal' || typeof value.value !== 'string') return undefined
    const method = value.value.toUpperCase()
    if (!standardHttpMethods.has(method)) return undefined
    if (!values.includes(method)) values.push(method)
  }
  return values
}

/**
 * Recognize declared HTTP methods only when the receiver has Ninja provenance.
 * @param node Function declaration.
 * @param decorator Decorator expression.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 * @returns {Declaration|undefined} Static declaration, if recognized.
 */
function route(
  node: Node,
  decorator: Node,
  bindings: ReadonlyMap<string, Binding>,
  context: ResolveContext
): Declaration | undefined {
  const { callee } = decorator
  if (decorator.type !== 'CallExpression' || callee?.type !== 'MemberAccess' || callee.computed) return undefined
  const method = name(callee.property)
  const receiver = resolve(callee.object, bindings, context)
  const handler = name(node.id)
  if (!method || !methods.has(method) || receiver?.kind !== 'instance' || !handler) return undefined
  const parameters = signature(node, bindings, context)
  const declaredHttpMethods = method === 'api_operation' ? declaredOperationMethods(decorator) : undefined
  return {
    module: context.module,
    instance: receiver,
    metadata: {
      handler,
      receiver: receiver.name,
      method,
      ...(declaredHttpMethods ? { declaredHttpMethods } : {}),
      // These are signature names, not an assertion that all parameters are user-controlled.
      parameterNames: parameters.map((p) => p.name),
      isAsync: node._meta?.isAsync === true,
      signature: parameters,
    },
  }
}

/**
 * Apply a module binding update in declaration order, invalidating shadowed names.
 * @param node UAST declaration or assignment.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 */
function update(node: Node, bindings: Map<string, Binding>, context: ResolveContext): void {
  if (
    !['AssignmentExpression', 'VariableDeclaration', 'FunctionDefinition', 'ClassDefinition'].includes(node.type || '')
  ) {
    return
  }
  const target = node.type === 'AssignmentExpression' ? node.left : node.id
  const key = name(target)
  if (!key || target?.type !== 'Identifier') return
  let value: Binding | undefined
  if (node.type === 'VariableDeclaration') value = resolve(node.init, bindings, context)
  if (node.type === 'AssignmentExpression' && node.operator === '=') value = resolve(node.right, bindings, context)
  // Recognize only simple, explicitly resolved schema inheritance. No request binding is inferred.
  if (node.type === 'ClassDefinition' && node.supers?.length === 1) {
    if (resolve(node.supers[0], bindings, context)?.kind === 'schema') value = { kind: 'schema' }
  }
  if (value) bindings.set(key, value)
  else bindings.delete(key)
}

/**
 * Identify a static add_router relation, without resolving URLs or running the API.
 * @param node UAST statement.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 * @returns {Instance[]|undefined} Static registration relation, if recognized.
 */
function routerMount(
  node: Node,
  bindings: ReadonlyMap<string, Binding>,
  context: ResolveContext
): [Instance, Instance] | undefined {
  const { callee } = node
  if (node.type !== 'CallExpression' || callee?.type !== 'MemberAccess' || callee.computed) return undefined
  if (name(callee.property) !== 'add_router') return undefined
  const parent = resolve(callee.object, bindings, context)
  const args = node.arguments || []
  const childExpr =
    args.find((arg) => arg.type === 'VariableDeclaration' && name(arg.id) === 'router')?.init ??
    args.filter((arg) => arg.type !== 'VariableDeclaration')[1]
  const child = resolve(childExpr, bindings, context)
  if (parent?.kind !== 'instance' || child?.kind !== 'instance' || child.name !== 'Router') return undefined
  return [parent, child]
}

/**
 * Collect recognized decorators of a function declaration.
 * @param node UAST statement.
 * @param bindings Current lexical bindings.
 * @param context Current module context.
 * @returns {Declaration[]} Static declarations.
 */
function declaredRoutes(node: Node, bindings: ReadonlyMap<string, Binding>, context: ResolveContext): Declaration[] {
  if (node.type !== 'FunctionDefinition') return []
  const declarations: Declaration[] = []
  for (const decorator of node._meta?.decorators || []) {
    const declaration = route(node, decorator, bindings, context)
    if (declaration) declarations.push(declaration)
  }
  return declarations
}

/**
 * Collect module-level declaration metadata, not proof of URLConf registration.
 * @param ast Module UAST.
 * @param context Current module context.
 * @returns {ModuleResult} Module bindings and declarations.
 */
function analyzeModule(ast: Node, context: ResolveContext): ModuleResult {
  const bindings = new Map<string, Binding>()
  const declarations: Declaration[] = []
  const mounts: [Instance, Instance][] = []
  for (const stmt of statements(ast.body)) {
    const node = stmt.type === 'ExpressionStatement' && stmt.expression ? stmt.expression : stmt
    declarations.push(...declaredRoutes(node, bindings, context))
    const mount = routerMount(node, bindings, context)
    if (mount) mounts.push(mount)
    update(node, bindings, context)
  }
  return { bindings, declarations, mounts }
}

/**
 * Collect module-level declaration metadata, not proof of URLConf registration.
 * @param ast Module UAST.
 * @param localNinjaModule Whether a local module shadows the external package.
 * @returns {DjangoNinjaRoute[]} Static declarations.
 */
export function collectDjangoNinjaRoutes(ast: Node, localNinjaModule = false): DjangoNinjaRoute[] {
  if (localNinjaModule) return []
  return analyzeModule(ast, {
    module: '',
    isPackage: false,
    localModules: new Set(),
    load: () => undefined,
  }).declarations.map((d) => d.metadata)
}

/**
 * Walk the explicit attachment graph once, including repeated links and cycles.
 * @param mounts Static registration relations.
 * @returns {Set<Node>} Identities of statically attached routers.
 */
function attachedRouters(mounts: [Instance, Instance][]): Set<Node> {
  const children = new Map<Node, Node[]>()
  const attached = new Set<Node>()
  const pending: Node[] = []
  for (const [parent, child] of mounts) {
    const list = children.get(parent.identity) || []
    list.push(child.identity)
    children.set(parent.identity, list)
    if (parent.name === 'NinjaAPI' && !attached.has(child.identity)) {
      attached.add(child.identity)
      pending.push(child.identity)
    }
  }
  for (let i = 0; i < pending.length; i += 1) {
    for (const child of children.get(pending[i]) || []) {
      if (!attached.has(child)) {
        attached.add(child)
        pending.push(child)
      }
    }
  }
  return attached
}

/**
 * Summarize registration without asserting runtime reachability.
 * @param instance Declaring instance.
 * @param attached Statically attached router identities.
 * @returns {string} Static declaration classification.
 */
function registration(instance: Instance, attached: ReadonlySet<Node>): DjangoNinjaProjectRoute['registration'] {
  if (instance.name === 'NinjaAPI') return 'api-declared'
  return attached.has(instance.identity) ? 'router-attached' : 'router-unattached'
}

/**
 * Analyze a supplied set of modules identified by dotted names.
 * Package entries use names ending in .__init__. Cyclic imports are unresolved,
 * and only statically evident router attachment is reported.
 * @param project Module UAST map.
 * @returns {DjangoNinjaProjectRoute[]} Static project declarations.
 */
export function collectDjangoNinjaProjectRoutes(project: Readonly<Record<string, Node>>): DjangoNinjaProjectRoute[] {
  const entries = new Map(
    Object.entries(project).map(([key, ast]) => {
      const isPackage = key.endsWith('.__init__')
      return [isPackage ? key.slice(0, -9) : key, { ast, isPackage }] as const
    })
  )
  const results = new Map<string, ModuleResult>()
  const loading = new Set<string>()
  const localModules = new Set(entries.keys())
  const load = (module: string): ModuleResult | undefined => {
    if (results.has(module)) return results.get(module)
    const entry = entries.get(module)
    if (!entry || loading.has(module)) return undefined
    loading.add(module)
    const result = analyzeModule(entry.ast, { module, isPackage: entry.isPackage, localModules, load })
    loading.delete(module)
    results.set(module, result)
    return result
  }
  for (const module of [...localModules].sort()) load(module)
  const declarations = [...results.values()].flatMap((r) => r.declarations)
  const mounts = [...results.values()].flatMap((r) => r.mounts)
  const attached = attachedRouters(mounts)
  return declarations.map(({ metadata, instance, module }) => ({
    ...metadata,
    module,
    registration: registration(instance, attached),
  }))
}

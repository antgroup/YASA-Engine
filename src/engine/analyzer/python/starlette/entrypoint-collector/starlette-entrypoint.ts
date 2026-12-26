import type {
  ClassDefinition,
  CallExpression,
  CompileUnit,
  FunctionDefinition,
  ImportExpression,
  Instruction,
  VariableDeclaration,
} from '@ant-yasa/uast-spec'
import { indexPythonModules, resolveModule, type PythonFiles } from './module-index'
import { extractRelativePath } from '../../../../../util/file-util'
import { ENGIN_START_FUNCALL } from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'

const APP = 'starlette.applications.Starlette'
const ROUTER = 'starlette.routing.Router'
const HTTP_METHODS = new Set(['get', 'head', 'post', 'put', 'patch', 'delete', 'options'])

type Node = Instruction | null | undefined
type Binding =
  | { kind: 'symbol'; name: string }
  | { kind: 'module'; get: (member: string) => Binding | undefined }
  | { kind: 'function'; node: FunctionDefinition }
  | { kind: 'class'; methods: FunctionDefinition[] }
  | { kind: 'routes'; handlers: Set<FunctionDefinition>; mutable?: boolean }
  | { kind: 'instance'; name: string; routes: Set<FunctionDefinition> }
  | { kind: 'append'; target: Set<FunctionDefinition> }
  | { kind: 'addRoute'; keyword: 'route' | 'endpoint' }
  | { kind: 'methods'; names: Set<string> }

type Resolve = (node: Node) => Binding | undefined
type Bindings = Map<string, Binding>
type ImportBinding = (specifier: string, member?: string) => Binding | undefined
type Closure = NonNullable<EntryPoint['entryPointSymVal']>

const identifier = (node: Node) => (node?.type === 'Identifier' ? node.name : undefined)

const importedName = (node: ImportExpression) => {
  const value = node.imported?.type === 'Literal' ? node.imported.value : identifier(node.imported)
  return typeof value === 'string' ? value : undefined
}

const argument = (call: CallExpression, key: string, position?: number): Node => {
  for (const arg of call.arguments) {
    if (arg.type === 'VariableDeclaration' && identifier(arg.id) === key) return arg.init
  }
  const arg = position === undefined ? undefined : call.arguments[position]
  return arg?.type === 'VariableDeclaration' ? undefined : arg
}

const handlers = (endpoint?: Binding, methods?: Binding): FunctionDefinition[] => {
  if (endpoint?.kind === 'function') return [endpoint.node]
  if (endpoint?.kind !== 'class') return []
  if (methods?.kind !== 'methods') return endpoint.methods
  // GET also accepts HEAD. HTTPEndpoint falls back to get if head is absent.
  const allowed = new Set(methods.names)
  if (allowed.has('get')) allowed.add('head')
  if (allowed.has('head') && !endpoint.methods.some((m) => identifier(m.id) === 'head')) allowed.add('get')
  return endpoint.methods.filter((method) => allowed.has(identifier(method.id) || ''))
}

const memberBinding = (owner?: Binding, member?: string): Binding | undefined => {
  if (!member) return undefined
  if (owner?.kind === 'module') return owner.get(member)
  if (owner?.kind === 'symbol') return { kind: 'symbol', name: `${owner.name}.${member}` }
  if (owner?.kind === 'routes' && owner.mutable && member === 'append') {
    return { kind: 'append', target: owner.handlers }
  }
  if (owner?.kind !== 'instance') return undefined
  if (member === 'router' && owner.name === APP) return { ...owner, name: ROUTER }
  if (member === 'routes') return { kind: 'routes', handlers: owner.routes, mutable: true }
  if (member === 'add_route') return { kind: 'addRoute', keyword: owner.name === APP ? 'route' : 'endpoint' }
  return undefined
}

const appendHandlers = (target: Set<FunctionDefinition>, value?: Binding) => {
  if (value?.kind === 'routes') value.handlers.forEach((handler) => target.add(handler))
}

const sequence = (items: Node[], resolve: Resolve, mutable: boolean): Binding => {
  const names = new Set<string>()
  const routes = new Set<FunctionDefinition>()
  for (const item of items) {
    if (item?.type === 'Literal' && typeof item.value === 'string') {
      names.add(item.value.toLowerCase())
      continue
    }
    appendHandlers(routes, resolve(item))
  }
  return names.size ? { kind: 'methods', names } : { kind: 'routes', handlers: routes, mutable }
}

const resolveCall = (
  node: CallExpression,
  resolve: Resolve,
  registered: Set<FunctionDefinition>
): Binding | undefined => {
  const callee = resolve(node.callee)
  const arg = (key: string, pos?: number) => resolve(argument(node, key, pos))
  if (callee?.kind === 'append') {
    appendHandlers(callee.target, resolve(node.arguments[0]))
    return undefined
  }
  if (callee?.kind === 'addRoute') {
    for (const handler of handlers(arg(callee.keyword, 1), arg('methods', 2))) registered.add(handler)
    return undefined
  }
  if (callee?.kind !== 'symbol') return undefined
  switch (callee.name) {
    case APP:
    case ROUTER: {
      appendHandlers(registered, arg('routes', callee.name === APP ? 1 : 0))
      return { kind: 'instance', name: callee.name, routes: registered }
    }
    case 'starlette.routing.Route':
      return { kind: 'routes', handlers: new Set(handlers(arg('endpoint', 1), arg('methods'))) }
    case 'starlette.routing.Mount': {
      const app = argument(node, 'app', 1)
      return app && !(app.type === 'Literal' && app.value === null) ? resolve(app) : arg('routes', 2)
    }
    default:
      return undefined
  }
}

const resolveClass = (node: ClassDefinition, resolve: Resolve): Binding | undefined => {
  const isEndpoint = node.supers?.some((base) => {
    const value = resolve(base)
    return value?.kind === 'symbol' && value.name === 'starlette.endpoints.HTTPEndpoint'
  })
  if (!isEndpoint) return undefined
  const methods = node.body.filter(
    (method): method is FunctionDefinition =>
      method.type === 'FunctionDefinition' && HTTP_METHODS.has(identifier(method.id) || '')
  )
  return { kind: 'class', methods }
}

const createResolver = (bindings: Map<string, Binding>, registered: Set<FunctionDefinition>): Resolve => {
  const resolve: Resolve = (node) => {
    switch (node?.type) {
      case 'Identifier':
        return bindings.get(node.name)
      case 'MemberAccess':
        return node.computed ? undefined : memberBinding(resolve(node.object), identifier(node.property))
      case 'CallExpression':
        return resolveCall(node, resolve, registered)
      case 'TupleExpression':
        return sequence(node.elements, resolve, false)
      case 'ObjectExpression':
        // The Python parser represents lists as numerically keyed object properties.
        return sequence(
          node.properties.map((p) =>
            p.type === 'ObjectProperty' && p.key?.type === 'Literal' && typeof p.key.value === 'number'
              ? p.value
              : undefined
          ),
          resolve,
          true
        )
      default:
        return undefined
    }
  }
  return resolve
}

const declaration = (
  node: VariableDeclaration,
  resolve: Resolve,
  lookup: ImportBinding
): [string | undefined, Binding?] => {
  const name = identifier(node.id)
  if (node.init?.type !== 'ImportExpression') return [name, resolve(node.init)]
  const from = node.init.from?.value
  const imported = importedName(node.init)
  if (!imported || imported === '*') return [name]
  if (typeof from === 'string' && from) return [name, lookup(from, imported)]
  // import pkg.views binds pkg. An explicit alias binds the submodule instead.
  if (name !== imported) return [name, lookup(imported)]
  const [root] = imported.split('.')
  return [root, lookup(root)]
}

const readModule = (
  unit: CompileUnit,
  bindings: Bindings,
  registered: Set<FunctionDefinition>,
  lookup: ImportBinding
) => {
  const resolve = createResolver(bindings, registered)
  const bind = (name?: string, value?: Binding) => {
    if (!name) return
    if (value) bindings.set(name, value)
    else bindings.delete(name)
  }
  for (const statement of unit.body) {
    switch (statement.type) {
      case 'VariableDeclaration':
        bind(...declaration(statement, resolve, lookup))
        break
      case 'FunctionDefinition':
        bind(identifier(statement.id), { kind: 'function', node: statement })
        break
      case 'ClassDefinition':
        bind(identifier(statement.id), resolveClass(statement, resolve))
        break
      case 'AssignmentExpression':
        bind(identifier(statement.left), resolve(statement.right))
        break
      case 'ExpressionStatement':
        resolve(statement.expression)
        break
      default:
        break
    }
  }
}

const isStarlette = (name: string) => name === 'starlette' || name.startsWith('starlette.')

const importsStarlette = (unit: CompileUnit) =>
  unit.body.some((node) => {
    if (node.type !== 'VariableDeclaration' || node.init?.type !== 'ImportExpression') return false
    return isStarlette(String(node.init.from?.value || importedName(node.init) || ''))
  })

type Project = ReturnType<typeof indexPythonModules>
type Load = (unit: CompileUnit) => Bindings

const moduleBinding = (project: Project, name: string, load: Load): Binding | undefined => {
  const target = project.units.get(name)
  if (!target && !project.namespaces.has(name)) return undefined
  const get = (member: string): Binding | undefined => {
    const exported = target && load(target).get(member)
    if (exported) return exported
    return moduleBinding(project, name ? `${name}.${member}` : member, load)
  }
  return { kind: 'module', get }
}

const importBinding =
  (project: Project, unit: CompileUnit, load: Load): ImportBinding =>
  (specifier, member) => {
    if (isStarlette(specifier) && resolveModule(project, unit, 'starlette') === undefined) {
      return { kind: 'symbol', name: member ? `${specifier}.${member}` : specifier }
    }
    const name = resolveModule(project, unit, specifier)
    if (name === undefined) return undefined
    const imported = moduleBinding(project, name, load)
    return member ? memberBinding(imported, member) : imported
  }

/**
 * Follow imports and aliases back to the functions registered with Starlette.
 * @param files Parsed modules in the current analysis.
 * @param dir Project root.
 * @returns {Set<FunctionDefinition>} HTTP handlers registered by Starlette applications and routers.
 */
export function collectStarletteHandlers(files: PythonFiles, dir: string): Set<FunctionDefinition> {
  const registered = new Set<FunctionDefinition>()
  if (!Object.values(files).some((file) => file?.astNode?.body && importsStarlette(file.astNode))) return registered
  const project = indexPythonModules(files, dir)
  const loaded = new Map<CompileUnit, Bindings>()

  const load = (unit: CompileUnit): Bindings => {
    const cached = loaded.get(unit)
    if (cached) return cached
    // Cache the bindings before following imports so a cycle can reuse the names defined so far.
    const bindings: Bindings = new Map()
    loaded.set(unit, bindings)
    readModule(unit, bindings, registered, importBinding(project, unit, load))
    return bindings
  }
  for (const unit of project.units.values()) load(unit)
  return registered
}

/**
 * Match the definition line as well as the name. Two classes in one file can both define get().
 * @param files Modules loaded by the Python analyzer.
 * @param dir Project root.
 * @param lookup Function closures by relative path and name.
 * @returns {EntryPoint[]} One entry per handler with a matching function closure.
 */
export function findStarletteEntryPoints(
  files: PythonFiles,
  dir: string,
  lookup: (filePath: string, name: string) => Closure[] | undefined
): EntryPoint[] {
  const entries: EntryPoint[] = []
  for (const handler of collectStarletteHandlers(files, dir)) {
    const name = identifier(handler.id)
    const filename = handler.loc?.sourcefile
    if (!name || !filename || !handler.loc?.start) continue
    const filePath = extractRelativePath(filename, dir)
    if (!filePath) continue
    const candidates = lookup(filePath, name)
    const match = candidates?.find((fn) => fn.ast?.node?.loc?.start?.line === handler.loc.start.line)
    if (!match) continue
    entries.push({
      type: ENGIN_START_FUNCALL,
      filePath,
      functionName: name,
      attribute: 'Starlette',
      entryPointSymVal: match,
    })
  }
  return entries
}

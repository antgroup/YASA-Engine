/**
 * Bottle framework AST helpers.
 */

import * as path from 'path'

export const BOTTLE_ROUTE_METHODS = new Set(['route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options'])

export interface BottleImportInfo {
  importsBottle: boolean
  routeBindings: Set<string>
  routeMethodByBinding?: Map<string, string>
  bottleBindings: Set<string>
  appFactoryBindings?: Set<string>
  wildcardImport: boolean
}

export interface BottleRouteFunction {
  name: string
  /** Module qualifier for callbacks such as `views.index` (name = index, moduleName = views). */
  moduleName?: string
  locStart?: number
  locEnd?: number
  node?: AstNode
}

export interface ResolvedBottleCallbackImport {
  candidates: string[]
  functionName: string
}

interface AstNode {
  type?: string
  body?: unknown
  [key: string]: any
}

const COMMON_BOTTLE_APP_NAMES = ['app', 'application', 'bp', 'router']

function getLiteralString(node: unknown): string | undefined {
  const value = node as AstNode | undefined
  if (value?.type === 'Literal' && typeof value.value === 'string') {
    return value.value
  }
  return undefined
}

function getIdentifierName(node: unknown): string | undefined {
  const value = node as AstNode | undefined
  return value?.type === 'Identifier' && typeof value.name === 'string' ? (value.name as string) : undefined
}

function isKeywordArg(node: unknown): boolean {
  const arg = node as AstNode | undefined
  return arg?.type === 'VariableDeclaration' && typeof arg.id?.name === 'string'
}

/**
 * Collect Bottle imports and local route/Bottle bindings from a module AST.
 */
export function getBottleImportInfo(fileAst: AstNode | undefined): BottleImportInfo {
  const info: BottleImportInfo = {
    importsBottle: false,
    routeBindings: new Set<string>(),
    routeMethodByBinding: new Map<string, string>(),
    bottleBindings: new Set<string>(),
    appFactoryBindings: new Set<string>(),
    wildcardImport: false,
  }
  const body = Array.isArray(fileAst?.body) ? fileAst!.body : []
  for (const stmt of body as AstNode[]) {
    if (stmt?.type !== 'VariableDeclaration') continue
    const init = stmt.init as AstNode | undefined
    if (init?.type !== 'ImportExpression') continue

    const fromModule = getLiteralString(init.from)
    const importedLiteral = getLiteralString(init.imported)
    const localName: string | undefined = stmt.id?.name

    if (fromModule === 'bottle') {
      info.importsBottle = true
      const importedName: string | undefined = init.imported?.name ?? importedLiteral
      if (importedName === '*') {
        info.wildcardImport = true
        for (const method of BOTTLE_ROUTE_METHODS) {
          info.routeBindings.add(method)
          info.routeMethodByBinding!.set(method, method)
        }
        info.bottleBindings.add('Bottle')
        info.appFactoryBindings!.add('default_app')
      } else if (importedName && BOTTLE_ROUTE_METHODS.has(importedName)) {
        const local = localName || importedName
        info.routeBindings.add(local)
        info.routeMethodByBinding!.set(local, importedName)
      } else if (importedName === 'Bottle' && localName) {
        info.bottleBindings.add(localName)
      } else if (importedName === 'default_app' && localName) {
        info.appFactoryBindings!.add(localName)
      }
    } else if (!init.from && importedLiteral === 'bottle') {
      info.importsBottle = true
      info.bottleBindings.add(localName || 'bottle')
    }
  }
  return info
}

function isBottleAppFactoryCallee(callee: AstNode | undefined, importInfo: BottleImportInfo): boolean {
  if (!callee) return false
  if (callee.type === 'Identifier') {
    return (
      importInfo.bottleBindings.has(callee.name as string) ||
      !!importInfo.appFactoryBindings?.has(callee.name as string)
    )
  }
  if (callee.type === 'MemberAccess' && callee.property?.name) {
    const property = callee.property.name as string
    const objectName = getIdentifierName(callee.object)
    return (
      (property === 'Bottle' || property === 'default_app') && !!objectName && importInfo.bottleBindings.has(objectName)
    )
  }
  return false
}

/**
 * Collect local Bottle application variables such as `app = Bottle()`,
 * `app = bottle.Bottle()`, or `app = default_app()`.
 */
function getBottleAppBindings(fileAst: AstNode | undefined, importInfo: BottleImportInfo): Set<string> {
  const appBindings = new Set<string>()
  const seen = new Set<object>()

  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      for (const child of node) visit(child)
      return
    }
    const astNode = node as AstNode
    if (seen.has(astNode)) return
    seen.add(astNode)

    if (astNode.type === 'VariableDeclaration' && astNode.id?.name && astNode.init?.type === 'CallExpression') {
      if (isBottleAppFactoryCallee(astNode.init.callee as AstNode | undefined, importInfo)) {
        appBindings.add(astNode.id.name as string)
      }
    }
    for (const [key, value] of Object.entries(astNode)) {
      if (key === 'loc' || key === '_meta') continue
      visit(value)
    }
  }

  visit(fileAst?.body)
  return appBindings
}

/**
 * Return the Bottle route method registered by a callee, or undefined when the
 * callee is not a Bottle route API.
 */
export function getBottleRouteMethod(
  callee: AstNode | undefined,
  importInfo: BottleImportInfo,
  appBindings: Set<string>
): string | undefined {
  if (!importInfo.importsBottle || !callee) return undefined

  if (callee.type === 'Identifier') {
    const name = callee.name as string
    if (!importInfo.routeBindings.has(name)) return undefined
    return importInfo.routeMethodByBinding?.get(name) || name
  }

  if (callee.type === 'MemberAccess' && callee.property?.name) {
    const method = callee.property.name as string
    if (!BOTTLE_ROUTE_METHODS.has(method)) return undefined
    const objectName = getIdentifierName(callee.object)
    if (!objectName) return undefined
    if (importInfo.bottleBindings.has(objectName) || appBindings.has(objectName)) {
      return method
    }
    // Bottle applications are commonly passed into helper functions as `app`
    // (e.g. add_routes(app)); accept the usual local names when the module
    // imports Bottle, matching the decorator behavior.
    return COMMON_BOTTLE_APP_NAMES.includes(objectName) ? method : undefined
  }

  return undefined
}

/**
 * Determine whether a decorator registers a Bottle route handler.
 */
export function isBottleRouteDecorator(
  decorator: AstNode | undefined,
  importInfo: BottleImportInfo,
  appBindings: Set<string>
): boolean {
  if (!decorator) return false
  const callee = decorator.type === 'CallExpression' ? (decorator.callee as AstNode | undefined) : decorator
  return getBottleRouteMethod(callee, importInfo, appBindings) !== undefined
}

function getCallbackArg(call: AstNode, methodName: string | undefined): AstNode | undefined {
  const args = Array.isArray(call.arguments) ? (call.arguments as AstNode[]) : []
  const keyword = args.find((arg) => isKeywordArg(arg) && arg.id?.name === 'callback')
  if (keyword?.init) return keyword.init as AstNode

  const positional = args.filter((arg) => !isKeywordArg(arg))
  // Bottle signatures:
  // route(path=None, method='GET', callback=None, ...)
  // get/post/put/delete/patch/head/options(path=None, callback=None, ...)
  if (methodName === 'route') return positional[2]
  if (methodName) return positional[1]
  return undefined
}

function callbackRef(callback: AstNode | undefined): { name: string; moduleName?: string } | undefined {
  const direct = getIdentifierName(callback)
  if (direct) return { name: direct }
  if (callback?.type === 'MemberAccess' && typeof callback.property?.name === 'string') {
    const moduleName = getIdentifierName(callback.object)
    return { name: callback.property.name as string, moduleName }
  }
  return undefined
}

function collectRouteFunctions(
  node: unknown,
  importInfo: BottleImportInfo,
  appBindings: Set<string>,
  out: BottleRouteFunction[],
  seen: Set<object>
): void {
  if (!node) return
  if (Array.isArray(node)) {
    for (const child of node) collectRouteFunctions(child, importInfo, appBindings, out, seen)
    return
  }
  if (typeof node !== 'object') return
  const astNode = node as AstNode
  if (seen.has(astNode)) return
  seen.add(astNode)

  if (astNode.type === 'FunctionDefinition') {
    const decorators = Array.isArray(astNode._meta?.decorators) ? astNode._meta!.decorators : []
    const matched = decorators.some((decorator: AstNode) => isBottleRouteDecorator(decorator, importInfo, appBindings))
    if (matched && typeof astNode.id?.name === 'string') {
      out.push({
        name: astNode.id.name as string,
        locStart: astNode.loc?.start?.line as number | undefined,
        locEnd: astNode.loc?.end?.line as number | undefined,
        node: astNode,
      })
    }
  }

  if (astNode.type === 'CallExpression') {
    const callee = astNode.callee as AstNode | undefined

    // Imperative registration: app.route('/x', callback=handler),
    // app.get('/x', handler), bottle.post('/x', callback=handler), etc.
    const methodName = getBottleRouteMethod(callee, importInfo, appBindings)
    if (methodName) {
      const ref = callbackRef(getCallbackArg(astNode, methodName))
      if (ref) out.push(ref)
    }

    // Decorator factory applied immediately: app.route('/x')(handler), app.get('/x')(handler)
    if (callee?.type === 'CallExpression') {
      const outerMethodName = getBottleRouteMethod(callee.callee as AstNode | undefined, importInfo, appBindings)
      if (outerMethodName) {
        const outerArgs = Array.isArray(astNode.arguments) ? (astNode.arguments as AstNode[]) : []
        const outerCallback = getCallbackArg(astNode, outerMethodName) ?? outerArgs.find((arg) => !isKeywordArg(arg))
        const ref = callbackRef(outerCallback)
        if (ref) out.push(ref)
      }
    }
  }

  for (const [key, value] of Object.entries(astNode)) {
    if (key === 'loc' || key === '_meta') continue
    collectRouteFunctions(value, importInfo, appBindings, out, seen)
  }
}

/**
 * Find all Bottle route handler functions in a module AST.
 *
 * Supports both decorator-style routes and imperative registration:
 * - @route/@get/@post/... imported from bottle
 * - @bottle.route/@bottle.get/... or @app.route/@app.get/...
 * - app.route(path, callback=handler) / app.get(path, handler)
 * - app.route(path)(handler) / app.get(path)(handler)
 */
export function findBottleRouteFunctions(fileAst: AstNode | undefined): BottleRouteFunction[] {
  const importInfo = getBottleImportInfo(fileAst)
  if (!importInfo.importsBottle) return []
  const appBindings = getBottleAppBindings(fileAst, importInfo)
  const out: BottleRouteFunction[] = []
  collectRouteFunctions(fileAst?.body, importInfo, appBindings, out, new Set())
  const unique = new Map<string, BottleRouteFunction>()
  for (const route of out) {
    const key = `${route.moduleName || ''}::${route.name}::${route.locStart ?? ''}::${route.locEnd ?? ''}`
    if (!unique.has(key)) unique.set(key, route)
  }
  return [...unique.values()]
}

function normalizeCandidatePath(baseParts: string[], restParts: string[], leadingSlash: string): string {
  const normalized = path.posix.normalize([...baseParts, ...restParts].filter(Boolean).join('/')).replace(/^\.\//, '')
  if (!normalized || normalized === '.') return leadingSlash
  return `${leadingSlash}${normalized}`
}

/**
 * Resolve an imported callback (e.g. `from .login import login as login_view`
 * with `app.route('/x', callback=login_view)`) to candidate module files and
 * the function name to look up inside that module.
 */
export function resolveBottleCallbackImport(
  fileAst: AstNode | undefined,
  route: Pick<BottleRouteFunction, 'name' | 'moduleName'>,
  relativeFile: string
): ResolvedBottleCallbackImport | undefined {
  const qualifier = route.moduleName || route.name
  const body = Array.isArray(fileAst?.body) ? (fileAst!.body as AstNode[]) : []
  const stmt = body.find(
    (item) =>
      item?.type === 'VariableDeclaration' && item.id?.name === qualifier && item.init?.type === 'ImportExpression'
  )
  if (!stmt) return undefined
  const init = stmt.init as AstNode
  const fromValue = getLiteralString(init.from)
  const importedLiteral = getLiteralString(init.imported)
  const importedName: string | undefined = init.imported?.name ?? importedLiteral
  if (!importedName) return undefined

  const leadingSlash = relativeFile.startsWith('/') ? '/' : ''
  const dir = path.posix.dirname(relativeFile)
  const dirParts = dir && dir !== '.' && dir !== '/' ? dir.split('/').filter(Boolean) : []
  const withRoot = (value: string): string => (value && value !== '.' ? `${leadingSlash}${value}` : '')

  if (fromValue) {
    if (fromValue === 'bottle') return undefined
    if (fromValue.startsWith('.')) {
      const dots = (fromValue.match(/^\.+/) || ['.'])[0].length
      const baseParts = [...dirParts]
      for (let i = 1; i < dots; i++) baseParts.pop()
      const restParts = fromValue.slice(dots).split('.').filter(Boolean)

      // `from . import views` / `from ..pkg import views`: importedName is a module.
      if (restParts.length === 0) {
        if (route.moduleName) {
          const base = normalizeCandidatePath(baseParts, [importedName], leadingSlash)
          return {
            candidates:
              base && base !== leadingSlash ? [`${base}.py`, `${base}/__init__.py`] : [`${leadingSlash}__init__.py`],
            functionName: route.name,
          }
        }
        const nameBase = normalizeCandidatePath(baseParts, [importedName], leadingSlash)
        const initBase = normalizeCandidatePath(baseParts, ['__init__'], leadingSlash)
        return {
          candidates: [nameBase ? `${nameBase}.py` : '', initBase ? `${initBase}.py` : ''].filter(Boolean),
          functionName: importedName,
        }
      }

      // `from .login import login as login_view`: importedName is the function.
      const base = normalizeCandidatePath(baseParts, restParts, leadingSlash)
      return {
        candidates: base && base !== leadingSlash ? [`${base}.py`, `${base}/__init__.py`] : [],
        functionName: importedName,
      }
    }

    const base = fromValue.replace(/\./g, '/')
    const candidates = [`${withRoot(base)}.py`, `${withRoot(base)}/__init__.py`]
    if (dirParts.length > 0) {
      candidates.push(
        `${withRoot(`${dirParts.join('/')}/${base}`)}.py`,
        `${withRoot(`${dirParts.join('/')}/${base}`)}/__init__.py`
      )
    }
    return {
      candidates: [...new Set(candidates)],
      functionName: route.moduleName ? route.name : importedName,
    }
  }

  // `import views as v` / `import pkg.views as v`: importedLiteral is the module.
  const moduleName = importedLiteral
  if (!moduleName || moduleName === 'bottle') return undefined
  const base = moduleName.replace(/\./g, '/')
  const candidates = [`${withRoot(base)}.py`, `${withRoot(base)}/__init__.py`]
  if (dirParts.length > 0) {
    candidates.push(
      `${withRoot(`${dirParts.join('/')}/${base}`)}.py`,
      `${withRoot(`${dirParts.join('/')}/${base}`)}/__init__.py`
    )
  }
  return {
    candidates: [...new Set(candidates)],
    functionName: route.name,
  }
}

/**
 * Return the canonical Bottle request source paths used by the checker.
 */
export function getBottleSourcePaths(): string[] {
  return [
    'request',
    'bottle.request',
    'request.query',
    'request.forms',
    'request.params',
    'request.json',
    'request.GET',
    'request.POST',
    'request.FILES',
    'request.COOKIES',
    'request.environ',
    'request.headers',
    'request.body',
    'request.files',
    'request.auth',
    'request.url',
    'request.path',
    'request.query.get',
    'request.forms.get',
    'request.params.get',
    'request.GET.get',
    'request.POST.get',
    'request.FILES.get',
    'request.COOKIES.get',
    'request.headers.get',
    'request.environ.get',
  ]
}

/**
 * Bottle framework AST helpers.
 */

export const BOTTLE_ROUTE_METHODS = new Set(['route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options'])

export interface BottleImportInfo {
  importsBottle: boolean
  routeBindings: Set<string>
  bottleBindings: Set<string>
  wildcardImport: boolean
}

export interface BottleRouteFunction {
  name: string
  locStart?: number
  locEnd?: number
  node?: AstNode
}

interface AstNode {
  type?: string
  body?: unknown
  [key: string]: any
}

function getLiteralString(node: unknown): string | undefined {
  const value = node as AstNode | undefined
  if (value?.type === 'Literal' && typeof value.value === 'string') {
    return value.value
  }
  return undefined
}

/**
 * Collect Bottle imports and local route/Bottle bindings from a module AST.
 */
export function getBottleImportInfo(fileAst: AstNode | undefined): BottleImportInfo {
  const info: BottleImportInfo = {
    importsBottle: false,
    routeBindings: new Set<string>(),
    bottleBindings: new Set<string>(),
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
        for (const method of BOTTLE_ROUTE_METHODS) info.routeBindings.add(method)
      } else if (importedName && BOTTLE_ROUTE_METHODS.has(importedName)) {
        info.routeBindings.add(localName || importedName)
      } else if (importedName === 'Bottle' && localName) {
        info.bottleBindings.add(localName)
      }
    } else if (!init.from && importedLiteral === 'bottle') {
      info.importsBottle = true
      info.bottleBindings.add(localName || 'bottle')
    }
  }
  return info
}

/**
 * Collect local Bottle application variables such as `app = Bottle()` or
 * `app = bottle.Bottle()`.
 */
function getBottleAppBindings(fileAst: AstNode | undefined, importInfo: BottleImportInfo): Set<string> {
  const appBindings = new Set<string>()
  const body = Array.isArray(fileAst?.body) ? fileAst!.body : []
  for (const stmt of body as AstNode[]) {
    if (stmt?.type !== 'VariableDeclaration') continue
    const init = stmt.init as AstNode | undefined
    if (init?.type !== 'CallExpression') continue
    const callee = init.callee as AstNode | undefined
    const localName: string | undefined = stmt.id?.name
    if (!localName) continue

    const isBottleConstructor =
      (callee?.type === 'Identifier' &&
        (importInfo.bottleBindings.has(callee.name as string) || callee.name === 'Bottle')) ||
      (callee?.type === 'MemberAccess' &&
        callee.property?.name === 'Bottle' &&
        callee.object?.type === 'Identifier' &&
        importInfo.bottleBindings.has(callee.object.name as string))
    if (isBottleConstructor) {
      appBindings.add(localName)
    }
  }
  return appBindings
}

function getDecoratorCallee(decorator: AstNode | undefined): AstNode | undefined {
  if (!decorator) return undefined
  if (decorator.type === 'CallExpression') {
    return decorator.callee as AstNode | undefined
  }
  return decorator
}

/**
 * Determine whether a decorator registers a Bottle route handler.
 */
export function isBottleRouteDecorator(
  decorator: AstNode | undefined,
  importInfo: BottleImportInfo,
  appBindings: Set<string>
): boolean {
  if (!importInfo.importsBottle) return false
  const callee = getDecoratorCallee(decorator)
  if (!callee) return false

  if (callee.type === 'Identifier') {
    return importInfo.routeBindings.has(callee.name as string)
  }

  if (callee.type === 'MemberAccess' && callee.property?.name) {
    const method = callee.property.name as string
    if (!BOTTLE_ROUTE_METHODS.has(method)) return false
    const objectName = callee.object?.type === 'Identifier' ? (callee.object.name as string) : undefined
    if (!objectName) return false
    if (importInfo.bottleBindings.has(objectName) || appBindings.has(objectName)) {
      return true
    }
    // Common Bottle application variable names when the module imports Bottle.
    return ['app', 'application', 'bp', 'router'].includes(objectName)
  }

  return false
}

function collectRouteFunctions(
  node: unknown,
  importInfo: BottleImportInfo,
  appBindings: Set<string>,
  out: BottleRouteFunction[]
): void {
  if (!node) return
  if (Array.isArray(node)) {
    for (const child of node) collectRouteFunctions(child, importInfo, appBindings, out)
    return
  }
  if (typeof node !== 'object') return
  const astNode = node as AstNode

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
    if (astNode.body) {
      collectRouteFunctions(astNode.body, importInfo, appBindings, out)
    }
    return
  }

  if (astNode.type === 'ClassDefinition') {
    if (astNode.body) collectRouteFunctions(astNode.body, importInfo, appBindings, out)
    return
  }

  if (astNode.body) {
    collectRouteFunctions(astNode.body, importInfo, appBindings, out)
  }
}

/**
 * Find all Bottle route handler functions in a module AST.
 */
export function findBottleRouteFunctions(fileAst: AstNode | undefined): BottleRouteFunction[] {
  const importInfo = getBottleImportInfo(fileAst)
  if (!importInfo.importsBottle) return []
  const appBindings = getBottleAppBindings(fileAst, importInfo)
  const out: BottleRouteFunction[] = []
  collectRouteFunctions(fileAst?.body, importInfo, appBindings, out)
  return out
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
  ]
}

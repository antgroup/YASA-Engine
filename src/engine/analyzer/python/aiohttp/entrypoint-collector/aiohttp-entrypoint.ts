import { extractRelativePath } from '../../../../../util/file-util'
import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const PythonEntrypointSource = require('../../common/entrypoint-collector/python-entrypoint-source')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const { entryPointAndSourceAtSameTime } = config
const { findSourceOfFuncParam } = PythonEntrypointSource

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface AiohttpInstances {
  validAppInstances: Set<string>
  validRouteTableInstances: Set<string>
}

interface AiohttpEntryPointResult {
  aiohttpEntryPointArray: EntryPoint[]
  aiohttpEntryPointSourceArray: any[]
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const ROUTE_DECORATORS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'route', 'view'])
const WEB_ROUTE_HELPERS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'route', 'view'])
const ROUTER_ADD_METHODS = new Set([
  'add_get',
  'add_post',
  'add_put',
  'add_delete',
  'add_patch',
  'add_head',
  'add_options',
  'add_route',
  'add_view',
])

/**
 * Extracts string literal value from a UAST node.
 * @param node - AST node
 * @returns {string | null} String value or null
 */
function extractLiteralString(node: any): string | null {
  if (!node) return null
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value
  }
  return null
}

/**
 * Analyzes top-level aiohttp imports and maps local names to canonical aiohttp paths.
 * Supports:
 * - `import aiohttp`
 * - `import aiohttp.web as web`
 * - `from aiohttp import web`
 * - `from aiohttp.web import Application, RouteTableDef, View, get, post, ...`
 * @param body - AST body array
 * @returns {Map<string, string>} Local name to canonical name map
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function analyzeAiohttpImports(body: any[]): Map<string, string> {
  const map = new Map<string, string>()
  if (!Array.isArray(body)) return map

  for (const obj of body) {
    if (!obj || typeof obj !== 'object') continue

    if (obj.type === 'VariableDeclaration' && obj.init?.type === 'ImportExpression') {
      const importExpr = obj.init
      const localName = obj.id?.name
      if (!localName) continue

      const fromValue = extractLiteralString(importExpr.from)
      const importedName = importExpr.imported?.name

      if (fromValue) {
        if ((fromValue === 'aiohttp' || fromValue.startsWith('aiohttp.')) && importedName) {
          const canonicalName = fromValue === 'aiohttp' ? `aiohttp.${importedName}` : `${fromValue}.${importedName}`
          map.set(localName, canonicalName)
        }
      } else if (importedName === 'aiohttp' || (typeof importedName === 'string' && importedName.startsWith('aiohttp.'))) {
        map.set(localName, importedName)
      }
    }
  }
  return map
}

/**
 * Resolves a node (Identifier or MemberAccess chain) to its canonical aiohttp symbol name.
 * @param node - AST node
 * @param importMap - Import map from analyzeAiohttpImports
 * @returns {string | null} Canonical name or null
 */
function resolveCanonicalName(node: any, importMap: Map<string, string>): string | null {
  if (!node) return null
  if (node.type === 'Identifier') {
    return importMap.get(node.name) || null
  }
  if (node.type === 'MemberAccess') {
    const objectCanonical = resolveCanonicalName(node.object, importMap)
    const propertyName = node.property?.name
    if (objectCanonical && propertyName) {
      return `${objectCanonical}.${propertyName}`
    }
  }
  return null
}

/**
 * Collects aiohttp.web.Application and aiohttp.web.RouteTableDef variable instances.
 * @param body - AST body array
 * @param importMap - Import map
 * @returns {AiohttpInstances} Valid app and route table instances
 */
function collectValidAiohttpInstances(body: any[], importMap: Map<string, string>): AiohttpInstances {
  const validAppInstances = new Set<string>()
  const validRouteTableInstances = new Set<string>()

  for (const obj of body) {
    if (!obj || typeof obj !== 'object') continue
    if (obj.type !== 'AssignmentExpression' || obj.operator !== '=' || obj.left?.type !== 'Identifier') {
      continue
    }
    const varName = obj.left.name
    const rhs = obj.right
    if (!rhs || rhs.type !== 'CallExpression') continue

    const canonical = resolveCanonicalName(rhs.callee, importMap)
    if (!canonical || !canonical.startsWith('aiohttp')) continue

    if (canonical.endsWith('.Application')) {
      validAppInstances.add(varName)
    } else if (canonical.endsWith('.RouteTableDef')) {
      validRouteTableInstances.add(varName)
    }
  }

  return { validAppInstances, validRouteTableInstances }
}

/**
 * Checks if a ClassDefinition directly inherits from aiohttp.web.View (or local View alias).
 * @param classNode - ClassDefinition AST node
 * @param importMap - Import map
 * @returns {boolean} True if class inherits from aiohttp.web.View
 */
function isAiohttpViewClass(classNode: any, importMap: Map<string, string>): boolean {
  if (classNode?.type !== 'ClassDefinition' || !Array.isArray(classNode.supers)) {
    return false
  }
  for (const superNode of classNode.supers) {
    const canonical = resolveCanonicalName(superNode, importMap)
    if (canonical && canonical.endsWith('.View') && canonical.startsWith('aiohttp')) {
      return true
    }
  }
  return false
}

/**
 * Registers a function handler as an HTTP EntryPoint (with deduplication) and collects its parameter sources.
 * @param funcNode - FunctionDefinition AST node
 * @param relativeFile - Relative file path
 * @param filename - Full file path
 * @param seenKeys - Deduplication key set
 * @param entryPoints - Output entrypoint list
 * @param entryPointSources - Output source list
 * @param includeSelfRequest - Whether to also mark self.request as a taint source (for web.View methods)
 */
function registerHandlerEntryPoint(
  funcNode: any,
  relativeFile: string,
  filename: string,
  seenKeys: Set<string>,
  entryPoints: EntryPoint[],
  entryPointSources: any[],
  includeSelfRequest: boolean = false
): void {
  const funcName = funcNode?.id?.name
  if (!funcName) return

  const locStart = funcNode.loc?.start?.line as number | undefined
  const locEnd = funcNode.loc?.end?.line as number | undefined
  const dedupKey = `${relativeFile}:${funcName}:${locStart ?? ''}`
  if (seenKeys.has(dedupKey)) return
  seenKeys.add(dedupKey)

  const entryPoint = new EntryPointClass(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = relativeFile
  entryPoint.functionName = funcName
  entryPoint.attribute = 'HTTP'
  entryPoint.funcLocStart = locStart
  entryPoint.funcLocEnd = locEnd
  entryPoints.push(entryPoint)

  if (entryPointAndSourceAtSameTime) {
    const paramSources = findSourceOfFuncParam(filename, funcName, funcNode, undefined)
    if (paramSources) {
      entryPointSources.push(...paramSources)
    }
    if (includeSelfRequest) {
      entryPointSources.push({
        introPoint: 4,
        kind: 'PYTHON_INPUT',
        path: 'self.request',
        scopeFunc: funcName,
        scopeFile: filename,
        locStart,
        locEnd,
        locColumnStart: funcNode.loc?.start?.column,
        locColumnEnd: funcNode.loc?.end?.column,
      })
    }
  }
}

/**
 * Registers HTTP method handlers inside an aiohttp.web.View class.
 * @param classNode - ClassDefinition AST node
 * @param relativeFile - Relative file path
 * @param filename - Full file path
 * @param seenKeys - Deduplication key set
 * @param entryPoints - Output entrypoint list
 * @param entryPointSources - Output source list
 */
function registerViewClassMethods(
  classNode: any,
  relativeFile: string,
  filename: string,
  seenKeys: Set<string>,
  entryPoints: EntryPoint[],
  entryPointSources: any[]
): void {
  const classBody = Array.isArray(classNode?.body) ? classNode.body : []
  for (const member of classBody) {
    if (member?.type !== 'FunctionDefinition' || !member.id?.name) continue
    if (!HTTP_METHODS.has(member.id.name)) continue
    registerHandlerEntryPoint(member, relativeFile, filename, seenKeys, entryPoints, entryPointSources, true)
  }
}

/**
 * Extracts handler function/class names from web.get/post/route/view(...) and app.router.add_*(...) calls.
 * @param callExpr - CallExpression AST node
 * @param importMap - Import map
 * @param validAppInstances - Valid Application variable names
 * @param outHandlerNames - Output set of handler names
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function collectRegisteredHandlersFromCall(
  callExpr: any,
  importMap: Map<string, string>,
  validAppInstances: Set<string>,
  outHandlerNames: Set<string>
): void {
  if (!callExpr || callExpr.type !== 'CallExpression') return
  const { callee, arguments: args } = callExpr
  if (!callee || !Array.isArray(args)) return

  // Pattern 2: app.add_routes([web.get('/path', handler), web.route('POST', '/p', handler), ...])
  if (
    callee.type === 'MemberAccess' &&
    callee.property?.name === 'add_routes' &&
    callee.object?.type === 'Identifier' &&
    validAppInstances.has(callee.object.name)
  ) {
    const firstArg = args[0]
    const elements =
      firstArg?.type === 'ObjectExpression' && Array.isArray(firstArg.properties)
        ? firstArg.properties.map((p: any) => p?.value)
        : Array.isArray(firstArg?.elements)
          ? firstArg.elements
          : []

    for (const el of elements) {
      if (el?.type !== 'CallExpression') continue
      const helperCanonical = resolveCanonicalName(el.callee, importMap)
      if (!helperCanonical || !helperCanonical.startsWith('aiohttp')) continue
      const helperName = helperCanonical.split('.').pop()
      if (!helperName || !WEB_ROUTE_HELPERS.has(helperName)) continue

      // web.route(method, path, handler) -> arg[2]; web.get/post/view(path, handler) -> arg[1]
      const handlerIndex = helperName === 'route' ? 2 : 1
      const handlerArg = Array.isArray(el.arguments) ? el.arguments[handlerIndex] : undefined
      if (handlerArg?.type === 'Identifier' && handlerArg.name) {
        outHandlerNames.add(handlerArg.name)
      }
    }
    return
  }

  // Pattern 3: app.router.add_get('/path', handler) / app.router.add_route('GET', '/path', handler)
  if (
    callee.type === 'MemberAccess' &&
    ROUTER_ADD_METHODS.has(callee.property?.name) &&
    callee.object?.type === 'MemberAccess' &&
    callee.object.property?.name === 'router' &&
    callee.object.object?.type === 'Identifier' &&
    validAppInstances.has(callee.object.object.name)
  ) {
    const methodName = callee.property.name
    const handlerIndex = methodName === 'add_route' ? 2 : 1
    const handlerArg = args[handlerIndex]
    if (handlerArg?.type === 'Identifier' && handlerArg.name) {
      outHandlerNames.add(handlerArg.name)
    }
  }
}

/**
 * Checks whether a decorator is a RouteTableDef route decorator (e.g., `@routes.get('/path')`).
 * @param deco - Decorator AST node
 * @param validRouteTableInstances - Valid RouteTableDef instance names
 * @returns {boolean} True if valid RouteTableDef route decorator
 */
function isValidRouteTableDecorator(deco: any, validRouteTableInstances: Set<string>): boolean {
  if (!deco || deco.type !== 'CallExpression') return false
  const { callee } = deco
  if (!callee || callee.type !== 'MemberAccess') return false
  const methodName = callee.property?.name
  if (!methodName || !ROUTE_DECORATORS.has(methodName)) return false
  return callee.object?.type === 'Identifier' && validRouteTableInstances.has(callee.object.name)
}

/**
 * Finds aiohttp HTTP entry points and taint sources across all parsed Python AST files.
 * Supports:
 * 1. RouteTableDef decorators (`@routes.get`, `@routes.post`, `@routes.route`, `@routes.view`, etc.)
 * 2. `app.add_routes([web.get(...), web.post(...), web.view(...)])`
 * 3. `app.router.add_get(...)` / `add_post(...)` / `add_route(...)` / `add_view(...)`
 * 4. Class-based views inheriting from `aiohttp.web.View`
 * @param filenameAstObj - Map of filename to UAST root object
 * @param dir - Project root directory
 * @returns {AiohttpEntryPointResult} Collected aiohttp entrypoints and sources
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function findAiohttpEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): AiohttpEntryPointResult {
  const entryPoints: EntryPoint[] = []
  const entryPointSources: any[] = []
  const seenKeys = new Set<string>()

  for (const filename in filenameAstObj) {
    if (!Object.prototype.hasOwnProperty.call(filenameAstObj, filename)) continue
    const fileObj = filenameAstObj[filename]
    if (!Array.isArray(fileObj?.body)) continue

    const { body } = fileObj
    const relativeFile = filename.startsWith(dir) ? extractRelativePath(filename, dir) : filename
    if (!relativeFile) continue

    const importMap = analyzeAiohttpImports(body)
    if (importMap.size === 0) continue

    const { validAppInstances, validRouteTableInstances } = collectValidAiohttpInstances(body, importMap)

    // Index top-level functions and classes by name for imperative route registrations
    const funcMap = new Map<string, any>()
    const classMap = new Map<string, any>()
    const imperativelyRegisteredHandlers = new Set<string>()

    for (const obj of body) {
      if (!obj || typeof obj !== 'object') continue

      if (obj.type === 'FunctionDefinition' && obj.id?.name) {
        funcMap.set(obj.id.name, obj)
      } else if (obj.type === 'ClassDefinition' && obj.id?.name) {
        classMap.set(obj.id.name, obj)
      } else if (obj.type === 'CallExpression') {
        collectRegisteredHandlersFromCall(obj, importMap, validAppInstances, imperativelyRegisteredHandlers)
      }
    }

    // 1. Decorated functions & classes (@routes.get / @routes.view) + web.View subclasses
    for (const obj of body) {
      if (!obj || typeof obj !== 'object') continue

      if (obj.type === 'FunctionDefinition' && Array.isArray(obj._meta?.decorators) && obj.id?.name) {
        for (const deco of obj._meta.decorators) {
          if (isValidRouteTableDecorator(deco, validRouteTableInstances)) {
            registerHandlerEntryPoint(obj, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
            break
          }
        }
      } else if (obj.type === 'ClassDefinition' && obj.id?.name) {
        const hasViewDecorator =
          Array.isArray(obj._meta?.decorators) &&
          obj._meta.decorators.some((deco: any) => isValidRouteTableDecorator(deco, validRouteTableInstances))
        if (hasViewDecorator || isAiohttpViewClass(obj, importMap)) {
          registerViewClassMethods(obj, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
        }
      }
    }

    // 2 & 3. Imperatively registered handlers via app.add_routes / app.router.add_*
    for (const handlerName of imperativelyRegisteredHandlers) {
      const fnNode = funcMap.get(handlerName)
      if (fnNode) {
        registerHandlerEntryPoint(fnNode, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
        continue
      }
      const clsNode = classMap.get(handlerName)
      if (clsNode) {
        registerViewClassMethods(clsNode, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
      }
    }
  }

  return {
    aiohttpEntryPointArray: entryPoints,
    aiohttpEntryPointSourceArray: entryPointSources,
  }
}

export = { findAiohttpEntryPointAndSource }

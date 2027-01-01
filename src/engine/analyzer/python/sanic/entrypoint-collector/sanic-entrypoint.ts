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

interface SanicInstances {
  validAppInstances: Set<string>
  validBlueprintInstances: Set<string>
}

interface SanicEntryPointResult {
  sanicEntryPointArray: EntryPoint[]
  sanicEntryPointSourceArray: any[]
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
const ROUTE_DECORATORS = new Set(['route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'websocket'])
const REQUEST_MIDDLEWARE_DECORATORS = new Set(['on_request', 'middleware'])
const IMPERATIVE_ROUTE_METHODS = new Set(['add_route', 'add_websocket_route'])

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
 * Analyzes top-level sanic imports and maps local names to canonical sanic symbol paths.
 * Supports:
 * - `import sanic`
 * - `from sanic import Sanic, Blueprint`
 * - `from sanic.views import HTTPMethodView`
 * - `from sanic.blueprints import Blueprint`
 * @param body - AST body array
 * @returns {Map<string, string>} Local name to canonical name map
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function analyzeSanicImports(body: any[]): Map<string, string> {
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
        if ((fromValue === 'sanic' || fromValue.startsWith('sanic.')) && importedName) {
          const canonicalName = fromValue === 'sanic' ? `sanic.${importedName}` : `${fromValue}.${importedName}`
          map.set(localName, canonicalName)
        }
      } else if (importedName === 'sanic' || (typeof importedName === 'string' && importedName.startsWith('sanic.'))) {
        map.set(localName, importedName)
      }
    }
  }
  return map
}

/**
 * Resolves a node (Identifier or MemberAccess chain) to its canonical sanic symbol name.
 * @param node - AST node
 * @param importMap - Import map from analyzeSanicImports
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
 * Collects Sanic application and Blueprint variable instances.
 * @param body - AST body array
 * @param importMap - Import map
 * @returns {SanicInstances} Valid app and blueprint instances
 */
function collectValidSanicInstances(body: any[], importMap: Map<string, string>): SanicInstances {
  const validAppInstances = new Set<string>()
  const validBlueprintInstances = new Set<string>()

  for (const obj of body) {
    if (!obj || typeof obj !== 'object') continue
    if (obj.type !== 'AssignmentExpression' || obj.operator !== '=' || obj.left?.type !== 'Identifier') {
      continue
    }
    const varName = obj.left.name
    const rhs = obj.right
    if (!rhs || rhs.type !== 'CallExpression') continue

    const canonical = resolveCanonicalName(rhs.callee, importMap)
    if (!canonical || !canonical.startsWith('sanic')) continue

    if (canonical.endsWith('.Sanic') || canonical.endsWith('.Sanic.get_app')) {
      validAppInstances.add(varName)
    } else if (canonical.endsWith('.Blueprint')) {
      validBlueprintInstances.add(varName)
    }
  }

  return { validAppInstances, validBlueprintInstances }
}

/**
 * Checks if a ClassDefinition inherits from sanic.views.HTTPMethodView.
 * @param classNode - ClassDefinition AST node
 * @param importMap - Import map
 * @returns {boolean} True if class inherits from HTTPMethodView
 */
function isSanicHttpMethodView(classNode: any, importMap: Map<string, string>): boolean {
  if (classNode?.type !== 'ClassDefinition' || !Array.isArray(classNode.supers)) {
    return false
  }
  for (const superNode of classNode.supers) {
    const canonical = resolveCanonicalName(superNode, importMap)
    if (canonical && canonical.endsWith('.HTTPMethodView') && canonical.startsWith('sanic')) {
      return true
    }
  }
  return false
}

/**
 * Registers a Sanic handler function as an HTTP EntryPoint (deduplicated) and collects parameter sources.
 * @param funcNode - FunctionDefinition AST node
 * @param relativeFile - Relative file path
 * @param filename - Full file path
 * @param seenKeys - Deduplication key set
 * @param entryPoints - Output entrypoint array
 * @param entryPointSources - Output source array
 * @param skipFirstParam - Skip `self` for class-based view methods
 */
function registerSanicEntryPoint(
  funcNode: any,
  relativeFile: string,
  filename: string,
  seenKeys: Set<string>,
  entryPoints: EntryPoint[],
  entryPointSources: any[],
  skipFirstParam: boolean = false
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
    const paramIndices =
      skipFirstParam && Array.isArray(funcNode.parameters)
        ? funcNode.parameters.map((_: any, idx: number) => idx).filter((idx: number) => idx > 0)
        : undefined
    const paramSources = findSourceOfFuncParam(filename, funcName, funcNode, paramIndices)
    if (paramSources) {
      entryPointSources.push(...paramSources)
    }
  }
}

/**
 * Registers HTTP method handlers inside a Sanic HTTPMethodView subclass.
 * @param classNode - ClassDefinition AST node
 * @param relativeFile - Relative file path
 * @param filename - Full file path
 * @param seenKeys - Deduplication key set
 * @param entryPoints - Output entrypoint array
 * @param entryPointSources - Output source array
 */
function registerHttpMethodViewMethods(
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
    registerSanicEntryPoint(member, relativeFile, filename, seenKeys, entryPoints, entryPointSources, true)
  }
}

/**
 * Checks if a decorator is a valid Sanic route or request-middleware decorator.
 * Supports:
 * - `@app.route(...)`, `@app.get(...)`, `@bp.post(...)`, `@app.websocket(...)`
 * - `@app.on_request` (bare MemberAccess or CallExpression)
 * - `@app.middleware("request")` / `@bp.middleware("request")`
 * @param deco - Decorator AST node
 * @param instances - Valid Sanic app and blueprint instances
 * @returns {boolean} True if valid Sanic entrypoint decorator
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function isValidSanicDecorator(deco: any, instances: SanicInstances): boolean {
  if (!deco || typeof deco !== 'object') return false
  const { validAppInstances, validBlueprintInstances } = instances
  const isOwnerValid = (owner: any): boolean =>
    owner?.type === 'Identifier' && (validAppInstances.has(owner.name) || validBlueprintInstances.has(owner.name))

  // Bare `@app.on_request` or `@bp.on_request`
  if (deco.type === 'MemberAccess') {
    return deco.property?.name === 'on_request' && isOwnerValid(deco.object)
  }

  if (deco.type !== 'CallExpression') return false
  const { callee, arguments: args } = deco
  if (!callee || callee.type !== 'MemberAccess' || !isOwnerValid(callee.object)) return false

  const methodName = callee.property?.name
  if (!methodName) return false

  if (ROUTE_DECORATORS.has(methodName)) return true

  if (REQUEST_MIDDLEWARE_DECORATORS.has(methodName)) {
    if (methodName === 'on_request') return true
    // `@app.middleware("request")` or `@app.middleware` (defaults to request)
    if (!Array.isArray(args) || args.length === 0) return true
    const attachTo = extractLiteralString(args[0])
    return attachTo === null || attachTo === 'request'
  }

  return false
}

/**
 * Extracts handler function/view names from imperative `app.add_route(handler, uri)` /
 * `bp.add_route(MyView.as_view(), uri)` / `app.add_websocket_route(handler, uri)` calls.
 * @param callExpr - CallExpression AST node
 * @param instances - Valid Sanic app and blueprint instances
 * @param outHandlerNames - Output set of handler function or view class names
 */
function collectImperativeSanicHandler(
  callExpr: any,
  instances: SanicInstances,
  outHandlerNames: Set<string>
): void {
  if (!callExpr || callExpr.type !== 'CallExpression') return
  const { callee, arguments: args } = callExpr
  if (!callee || callee.type !== 'MemberAccess' || !Array.isArray(args) || args.length === 0) return

  const methodName = callee.property?.name
  if (!methodName || !IMPERATIVE_ROUTE_METHODS.has(methodName)) return

  const owner = callee.object
  if (
    owner?.type !== 'Identifier' ||
    (!instances.validAppInstances.has(owner.name) && !instances.validBlueprintInstances.has(owner.name))
  ) {
    return
  }

  const handlerArg = args[0]
  if (handlerArg?.type === 'Identifier' && handlerArg.name) {
    outHandlerNames.add(handlerArg.name)
    return
  }

  // `MyView.as_view()` -> register `MyView` class
  if (
    handlerArg?.type === 'CallExpression' &&
    handlerArg.callee?.type === 'MemberAccess' &&
    handlerArg.callee.property?.name === 'as_view' &&
    handlerArg.callee.object?.type === 'Identifier'
  ) {
    outHandlerNames.add(handlerArg.callee.object.name)
  }
}

/**
 * Finds Sanic HTTP/WebSocket entry points and taint sources across all parsed Python AST files.
 * Supports:
 * 1. App / Blueprint route decorators (`@app.route`, `@app.get`, `@bp.post`, `@app.websocket`, etc.)
 * 2. Request middleware decorators (`@app.middleware("request")`, `@app.on_request`, `@bp.on_request`)
 * 3. Imperative route registration (`app.add_route`, `bp.add_route`, `add_websocket_route`, `View.as_view()`)
 * 4. Class-based views inheriting from `sanic.views.HTTPMethodView`
 * @param filenameAstObj - Map of filename to UAST root object
 * @param dir - Project root directory
 * @returns {SanicEntryPointResult} Collected Sanic entrypoints and sources
 */
// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function findSanicEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): SanicEntryPointResult {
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

    const importMap = analyzeSanicImports(body)
    if (importMap.size === 0) continue

    const instances = collectValidSanicInstances(body, importMap)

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
        collectImperativeSanicHandler(obj, instances, imperativelyRegisteredHandlers)
      }
    }

    // 1 & 2. Decorated route handlers, request middleware, and HTTPMethodView subclasses
    for (const obj of body) {
      if (!obj || typeof obj !== 'object') continue

      if (obj.type === 'FunctionDefinition' && Array.isArray(obj._meta?.decorators) && obj.id?.name) {
        for (const deco of obj._meta.decorators) {
          if (isValidSanicDecorator(deco, instances)) {
            registerSanicEntryPoint(obj, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
            break
          }
        }
      } else if (obj.type === 'ClassDefinition' && obj.id?.name) {
        if (isSanicHttpMethodView(obj, importMap)) {
          registerHttpMethodViewMethods(obj, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
        }
      }
    }

    // 3. Imperatively registered handlers via app.add_route / bp.add_route / add_websocket_route
    for (const handlerName of imperativelyRegisteredHandlers) {
      const fnNode = funcMap.get(handlerName)
      if (fnNode) {
        registerSanicEntryPoint(fnNode, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
        continue
      }
      const clsNode = classMap.get(handlerName)
      if (clsNode) {
        registerHttpMethodViewMethods(clsNode, relativeFile, filename, seenKeys, entryPoints, entryPointSources)
      }
    }
  }

  return {
    sanicEntryPointArray: entryPoints,
    sanicEntryPointSourceArray: entryPointSources,
  }
}

export = { findSanicEntryPointAndSource }

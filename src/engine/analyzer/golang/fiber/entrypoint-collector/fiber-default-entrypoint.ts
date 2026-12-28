import type { Value } from '../../../../../types/analyzer'

const AstUtil = require('../../../../../util/ast-util')
const completeEntryPoint = require('../../../../../checker/taint/common-kit/entry-points-util')

/** Fiber HTTP verb & middleware route registration methods (v2 & v3) */
const FIBER_HTTP_ROUTE_METHODS = new Set<string>([
  'Get',
  'Head',
  'Post',
  'Put',
  'Delete',
  'Connect',
  'Options',
  'Trace',
  'Patch',
  'All',
  'Add',
  'Use',
])

/** Fiber group / sub-router / mount methods that may also accept middleware or a sub-router callback */
const FIBER_ROUTER_STRUCTURAL_METHODS = new Set<string>(['Group', 'Route', 'Mount'])

/** All Fiber methods that return a fiber.Router for fluent chaining */
const FIBER_ROUTER_CHAIN_METHODS = new Set<string>([
  ...FIBER_HTTP_ROUTE_METHODS,
  ...FIBER_ROUTER_STRUCTURAL_METHODS,
  'Name',
  'Static',
])

/** Fiber context types across v2 (*fiber.Ctx) and v3 (fiber.Ctx) */
const FIBER_CTX_TYPES = ['*fiber.Ctx', 'fiber.Ctx'] as const

/** Fiber v3 c.Bind() return receiver types */
const FIBER_BIND_TYPES = ['fiber.Bind', '*fiber.Bind'] as const

/** Fiber v3 c.Redirect() return receiver types */
const FIBER_REDIRECT_TYPES = ['fiber.Redirect', '*fiber.Redirect'] as const

/** Pattern matching Fiber factory / router / app QIDs across v1/v2/v3 */
const FIBER_ROUTER_QID_RE = /github\.com\/gofiber\/fiber(?:\/v[23])?\.(?:New\(|NewWithError\(|App\b|Router\b|Group\b|Registering\b)/

/** Pattern matching Fiber router rtype strings */
const FIBER_ROUTER_RTYPE_RE = /(?:^|[.*\/])fiber\.(?:App|Router|Group|Registering)\b|github\.com\/gofiber\/fiber(?:\/v[23])?\.(?:App|Router|Group|Registering)\b/

/** Pattern matching Fiber Ctx parameter types in pretty-printed parameter lists (handles Go UAST `c:*fiber.Ctx` and `c *fiber.Ctx`) */
const FIBER_CTX_PARAM_RE = /(?:^|[\s,(:])\*?(?:github\.com\/gofiber\/fiber(?:\/v[23])?\.)?fiber\.Ctx\b/

/** Pattern matching Fiber Router parameter types (for app.Route(prefix, func(r fiber.Router))) */
const FIBER_ROUTER_PARAM_RE = /(?:^|[\s,(:])\*?(?:github\.com\/gofiber\/fiber(?:\/v[23])?\.)?fiber\.(?:Router|App)\b/

/**
 * Return-value taint sources on *fiber.Ctx (v2) and fiber.Ctx (v3).
 * Covers path params, query params, form/multipart, raw body, headers, cookies, URL/host/IP metadata.
 */
const DEFAULT_FIBER_RETURN_VALUE_SOURCES: readonly string[] = [
  'Params',
  'ParamsInt',
  'AllParams',
  'Query',
  'QueryInt',
  'QueryFloat',
  'QueryBool',
  'Queries',
  'FormValue',
  'FormFile',
  'MultipartForm',
  'Body',
  'BodyRaw',
  'Get',
  'GetReqHeaders',
  'Cookies',
  'OriginalURL',
  'Path',
  'Hostname',
  'Host',
  'BaseURL',
  'IP',
  'IPs',
  'Subdomains',
  'FullPath',
  'Request',
]

/**
 * Out-parameter parser sources on *fiber.Ctx (v2) and fiber.Ctx (v3): args[0] receives user input.
 */
const DEFAULT_FIBER_ARG_PARSER_SOURCES: readonly string[] = [
  'BodyParser',
  'QueryParser',
  'ParamsParser',
  'ReqHeaderParser',
  'CookieParser',
]

/**
 * Fiber v3 c.Bind().<Method>(&out) out-parameter binding sources: args[0] receives user input.
 */
const DEFAULT_FIBER_BIND_ARG_SOURCES: readonly string[] = [
  'Body',
  'Query',
  'URI',
  'Header',
  'Cookie',
  'Form',
  'All',
  'JSON',
  'XML',
  'CBOR',
  'MultipartForm',
]

/**
 * Built-in Fiber framework sinks (v2 & v3).
 * Note: c.SendString / c.Send / c.WriteString / c.Write are intentionally NOT listed here as unconditional XSS sinks;
 * they are checked context-sensitively in FiberTaintChecker only when an HTML Content-Type is active on c.
 */
interface FiberSinkSpec {
  args: string[]
  attribute: string
  calleeType: string
  fsig: string
}

export interface DiscoveredFiberRoute {
  method: string
  path?: string
  handlerName: string
  file?: string
  line?: number
  kind: 'route' | 'middleware' | 'group' | 'subrouter'
}

const processedRouteRegistry = new Set<string>()
const processedRouteCallbacks = new Set<string>()
const discoveredRoutes: DiscoveredFiberRoute[] = []

/**
 * Safely render an rtype value (string, AST node, or wrapper `{ definiteType }`) to string.
 */
function extractRtypeString(rtype: unknown): string {
  if (!rtype) return ''
  if (typeof rtype === 'string') return rtype
  if (typeof rtype === 'object' && rtype !== null) {
    const obj = rtype as { definiteType?: unknown; name?: unknown; type?: unknown }
    if (obj.definiteType) {
      const printed = AstUtil.prettyPrint(obj.definiteType)
      if (printed) return String(printed)
    }
    const direct = AstUtil.prettyPrint(obj)
    if (direct && direct !== 'undefined') return String(direct)
    if (typeof obj.name === 'string') return obj.name
    try {
      return JSON.stringify(obj)
    } catch {
      return ''
    }
  }
  return ''
}

/**
 * Check whether a type string represents a Fiber Ctx (*fiber.Ctx in v2 or fiber.Ctx in v3).
 */
function isFiberCtxTypeString(typeStr: string): boolean {
  if (!typeStr) return false
  const normalized = typeStr.replace(/"/g, '').trim()
  return (
    normalized === '*fiber.Ctx' ||
    normalized === 'fiber.Ctx' ||
    normalized.endsWith('/fiber.Ctx') ||
    normalized.endsWith('/fiber/v2.Ctx') ||
    normalized.endsWith('/fiber/v3.Ctx') ||
    normalized.endsWith('.fiber.Ctx')
  )
}

/**
 * Check whether a runtime value is a Fiber Ctx (*fiber.Ctx or fiber.Ctx).
 */
function isFiberCtxValue(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const obj = val as { rtype?: unknown; misc_?: { isFiberCtx?: boolean }; _base?: { qid?: string; logicalQid?: string } }
  if (obj.misc_?.isFiberCtx) return true
  if (isFiberCtxTypeString(extractRtypeString(obj.rtype))) return true
  if (obj._base) {
    const baseQid = obj._base.logicalQid || obj._base.qid || ''
    if (isFiberCtxTypeString(baseQid)) return true
  }
  return false
}

/**
 * Check whether a runtime value is a Fiber v3 Bind helper (returned by c.Bind()).
 */
function isFiberBindValue(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const obj = val as { rtype?: unknown; misc_?: { isFiberBind?: boolean } }
  if (obj.misc_?.isFiberBind) return true
  const rtypeStr = extractRtypeString(obj.rtype)
  return rtypeStr === 'fiber.Bind' || rtypeStr === '*fiber.Bind' || rtypeStr.endsWith('.fiber.Bind')
}

/**
 * Determine whether calleeObject is a Fiber route registrar (*fiber.App, fiber.Router, fiber.Group, etc.).
 */
function isFiberRouteRegistrar(calleeObject: unknown): boolean {
  if (!calleeObject || typeof calleeObject !== 'object') return false
  const obj = calleeObject as { qid?: unknown; rtype?: unknown; misc_?: { isFiberRouter?: boolean } }
  if (obj.misc_?.isFiberRouter) return true
  if (typeof obj.qid === 'string' && FIBER_ROUTER_QID_RE.test(obj.qid)) return true
  const rtypeStr = extractRtypeString(obj.rtype)
  if (rtypeStr && FIBER_ROUTER_RTYPE_RE.test(rtypeStr)) return true
  return false
}

/**
 * Build default Fiber taint source rules for both v2 (*fiber.Ctx) and v3 (fiber.Ctx + fiber.Bind).
 */
function getFiberEntryPointAndSource(): {
  TaintSource: any[]
  FuncCallArgTaintSource: any[]
  FuncCallReturnValueTaintSource: any[]
} {
  const TaintSource: any[] = []
  const FuncCallArgTaintSource: any[] = []
  const FuncCallReturnValueTaintSource: any[] = []

  for (const ctxType of FIBER_CTX_TYPES) {
    for (const methodName of DEFAULT_FIBER_RETURN_VALUE_SOURCES) {
      FuncCallReturnValueTaintSource.push({
        values: [0],
        calleeType: ctxType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: methodName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }

    for (const methodName of DEFAULT_FIBER_ARG_PARSER_SOURCES) {
      FuncCallArgTaintSource.push({
        args: [0],
        calleeType: ctxType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: methodName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  for (const bindType of FIBER_BIND_TYPES) {
    for (const methodName of DEFAULT_FIBER_BIND_ARG_SOURCES) {
      FuncCallArgTaintSource.push({
        args: [0],
        calleeType: bindType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: methodName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  return {
    TaintSource,
    FuncCallArgTaintSource,
    FuncCallReturnValueTaintSource,
  }
}

/**
 * Build default Fiber framework sink rules (Path Traversal, Open Redirect, Template Injection).
 */
function getFiberDefaultSinks(): FiberSinkSpec[] {
  const sinks: FiberSinkSpec[] = []
  for (const ctxType of FIBER_CTX_TYPES) {
    sinks.push(
      { args: ['0'], attribute: 'GoPathTraversal', calleeType: ctxType, fsig: 'SendFile' },
      { args: ['0'], attribute: 'GoPathTraversal', calleeType: ctxType, fsig: 'Download' },
      { args: ['1'], attribute: 'GoPathTraversal', calleeType: ctxType, fsig: 'SaveFile' },
      { args: ['0'], attribute: 'GoOpenRedirect', calleeType: ctxType, fsig: 'Redirect' },
      { args: ['0'], attribute: 'GoOpenRedirect', calleeType: ctxType, fsig: 'RedirectToRoute' },
      { args: ['0'], attribute: 'GoOpenRedirect', calleeType: ctxType, fsig: 'RedirectBack' },
      { args: ['0'], attribute: 'GoTemplateInjection', calleeType: ctxType, fsig: 'Render' }
    )
  }
  for (const redirectType of FIBER_REDIRECT_TYPES) {
    sinks.push({
      args: ['0'],
      attribute: 'GoOpenRedirect',
      calleeType: redirectType,
      fsig: 'To',
    })
  }
  return sinks
}

/** Look up an identifier along the scope chain */
function lookupInScopeChain(name: string, scope: { _field?: Record<string, unknown>; parent?: any } | null | undefined): unknown {
  let current = scope ?? null
  while (current) {
    if (current._field && name in current._field) {
      return current._field[name]
    }
    current = current.parent ?? null
  }
  return null
}

/** Resolve an AST Identifier / MemberAccess expression against the scope chain */
function resolveAstExpr(
  astNode: { type?: string; name?: string; object?: any; property?: { name?: string } } | null | undefined,
  scope: any
): any {
  if (!astNode || !scope) return null
  if (astNode.type === 'Identifier') {
    return lookupInScopeChain(astNode.name ?? '', scope)
  }
  if (astNode.type === 'MemberAccess' && astNode.object && astNode.property?.name) {
    const obj = resolveAstExpr(astNode.object, scope)
    if (obj && obj._field) {
      return obj._field[astNode.property.name] ?? null
    }
    if (obj && obj.value && typeof obj.value === 'object' && astNode.property.name in obj.value) {
      return obj.value[astNode.property.name] ?? null
    }
  }
  return null
}

/** Extract a string literal argument if present (strips surrounding quotes) */
function extractStringLiteral(val: any, astNode?: any): string | undefined {
  if (val?.vtype === 'primitive' && typeof val.value === 'string') {
    return val.value.replace(/^["'`]|["'`]$/g, '')
  }
  if (astNode?.type === 'Literal' && typeof astNode.value === 'string') {
    return astNode.value.replace(/^["'`]|["'`]$/g, '')
  }
  return undefined
}

/** Check whether any parameter AST node declares a Fiber Ctx type */
function hasFiberCtxParam(params: any[]): boolean {
  if (!Array.isArray(params) || params.length === 0) return false
  for (const param of params) {
    const varTypePrinted = param?.varType ? String(AstUtil.prettyPrint(param.varType) || '') : ''
    if (isFiberCtxTypeString(varTypePrinted)) return true
  }
  const printed = AstUtil.prettyPrintAST(params)
  return FIBER_CTX_PARAM_RE.test(printed)
}

/** Check whether a function closure's first parameter is a Fiber Router (for app.Route callback) */
function isFiberRouteCallback(fclos: any): boolean {
  const params = fclos?.ast?.node?.parameters || fclos?.ast?.fdef?.parameters
  if (!Array.isArray(params) || params.length === 0) return false
  if (hasFiberCtxParam(params)) return false
  for (const param of params) {
    const varTypePrinted = param?.varType ? String(AstUtil.prettyPrint(param.varType) || '') : ''
    if (varTypePrinted && FIBER_ROUTER_RTYPE_RE.test(varTypePrinted)) return true
  }
  const printed = AstUtil.prettyPrintAST(params)
  return FIBER_ROUTER_PARAM_RE.test(printed)
}

/** Check whether a function closure takes a Fiber Ctx parameter (*fiber.Ctx or fiber.Ctx) */
function isFiberHandlerFclos(fclos: any): boolean {
  const params = fclos?.ast?.node?.parameters || fclos?.ast?.fdef?.parameters
  return hasFiberCtxParam(params)
}

export interface FiberRouteCollectionResult {
  routeFCloses: any[]
  subRouterCallbacks: any[]
}

/**
 * Dynamically collect Fiber route handlers, middlewares, route groups, and sub-router callbacks.
 */
function collectRouteRegistry(
  callExpNode: any,
  calleeObject: any,
  argValues: any[],
  scope: any
): FiberRouteCollectionResult | null {
  const propertyName: string | undefined = callExpNode?.callee?.property?.name
  if (!propertyName) return null
  if (!FIBER_HTTP_ROUTE_METHODS.has(propertyName) && !FIBER_ROUTER_STRUCTURAL_METHODS.has(propertyName)) {
    return null
  }
  if (!isFiberRouteRegistrar(calleeObject)) {
    return null
  }

  const routeFCloses: any[] = []
  const subRouterCallbacks: any[] = []
  const routePath =
    propertyName === 'Add'
      ? extractStringLiteral(argValues[1], callExpNode.arguments?.[1])
      : extractStringLiteral(argValues[0], callExpNode.arguments?.[0])

  const recordRoute = (target: any, kind: DiscoveredFiberRoute['kind']) => {
    const fnName = target?.ast?.node?.id?.name || target?.sid || '<anonymous>'
    const loc = target?.ast?.node?.loc || callExpNode?.loc
    discoveredRoutes.push({
      method: propertyName,
      path: routePath,
      handlerName: String(fnName),
      file: loc?.sourcefile,
      line: loc?.start?.line,
      kind,
    })
  }

  for (let i = 0; i < argValues.length; i++) {
    const arg = argValues[i]
    const astArg = callExpNode.arguments?.[i]

    // app.Route(prefix, func(router fiber.Router) { ... })
    if (propertyName === 'Route' && arg?.vtype === 'fclos' && arg.ast?.node?.loc && isFiberRouteCallback(arg)) {
      const cbHash = JSON.stringify(callExpNode.loc) + '#route_cb#' + String(i)
      if (!processedRouteCallbacks.has(cbHash)) {
        processedRouteCallbacks.add(cbHash)
        subRouterCallbacks.push(arg)
        recordRoute(arg, 'subrouter')
      }
      continue
    }

    // Standard route / middleware handler fclos
    if (arg?.vtype === 'fclos' && arg.ast?.node?.loc) {
      const hash = JSON.stringify(callExpNode.loc) + '#' + String(i)
      if (processedRouteRegistry.has(hash)) continue
      processedRouteRegistry.add(hash)
      routeFCloses.push(arg)
      const kind: DiscoveredFiberRoute['kind'] =
        propertyName === 'Use' ? 'middleware' : propertyName === 'Group' ? 'group' : 'route'
      recordRoute(arg, kind)
      continue
    }

    // Wrapper call pattern: e.g. app.Get("/x", wrapHandler(actualHandler))
    // When wrapper returns an unresolved symbol rather than an executable fclos, resolve inner handler arguments.
    if (astArg?.type === 'CallExpression' && Array.isArray(astArg.arguments) && astArg.arguments.length > 0) {
      for (let j = 0; j < astArg.arguments.length; j++) {
        const resolved = resolveAstExpr(astArg.arguments[j], scope)
        if (resolved?.vtype === 'fclos' && resolved.ast?.node?.loc && isFiberHandlerFclos(resolved)) {
          const hash = JSON.stringify(callExpNode.loc) + '#' + String(i) + ':' + String(j)
          if (processedRouteRegistry.has(hash)) continue
          processedRouteRegistry.add(hash)
          routeFCloses.push(resolved)
          const kind: DiscoveredFiberRoute['kind'] =
            propertyName === 'Use' ? 'middleware' : propertyName === 'Group' ? 'group' : 'route'
          recordRoute(resolved, kind)
        }
      }
    }
  }

  return { routeFCloses, subRouterCallbacks }
}

/**
 * Check whether a parameter list matches a Fiber HTTP handler (`func(c *fiber.Ctx) error`)
 * or Fiber ErrorHandler (`func(c *fiber.Ctx, err error) error`).
 * Filtering out multi-argument internal service/helper methods avoids redundant non-endpoint execution.
 */
function isFiberHandlerSignature(params: any[]): boolean {
  if (!Array.isArray(params) || params.length === 0 || params.length > 2) return false
  const p0 = params[0]
  const p0Type = p0?.varType ? String(AstUtil.prettyPrint(p0.varType) || '') : ''
  const p0IsCtx = isFiberCtxTypeString(p0Type) || FIBER_CTX_PARAM_RE.test(AstUtil.prettyPrintAST([p0]))
  if (!p0IsCtx) return false
  if (params.length === 1) return true
  const p1 = params[1]
  const p1Type = (p1?.varType ? String(AstUtil.prettyPrint(p1.varType) || '') : '').replace(/"/g, '').trim()
  return p1Type === 'error'
}

/**
 * Static signature scan fallback: collect all Fiber handler functions (`func(c *fiber.Ctx) error`,
 * `func(c fiber.Ctx) error`, or `fiber.ErrorHandler` `func(c *fiber.Ctx, err error) error`).
 */
function getFiberDefaultEntrypoint(packageManager: any): any[] {
  const fiberEntrypointSymvals = AstUtil.satisfy(
    packageManager,
    (n: any) => n.vtype === 'fclos' && isFiberHandlerSignature(n.ast?.node?.parameters),
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  if (!fiberEntrypointSymvals || fiberEntrypointSymvals.length === 0) {
    return []
  }
  const seen = new Set<unknown>()
  const result: any[] = []
  for (const sym of fiberEntrypointSymvals) {
    const key = sym?.ast?.fdef || sym?.ast?.node || sym
    if (seen.has(key)) continue
    seen.add(key)
    result.push(completeEntryPoint(sym))
  }
  return result
}

/** Clear deduplication caches and route discovery records */
function clearProcessedRouteRegistry(): void {
  processedRouteRegistry.clear()
  processedRouteCallbacks.clear()
}

/** Get a snapshot of routes dynamically discovered during analysis */
function getDiscoveredRoutes(): DiscoveredFiberRoute[] {
  return discoveredRoutes.slice()
}

/** Reset discovered routes log (intended for tests / between scans) */
function clearDiscoveredRoutes(): void {
  discoveredRoutes.length = 0
}

/** Build a Fiber Router AST rtype node (`fiber.Router`) */
function createFiberRouterRtype(): { type: string; object: { type: string; name: string }; property: { type: string; name: string } } {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'fiber' },
    property: { type: 'Identifier', name: 'Router' },
  }
}

/** Build a Fiber v3 Bind AST rtype node (`fiber.Bind`) */
function createFiberBindRtype(): { type: string; object: { type: string; name: string }; property: { type: string; name: string } } {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'fiber' },
    property: { type: 'Identifier', name: 'Bind' },
  }
}

/** Build a Fiber v3 Redirect AST rtype node (`fiber.Redirect`) */
function createFiberRedirectRtype(): { type: string; object: { type: string; name: string }; property: { type: string; name: string } } {
  return {
    type: 'MemberAccess',
    object: { type: 'Identifier', name: 'fiber' },
    property: { type: 'Identifier', name: 'Redirect' },
  }
}

/** Stamp Fiber Router type and marker onto a runtime return value (e.g. from app.Group / app.Route / app.Get) */
function markAsFiberRouterValue(val: Value | null | undefined): void {
  if (!val || typeof val !== 'object') return
  const mutable = val as Value & { rtype?: unknown; misc_?: Record<string, unknown> }
  mutable.rtype = createFiberRouterRtype()
  if (!mutable.misc_) mutable.misc_ = {}
  mutable.misc_.isFiberRouter = true
}

module.exports = {
  FIBER_HTTP_ROUTE_METHODS,
  FIBER_ROUTER_STRUCTURAL_METHODS,
  FIBER_ROUTER_CHAIN_METHODS,
  FIBER_CTX_TYPES,
  FIBER_BIND_TYPES,
  FIBER_REDIRECT_TYPES,
  DEFAULT_FIBER_RETURN_VALUE_SOURCES,
  DEFAULT_FIBER_ARG_PARSER_SOURCES,
  DEFAULT_FIBER_BIND_ARG_SOURCES,
  extractRtypeString,
  isFiberCtxTypeString,
  isFiberCtxValue,
  isFiberBindValue,
  isFiberRouteRegistrar,
  isFiberHandlerFclos,
  isFiberRouteCallback,
  getFiberEntryPointAndSource,
  getFiberDefaultSinks,
  collectRouteRegistry,
  getFiberDefaultEntrypoint,
  clearProcessedRouteRegistry,
  getDiscoveredRoutes,
  clearDiscoveredRoutes,
  createFiberRouterRtype,
  createFiberBindRtype,
  createFiberRedirectRtype,
  markAsFiberRouterValue,
}

import * as path from 'path'

export const LITESTAR_CHECKER_ID = 'taint_flow_python_litestar_input'
export const LITESTAR_TAINT_TAG = 'PYTHON_INPUT'
export const LITESTAR_REQUEST_SOURCE_ATTR = 'litestar_request'
export const LITESTAR_PARAM_SOURCE_ATTR = 'litestar_param'
export const LITESTAR_WEBSOCKET_SOURCE_ATTR = 'litestar_websocket'

export const LITESTAR_HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const

export const LITESTAR_ROUTE_DECORATORS = new Set<string>(['route', ...LITESTAR_HTTP_METHODS])

export const LITESTAR_WEBSOCKET_LISTENER_DECORATOR = 'websocket_listener'

export const LITESTAR_WEBSOCKET_DECORATORS = new Set<string>(['websocket', LITESTAR_WEBSOCKET_LISTENER_DECORATOR])

export const LITESTAR_REQUEST_ATTRS = new Set<string>([
  'query_params',
  'path_params',
  'headers',
  'cookies',
  'url',
  'base_url',
  'path',
  'query',
  'content_type',
  'body',
  'json',
  'form',
])

export const LITESTAR_CONNECTION_ATTRS = new Set<string>([
  'query_params',
  'path_params',
  'headers',
  'cookies',
  'url',
  'base_url',
  'path',
  'query',
])

export const LITESTAR_REQUEST_CALL_METHODS = new Set<string>(['body', 'json', 'form'])

export const LITESTAR_WEBSOCKET_RECV_METHODS = new Set<string>([
  'receive_text',
  'receive_json',
  'receive_data',
  'receive_bytes',
  'iter_text',
  'iter_json',
  'iter_data',
])

export const LITESTAR_DICT_ACCESS_METHODS = new Set<string>(['get', 'getall', 'getlist'])

export const LITESTAR_RESERVED_NON_INPUT_PARAMS = new Set<string>(['self', 'cls', 'state', 'scope', 'send', 'receive'])

const LITESTAR_URI_PARAM_REGEX = /\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]*)?\}/g

const LITESTAR_HTTP_DECORATOR_MODULES = new Set<string>([
  'litestar',
  'litestar.handlers',
  'litestar.handlers.http_handlers',
  'litestar.handlers.http_handlers.decorators',
])

const LITESTAR_WS_DECORATOR_MODULES = new Set<string>([
  'litestar',
  'litestar.handlers',
  'litestar.handlers.websocket_handlers',
  'litestar.handlers.websocket_handlers.decorators',
])

/**
 * Extracts typed or untyped path parameter names from a Litestar route URI literal.
 * Supports patterns such as "/users/{user_id:int}/items/{slug:str}".
 * @param uri Route URI string literal
 * @returns {Set<string>} Extracted path parameter names
 */
export function extractLitestarUriPathParams(uri: string | null | undefined): Set<string> {
  const params = new Set<string>()
  if (typeof uri !== 'string' || uri.length === 0) return params
  LITESTAR_URI_PARAM_REGEX.lastIndex = 0
  let match = LITESTAR_URI_PARAM_REGEX.exec(uri)
  while (match !== null) {
    params.add(match[1])
    match = LITESTAR_URI_PARAM_REGEX.exec(uri)
  }
  return params
}

export interface LitestarLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface LitestarSourceScopeEntry {
  introPoint?: number
  kind: string
  path: string
  scopeFunc: string
  scopeFile: string
  attribute?: string
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

export interface LitestarNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: LitestarLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
}

/**
 * Checks whether a module or symbol name belongs to the litestar package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is litestar or a submodule of litestar
 */
export function isLitestarModuleName(name: string): boolean {
  return name === 'litestar' || name.startsWith('litestar.')
}

/**
 * Splits a canonical dotted symbol name into its module prefix and final attribute name.
 * @param canonical Resolved canonical symbol name
 * @returns {{ mod: string; name: string } | null} Module and symbol parts, or null
 */
function splitCanonical(canonical: string | null): { mod: string; name: string } | null {
  if (!canonical) return null
  const idx = canonical.lastIndexOf('.')
  if (idx <= 0 || idx === canonical.length - 1) return null
  return { mod: canonical.slice(0, idx), name: canonical.slice(idx + 1) }
}

/**
 * Checks whether a canonical symbol refers to the Litestar application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for litestar.Litestar or litestar.app.Litestar
 */
export function isLitestarAppCanonical(canonical: string | null): boolean {
  return canonical === 'litestar.Litestar' || canonical === 'litestar.app.Litestar'
}

/**
 * Checks whether a canonical symbol refers to the Litestar Router class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for litestar.Router or litestar.router.Router
 */
export function isLitestarRouterCanonical(canonical: string | null): boolean {
  return canonical === 'litestar.Router' || canonical === 'litestar.router.Router'
}

/**
 * Checks whether a canonical symbol refers to the Litestar Controller class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for litestar.Controller or litestar.controller.Controller
 */
export function isLitestarControllerCanonical(canonical: string | null): boolean {
  return canonical === 'litestar.Controller' || canonical === 'litestar.controller.Controller'
}

/**
 * Checks whether a canonical symbol refers to Litestar Request.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for litestar Request canonical names
 */
export function isLitestarRequestCanonical(canonical: string | null): boolean {
  return (
    canonical === 'litestar.Request' ||
    canonical === 'litestar.connection.Request' ||
    canonical === 'litestar.connection.request.Request'
  )
}

/**
 * Checks whether a canonical symbol refers to Litestar WebSocket.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for litestar WebSocket canonical names
 */
export function isLitestarWebSocketCanonical(canonical: string | null): boolean {
  return (
    canonical === 'litestar.WebSocket' ||
    canonical === 'litestar.connection.WebSocket' ||
    canonical === 'litestar.connection.websocket.WebSocket'
  )
}

/**
 * Checks whether a canonical symbol refers to a Litestar HTTP route decorator.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for verified Litestar get/post/put/patch/delete/head/options/route decorators
 */
export function isLitestarRouteDecoratorCanonical(canonical: string | null): boolean {
  const parts = splitCanonical(canonical)
  if (!parts) return false
  return LITESTAR_HTTP_DECORATOR_MODULES.has(parts.mod) && LITESTAR_ROUTE_DECORATORS.has(parts.name)
}

/**
 * Checks whether a canonical symbol refers to a Litestar WebSocket route decorator.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for verified Litestar websocket or websocket_listener decorators
 */
export function isLitestarWebsocketDecoratorCanonical(canonical: string | null): boolean {
  const parts = splitCanonical(canonical)
  if (!parts) return false
  return LITESTAR_WS_DECORATOR_MODULES.has(parts.mod) && LITESTAR_WEBSOCKET_DECORATORS.has(parts.name)
}

/**
 * Checks whether a canonical symbol refers specifically to Litestar websocket_listener.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for websocket_listener canonical names
 */
export function isLitestarWebsocketListenerCanonical(canonical: string | null): boolean {
  const parts = splitCanonical(canonical)
  if (!parts) return false
  return LITESTAR_WS_DECORATOR_MODULES.has(parts.mod) && parts.name === LITESTAR_WEBSOCKET_LISTENER_DECORATOR
}

/**
 * Checks whether a canonical symbol refers to Litestar Parameter or Body helper.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for Parameter or Body helpers from litestar.params
 */
export function isLitestarParamHelperCanonical(canonical: string | null): boolean {
  return (
    canonical === 'litestar.params.Parameter' ||
    canonical === 'litestar.params.Body' ||
    canonical === 'litestar.Parameter' ||
    canonical === 'litestar.Body'
  )
}

/**
 * Checks whether a canonical symbol refers to Litestar dependency helper Provide.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for Provide from litestar.di
 */
export function isLitestarProvideCanonical(canonical: string | null): boolean {
  return canonical === 'litestar.di.Provide' || canonical === 'litestar.Provide'
}

/**
 * Normalizes a filesystem path into a POSIX absolute path for exact matching.
 * @param filePath Filesystem path
 * @returns {string} Normalized absolute POSIX path (lowercased on Windows)
 */
export function normalizeSourcePath(filePath: string): string {
  const normalized = path.resolve(filePath).replace(/\\/g, '/')
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized
}

/**
 * Validates that a location object has complete line and column bounds.
 * @param loc AST node location
 * @returns {boolean} True when start/end line and column numbers are all present
 */
function hasCompleteLocBounds(loc: LitestarLoc | undefined): boolean {
  return (
    typeof loc?.start?.line === 'number' &&
    typeof loc?.end?.line === 'number' &&
    typeof loc?.start?.column === 'number' &&
    typeof loc?.end?.column === 'number'
  )
}

/**
 * Checks whether a FunctionClosure matches all four exact coordinates recorded on an EntryPoint.
 * Fails closed when any line or column coordinate is missing on either side.
 * @param fclos Candidate function closure
 * @param entryPoint Litestar EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns all match
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as LitestarLoc | undefined
  if (!hasCompleteLocBounds(loc)) return false
  if (
    typeof entryPoint?.funcLocStart !== 'number' ||
    typeof entryPoint?.funcLocEnd !== 'number' ||
    typeof entryPoint?.funcColStart !== 'number' ||
    typeof entryPoint?.funcColEnd !== 'number'
  ) {
    return false
  }
  return (
    loc!.start!.line === entryPoint.funcLocStart &&
    loc!.end!.line === entryPoint.funcLocEnd &&
    loc!.start!.column === entryPoint.funcColStart &&
    loc!.end!.column === entryPoint.funcColEnd
  )
}

/**
 * Validates that a source rule has complete line and column bounds.
 * @param rule Source scope entry
 * @returns {boolean} True when rule start/end lines and columns are all numeric
 */
function hasCompleteRuleBounds(rule: LitestarSourceScopeEntry): boolean {
  return (
    typeof rule.locStart === 'number' &&
    typeof rule.locEnd === 'number' &&
    typeof rule.locColumnStart === 'number' &&
    typeof rule.locColumnEnd === 'number'
  )
}

/**
 * Checks whether a location spans within the expected source rule bounds.
 * Fails closed when any line or column number is missing.
 * @param loc AST node location
 * @param rule Source scope entry containing start/end lines and columns
 * @returns {boolean} True when loc is strictly inside rule bounds
 */
export function isWithinSourceBounds(loc: LitestarLoc | undefined, rule: LitestarSourceScopeEntry): boolean {
  if (!hasCompleteLocBounds(loc) || !hasCompleteRuleBounds(rule)) {
    return false
  }
  const nodeStart = loc!.start!.line!
  const nodeEnd = loc!.end!.line!
  const nodeColStart = loc!.start!.column!
  const nodeColEnd = loc!.end!.column!
  if (nodeStart < rule.locStart! || nodeEnd > rule.locEnd!) {
    return false
  }
  if (nodeStart === rule.locStart! && nodeColStart < rule.locColumnStart!) {
    return false
  }
  return !(nodeEnd === rule.locEnd! && nodeColEnd > rule.locColumnEnd!)
}

/**
 * Checks whether a FunctionDefinition location matches a scoped rule exactly.
 * Fails closed when any line or column metadata is missing.
 * @param funcLoc Enclosing FunctionDefinition location
 * @param rule Source scope entry
 * @returns {boolean} True when line and column bounds match exactly
 */
export function matchesFunctionLoc(funcLoc: LitestarLoc | undefined, rule: LitestarSourceScopeEntry): boolean {
  if (!hasCompleteLocBounds(funcLoc) || !hasCompleteRuleBounds(rule)) {
    return false
  }
  return (
    funcLoc!.start!.line === rule.locStart &&
    funcLoc!.end!.line === rule.locEnd &&
    funcLoc!.start!.column === rule.locColumnStart &&
    funcLoc!.end!.column === rule.locColumnEnd
  )
}

/**
 * Converts a file path to a clean relative POSIX path under baseDir.
 * @param filePath Absolute or relative file path
 * @param baseDir Project root directory
 * @returns {string} Relative POSIX path without leading slashes
 */
export function toRelativePosixPath(filePath: string, baseDir: string): string {
  const rel = path.relative(path.resolve(baseDir), path.resolve(filePath))
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel.replace(/\\/g, '/')
  }
  return filePath.replace(/\\/g, '/').replace(/^\/+/, '')
}

/**
 * Resolves a source rule file path relative to baseDir when needed.
 * @param scopeFile File path recorded in the source rule
 * @param baseDir Project root directory
 * @returns {string} Normalized absolute path
 */
export function resolveRuleFilePath(scopeFile: string, baseDir: string): string {
  const posix = scopeFile.replace(/\\/g, '/')
  const isRealAbsolute = /^[a-zA-Z]:\//.test(posix) || (process.platform !== 'win32' && posix.startsWith('/'))
  if (isRealAbsolute) {
    return normalizeSourcePath(posix)
  }
  const stripped = posix.replace(/^\/+/, '')
  return normalizeSourcePath(path.join(baseDir, stripped))
}

/**
 * Checks whether a Litestar scoped source rule matches an AST node and context.
 * @param nodeLoc Location of the AST node being checked
 * @param identName Identifier name being checked
 * @param rule Scoped Litestar source rule
 * @param expectedAttr Expected Litestar source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedLitestarSource(
  nodeLoc: LitestarLoc | undefined,
  identName: string,
  rule: LitestarSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: LitestarNodeEnclosingContext | undefined
): boolean {
  if (rule.attribute !== expectedAttr || rule.path !== identName) {
    return false
  }
  if (typeof nodeLoc?.sourcefile !== 'string' || !nodeLoc.sourcefile) {
    return false
  }
  if (!context || context.insideNestedClass) {
    return false
  }
  if (context.shadowedParams.has(identName)) {
    return false
  }
  if (resolveRuleFilePath(rule.scopeFile, baseDir) !== normalizeSourcePath(nodeLoc.sourcefile)) {
    return false
  }
  if (!isWithinSourceBounds(nodeLoc, rule)) {
    return false
  }
  return context.enclosingFuncName === rule.scopeFunc && matchesFunctionLoc(context.enclosingFuncLoc, rule)
}

/**
 * Extracts a parameter name from a UAST parameter node.
 * @param param UAST parameter node
 * @returns {string | null} Parameter identifier name or null
 */
export function getParamName(param: any): string | null {
  const name = param?.id?.name ?? param?.name
  return typeof name === 'string' && name.length > 0 ? name : null
}

/**
 * Checks whether a MemberAccess node reads an attribute from an allowed set.
 * @param node UAST AST node
 * @param allowedAttrs Allowed property names
 * @returns {string | null} Receiver identifier name when matched, else null
 */
function getAttrReceiver(node: any, allowedAttrs: Set<string>): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const receiver = node.object
  const prop = node.property
  if (receiver?.type !== 'Identifier' || typeof receiver.name !== 'string') {
    return null
  }
  const propName = prop?.type === 'Identifier' ? prop.name : undefined
  if (typeof propName !== 'string' || !allowedAttrs.has(propName)) {
    return null
  }
  return receiver.name
}

/**
 * Checks whether a MemberAccess node reads a Litestar Request attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver identifier name if it matches <req>.<attr>, else null
 */
export function getLitestarRequestAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, LITESTAR_REQUEST_ATTRS)
}

/**
 * Checks whether a MemberAccess node reads a Litestar WebSocket connection attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver identifier name if it matches <socket>.<attr>, else null
 */
export function getLitestarWebsocketAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, LITESTAR_CONNECTION_ATTRS)
}

/**
 * Checks whether a CallExpression invokes body/json/form on a Litestar Request identifier.
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver identifier name or null
 */
export function getLitestarRequestCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !LITESTAR_REQUEST_CALL_METHODS.has(methodName)) {
    return null
  }
  if (callee.object?.type === 'Identifier' && typeof callee.object.name === 'string') {
    return callee.object.name
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a receive/iter method on a Litestar WebSocket identifier.
 * @param node UAST CallExpression node
 * @returns {string | null} WebSocket receiver identifier name or null
 */
export function getLitestarWebsocketRecvReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !LITESTAR_WEBSOCKET_RECV_METHODS.has(methodName)) {
    return null
  }
  if (callee.object?.type === 'Identifier' && typeof callee.object.name === 'string') {
    return callee.object.name
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a dict-style getter on a Litestar connection attribute.
 * Example: request.query_params.get("k"), request.headers.getall("x").
 * @param node UAST CallExpression node
 * @returns {string | null} Request or WebSocket receiver identifier name or null
 */
export function getLitestarDictCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !LITESTAR_DICT_ACCESS_METHODS.has(methodName)) {
    return null
  }
  return getAttrReceiver(callee.object, LITESTAR_CONNECTION_ATTRS)
}

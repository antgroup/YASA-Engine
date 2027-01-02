import * as path from 'path'

export const QUART_CHECKER_ID = 'taint_flow_python_quart_input'
export const QUART_TAINT_TAG = 'PYTHON_INPUT'
export const QUART_REQUEST_SOURCE_ATTR = 'quart_request'
export const QUART_PATH_PARAM_SOURCE_ATTR = 'quart_path_param'
export const QUART_WEBSOCKET_SOURCE_ATTR = 'quart_websocket'

export const QUART_HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const

export const QUART_HTTP_METHOD_SET = new Set<string>(QUART_HTTP_METHODS)

export const QUART_ROUTE_DECORATORS = new Set<string>(['route', ...QUART_HTTP_METHODS])

export const QUART_WEBSOCKET_DECORATOR = 'websocket'

export const QUART_BEFORE_REQUEST_DECORATOR = 'before_request'

export const QUART_BEFORE_WEBSOCKET_DECORATOR = 'before_websocket'

export const QUART_VALID_CONVERTERS = new Set<string>(['string', 'default', 'path', 'any', 'int', 'float', 'uuid'])

export const QUART_REQUEST_ATTRS = new Set<string>([
  'args',
  'headers',
  'cookies',
  'view_args',
  'url',
  'full_path',
  'json',
  'form',
  'values',
  'data',
  'files',
  'query_string',
  'path',
  'base_url',
  'host',
  'host_url',
  'url_root',
])

export const QUART_REQUEST_CALL_METHODS = new Set<string>(['get_json', 'get_data'])

export const QUART_WEBSOCKET_ATTRS = new Set<string>([
  'args',
  'headers',
  'cookies',
  'view_args',
  'url',
  'full_path',
  'query_string',
  'path',
])

export const QUART_WEBSOCKET_RECV_METHODS = new Set<string>(['receive', 'receive_json'])

export const QUART_DICT_ACCESS_METHODS = new Set<string>(['get', 'getlist'])

const QUART_URI_PLACEHOLDER_REGEX = /<([^<>]+)>/g
const QUART_SIMPLE_PARAM_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]*$/
const QUART_TYPED_PARAM_REGEX = /^([a-zA-Z_][a-zA-Z0-9_]*)(?:\([^()]*\))?:([a-zA-Z_][a-zA-Z0-9_]*)$/

/**
 * Extracts valid typed or untyped path parameter names from a Quart route URI literal.
 * Rejects unknown converter names and malformed placeholder syntax.
 * @param uri Route URI string literal (e.g. "/items/<string:item_id>/files/<path:fp>")
 * @returns {Set<string>} Extracted path parameter names
 */
export function extractQuartUriPathParams(uri: string | null | undefined): Set<string> {
  const params = new Set<string>()
  if (typeof uri !== 'string' || uri.length === 0) return params
  QUART_URI_PLACEHOLDER_REGEX.lastIndex = 0
  let match = QUART_URI_PLACEHOLDER_REGEX.exec(uri)
  while (match !== null) {
    const raw = match[1].trim()
    if (QUART_SIMPLE_PARAM_REGEX.test(raw)) {
      params.add(raw)
    } else {
      const typedMatch = QUART_TYPED_PARAM_REGEX.exec(raw)
      if (typedMatch && QUART_VALID_CONVERTERS.has(typedMatch[1])) {
        params.add(typedMatch[2])
      }
    }
    match = QUART_URI_PLACEHOLDER_REGEX.exec(uri)
  }
  return params
}

export interface QuartLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface QuartSourceScopeEntry {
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

export interface QuartNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: QuartLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
  shadowedProxies?: Set<string>
}

/**
 * Checks whether a module or symbol name belongs to the quart package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is quart or a submodule of quart
 */
export function isQuartModuleName(name: string): boolean {
  return name === 'quart' || name.startsWith('quart.')
}

/**
 * Checks whether a canonical symbol refers to the Quart application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for quart.Quart or quart.app.Quart
 */
export function isQuartAppCanonical(canonical: string | null): boolean {
  return canonical === 'quart.Quart' || canonical === 'quart.app.Quart'
}

/**
 * Checks whether a canonical symbol refers to the Quart Blueprint class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for quart.Blueprint or quart.blueprints.Blueprint
 */
export function isQuartBlueprintCanonical(canonical: string | null): boolean {
  return canonical === 'quart.Blueprint' || canonical === 'quart.blueprints.Blueprint'
}

/**
 * Checks whether a canonical symbol refers to the Quart MethodView class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for quart.views.MethodView or quart.MethodView
 */
export function isQuartMethodViewCanonical(canonical: string | null): boolean {
  return canonical === 'quart.views.MethodView' || canonical === 'quart.MethodView'
}

/**
 * Checks whether a canonical symbol refers to the Quart global request proxy.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for quart.request or quart.globals.request
 */
export function isQuartRequestCanonical(canonical: string | null): boolean {
  return canonical === 'quart.request' || canonical === 'quart.globals.request'
}

/**
 * Checks whether a canonical symbol refers to the Quart global websocket proxy.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for quart.websocket or quart.globals.websocket
 */
export function isQuartWebsocketCanonical(canonical: string | null): boolean {
  return canonical === 'quart.websocket' || canonical === 'quart.globals.websocket'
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
function hasCompleteLocBounds(loc: QuartLoc | undefined): boolean {
  return (
    typeof loc?.start?.line === 'number' &&
    typeof loc?.end?.line === 'number' &&
    typeof loc?.start?.column === 'number' &&
    typeof loc?.end?.column === 'number'
  )
}

/**
 * Validates that a source rule has complete line and column bounds.
 * @param rule Source scope entry
 * @returns {boolean} True when rule start/end lines and columns are all numeric
 */
function hasCompleteRuleBounds(rule: QuartSourceScopeEntry): boolean {
  return (
    typeof rule.locStart === 'number' &&
    typeof rule.locEnd === 'number' &&
    typeof rule.locColumnStart === 'number' &&
    typeof rule.locColumnEnd === 'number'
  )
}

/**
 * Checks whether a FunctionClosure matches all four exact coordinates recorded on an EntryPoint.
 * Fails closed when any line or column coordinate is missing on either side.
 * @param fclos Candidate function closure
 * @param entryPoint Quart EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns all match
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as QuartLoc | undefined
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
 * Checks whether a location spans within the expected source rule bounds.
 * Fails closed when any line or column number is missing.
 * @param loc AST node location
 * @param rule Source scope entry containing start/end lines and columns
 * @returns {boolean} True when loc is strictly inside rule bounds
 */
export function isWithinSourceBounds(loc: QuartLoc | undefined, rule: QuartSourceScopeEntry): boolean {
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
export function matchesFunctionLoc(funcLoc: QuartLoc | undefined, rule: QuartSourceScopeEntry): boolean {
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
 * Checks whether a Quart scoped source rule matches an AST node and context.
 * Rejects any reference whose full receiver path or root identifier is shadowed.
 * @param nodeLoc Location of the AST node being checked
 * @param identName Identifier or dotted receiver path being checked
 * @param rule Scoped Quart source rule
 * @param expectedAttr Expected Quart source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedQuartSource(
  nodeLoc: QuartLoc | undefined,
  identName: string,
  rule: QuartSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: QuartNodeEnclosingContext | undefined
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
  const rootName = identName.split('.')[0]
  const isProxyAttr = expectedAttr === QUART_REQUEST_SOURCE_ATTR || expectedAttr === QUART_WEBSOCKET_SOURCE_ATTR
  const shadowSet = isProxyAttr ? (context.shadowedProxies ?? context.shadowedParams) : context.shadowedParams
  if (shadowSet.has(identName) || shadowSet.has(rootName)) {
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
 * Formats a simple Identifier or dotted MemberAccess chain into a dotted receiver path.
 * Returns null if any segment is computed or non-identifier.
 * @param node AST expression node
 * @returns {string | null} Dotted receiver path (e.g. "request", "quart.request") or null
 */
export function getDottedReceiverPath(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  const parts: string[] = []
  let cur = node
  while (cur && typeof cur === 'object') {
    if (cur.type === 'Identifier' && typeof cur.name === 'string') {
      parts.unshift(cur.name)
      return parts.join('.')
    }
    if (cur.type === 'MemberAccess' && !cur.computed && cur.property?.type === 'Identifier') {
      const propName = cur.property.name
      if (typeof propName !== 'string' || !propName) return null
      parts.unshift(propName)
      cur = cur.object
      continue
    }
    return null
  }
  return null
}

/**
 * Checks whether a MemberAccess node reads an attribute from an allowed set.
 * Supports both bare identifiers (request.args) and dotted proxies (quart.request.args).
 * @param node UAST AST node
 * @param allowedAttrs Allowed property names
 * @returns {string | null} Receiver path when matched, else null
 */
function getAttrReceiver(node: any, allowedAttrs: Set<string>): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string' || !allowedAttrs.has(propName)) {
    return null
  }
  return getDottedReceiverPath(node.object)
}

/**
 * Checks whether a MemberAccess node reads a Quart request attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver path if it matches <req>.<attr>, else null
 */
export function getQuartRequestAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, QUART_REQUEST_ATTRS)
}

/**
 * Checks whether a MemberAccess node reads a Quart websocket attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver path if it matches <ws>.<attr>, else null
 */
export function getQuartWebsocketAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, QUART_WEBSOCKET_ATTRS)
}

/**
 * Checks whether a CallExpression invokes get_json or get_data on a Quart request proxy.
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver path or null
 */
export function getQuartRequestCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  return getAttrReceiver(node.callee, QUART_REQUEST_CALL_METHODS)
}

/**
 * Checks whether a CallExpression invokes receive or receive_json on a Quart websocket proxy.
 * @param node UAST CallExpression node
 * @returns {string | null} WebSocket receiver path or null
 */
export function getQuartWebsocketRecvReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  return getAttrReceiver(node.callee, QUART_WEBSOCKET_RECV_METHODS)
}

/**
 * Checks whether a CallExpression invokes a dict getter on a Quart request or websocket attribute.
 * Example: request.args.get("q"), quart.request.headers.getlist("X-Id"), websocket.args.get("tok").
 * @param node UAST CallExpression node
 * @returns {{ receiver: string; isWebsocketEligible: boolean } | null} Receiver info or null
 */
export function getQuartDictCallInfo(node: any): { receiver: string; isWebsocketEligible: boolean } | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) {
    return null
  }
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string' || !QUART_DICT_ACCESS_METHODS.has(methodName)) {
    return null
  }
  const receiver = getAttrReceiver(callee.object, QUART_REQUEST_ATTRS)
  if (!receiver) return null
  const attrName = callee.object?.property?.name
  return {
    receiver,
    isWebsocketEligible: typeof attrName === 'string' && QUART_WEBSOCKET_ATTRS.has(attrName),
  }
}

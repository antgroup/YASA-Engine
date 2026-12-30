import * as path from 'path'

export const FALCON_CHECKER_ID = 'taint_flow_python_falcon_input'
export const FALCON_TAINT_TAG = 'PYTHON_INPUT'
export const FALCON_REQUEST_SOURCE_ATTR = 'falcon_request'
export const FALCON_PATH_PARAM_SOURCE_ATTR = 'falcon_path_param'

export const FALCON_RESPONDER_METHODS = [
  'on_get',
  'on_post',
  'on_put',
  'on_delete',
  'on_patch',
  'on_head',
  'on_options',
  'on_websocket',
] as const

export const FALCON_RESPONDER_METHOD_SET = new Set<string>(FALCON_RESPONDER_METHODS)

export const FALCON_MIDDLEWARE_METHODS = new Set<string>(['process_request', 'process_resource'])

export const FALCON_REQUEST_ATTRS = new Set<string>([
  'params',
  'media',
  'headers',
  'cookies',
  'query_string',
  'path',
  'relative_uri',
  'uri',
  'url',
  'forwarded_uri',
  'stream',
  'bounded_stream',
  'auth',
  'user_agent',
  'referer',
  'host',
  'remote_addr',
  'access_route',
  'content_type',
])

export const FALCON_REQUEST_GETTER_METHODS = new Set<string>([
  'get_param',
  'get_param_as_list',
  'get_param_as_json',
  'get_header',
  'get_cookie_values',
  'get_media',
])

export const FALCON_STREAM_ATTRS = new Set<string>(['stream', 'bounded_stream'])

export const FALCON_STREAM_READ_METHODS = new Set<string>(['read'])

export const FALCON_DICT_ACCESS_METHODS = new Set<string>(['get', 'getlist'])

const FALCON_APP_CANONICALS = new Set<string>([
  'falcon.App',
  'falcon.API',
  'falcon.app.App',
  'falcon.app.API',
  'falcon.asgi.App',
  'falcon.asgi.app.App',
])

const FALCON_URI_PARAM_REGEX = /\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]*)?\}/g

export interface FalconLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface FalconSourceScopeEntry {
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

export interface FalconNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: FalconLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
}

/**
 * Extracts parameter names from a Falcon URI template literal.
 * Supports plain placeholders ({item_id}) and converter syntax ({user_id:int}).
 * @param uri Route URI template string literal
 * @returns {Set<string>} Extracted path parameter names
 */
export function extractUriPathParams(uri: string | null | undefined): Set<string> {
  const params = new Set<string>()
  if (typeof uri !== 'string' || uri.length === 0) return params
  FALCON_URI_PARAM_REGEX.lastIndex = 0
  let match = FALCON_URI_PARAM_REGEX.exec(uri)
  while (match !== null) {
    params.add(match[1])
    match = FALCON_URI_PARAM_REGEX.exec(uri)
  }
  return params
}

/**
 * Checks whether a module or symbol name belongs to the falcon package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is falcon or a submodule of falcon
 */
export function isFalconModuleName(name: string): boolean {
  return name === 'falcon' || name.startsWith('falcon.')
}

/**
 * Checks whether a canonical symbol name refers to a Falcon WSGI or ASGI application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical points to falcon.App, falcon.API, or falcon.asgi.App
 */
export function isFalconAppCanonical(canonical: string | null): boolean {
  return typeof canonical === 'string' && FALCON_APP_CANONICALS.has(canonical)
}

/**
 * Checks whether a class method name matches a Falcon responder for the optional route suffix.
 * @param methodName Class method name
 * @param suffix Optional literal route suffix (e.g. "item")
 * @returns {boolean} True when methodName matches on_<http_or_ws>[_<suffix>]
 */
export function matchesFalconResponderMethod(methodName: string, suffix: string | null): boolean {
  if (!suffix) {
    return FALCON_RESPONDER_METHOD_SET.has(methodName)
  }
  const suffixTail = `_${suffix}`
  if (!methodName.endsWith(suffixTail)) {
    return false
  }
  const baseName = methodName.slice(0, -suffixTail.length)
  return FALCON_RESPONDER_METHOD_SET.has(baseName)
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
 * Checks whether a location spans within the expected source rule bounds.
 * Fails closed when line numbers are missing.
 * @param loc AST node location
 * @param rule Source scope entry containing start/end lines and optional columns
 * @returns {boolean} True when loc is strictly inside rule bounds
 */
export function isWithinSourceBounds(loc: FalconLoc | undefined, rule: FalconSourceScopeEntry): boolean {
  const nodeStart = loc?.start?.line
  const nodeEnd = loc?.end?.line
  if (
    typeof nodeStart !== 'number' ||
    typeof nodeEnd !== 'number' ||
    typeof rule.locStart !== 'number' ||
    typeof rule.locEnd !== 'number'
  ) {
    return false
  }
  if (nodeStart < rule.locStart || nodeEnd > rule.locEnd) {
    return false
  }
  if (
    nodeStart === rule.locStart &&
    typeof rule.locColumnStart === 'number' &&
    typeof loc?.start?.column === 'number' &&
    loc.start.column < rule.locColumnStart
  ) {
    return false
  }
  return !(
    nodeEnd === rule.locEnd &&
    typeof rule.locColumnEnd === 'number' &&
    typeof loc?.end?.column === 'number' &&
    loc.end.column > rule.locColumnEnd
  )
}

/**
 * Checks whether a FunctionDefinition location matches a scoped rule exactly.
 * Fails closed when required line metadata is missing.
 * @param funcLoc Enclosing FunctionDefinition location
 * @param rule Source scope entry
 * @returns {boolean} True when line (and column when available) bounds match
 */
export function matchesFunctionLoc(funcLoc: FalconLoc | undefined, rule: FalconSourceScopeEntry): boolean {
  if (!funcLoc || typeof funcLoc.start?.line !== 'number' || typeof funcLoc.end?.line !== 'number') {
    return false
  }
  if (funcLoc.start.line !== rule.locStart || funcLoc.end.line !== rule.locEnd) {
    return false
  }
  if (
    typeof rule.locColumnStart === 'number' &&
    typeof funcLoc.start.column === 'number' &&
    funcLoc.start.column !== rule.locColumnStart
  ) {
    return false
  }
  return !(
    typeof rule.locColumnEnd === 'number' &&
    typeof funcLoc.end.column === 'number' &&
    funcLoc.end.column !== rule.locColumnEnd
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
 * Checks whether a Falcon scoped source rule matches an AST node and context.
 * @param nodeLoc Location of the AST node being checked
 * @param identName Identifier name being checked
 * @param rule Scoped Falcon source rule
 * @param expectedAttr Expected Falcon source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedFalconSource(
  nodeLoc: FalconLoc | undefined,
  identName: string,
  rule: FalconSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: FalconNodeEnclosingContext | undefined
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
 * Checks whether a MemberAccess node reads a whitelisted Falcon request attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver identifier name if it matches <req>.<attr>, else null
 */
export function getFalconRequestAttrReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const receiver = node.object
  const prop = node.property
  if (receiver?.type !== 'Identifier' || typeof receiver.name !== 'string') {
    return null
  }
  const propName = prop?.type === 'Identifier' ? prop.name : undefined
  if (typeof propName !== 'string' || !FALCON_REQUEST_ATTRS.has(propName)) {
    return null
  }
  return receiver.name
}

/**
 * Checks whether a CallExpression invokes a whitelisted Falcon request getter method.
 * Example: req.get_param("q"), req.get_header("X-Cmd"), req.get_media().
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver identifier name or null
 */
export function getFalconRequestMethodCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !FALCON_REQUEST_GETTER_METHODS.has(methodName)) {
    return null
  }
  if (callee.object?.type === 'Identifier' && typeof callee.object.name === 'string') {
    return callee.object.name
  }
  return null
}

/**
 * Checks whether a CallExpression reads from req.stream or req.bounded_stream.
 * Example: req.bounded_stream.read(), req.stream.read(1024).
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver identifier name or null
 */
export function getFalconStreamReadReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !FALCON_STREAM_READ_METHODS.has(methodName)) {
    return null
  }
  const streamAccess = callee.object
  if (streamAccess?.type !== 'MemberAccess') {
    return null
  }
  const streamProp = streamAccess.property?.name
  if (typeof streamProp !== 'string' || !FALCON_STREAM_ATTRS.has(streamProp)) {
    return null
  }
  if (streamAccess.object?.type === 'Identifier' && typeof streamAccess.object.name === 'string') {
    return streamAccess.object.name
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a dict-style getter on a whitelisted Falcon request attribute.
 * Example: req.params.get("k"), req.headers.get("X-Cmd").
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver identifier name or null
 */
export function getFalconRequestDictCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !FALCON_DICT_ACCESS_METHODS.has(methodName)) {
    return null
  }
  return getFalconRequestAttrReceiver(callee.object)
}

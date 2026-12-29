import * as path from 'path'

export const SANIC_CHECKER_ID = 'taint_flow_python_sanic_input'
export const SANIC_TAINT_TAG = 'PYTHON_INPUT'
export const SANIC_REQUEST_SOURCE_ATTR = 'sanic_request'
export const SANIC_PATH_PARAM_SOURCE_ATTR = 'sanic_path_param'
export const SANIC_WEBSOCKET_SOURCE_ATTR = 'sanic_websocket'

export const SANIC_HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options'] as const

export const SANIC_ROUTE_DECORATORS = new Set<string>(['route', ...SANIC_HTTP_METHODS])

export const SANIC_WEBSOCKET_DECORATOR = 'websocket'

export const SANIC_MIDDLEWARE_DECORATOR = 'middleware'

export const SANIC_ON_REQUEST_DECORATOR = 'on_request'

export const SANIC_HTTP_METHOD_SET = new Set<string>(SANIC_HTTP_METHODS)

export const SANIC_REQUEST_ATTRS = new Set<string>([
  'args',
  'raw_args',
  'query_args',
  'query_string',
  'json',
  'form',
  'body',
  'headers',
  'cookies',
  'files',
  'path',
  'url',
  'match_info',
  'token',
])

export const SANIC_WEBSOCKET_RECV_METHODS = new Set<string>(['recv', 'receive'])

export const SANIC_DICT_ACCESS_METHODS = new Set<string>(['get', 'getlist'])

const SANIC_URI_PARAM_REGEX = /<([a-zA-Z_][a-zA-Z0-9_]*)(?::[^>]*)?>/g

/**
 * Extracts typed or untyped path parameter names from a Sanic route URI literal.
 * @param uri Route URI string literal (e.g. "/users/<user_id:int>/items/<item_id>")
 * @returns {Set<string>} Extracted path parameter names
 */
export function extractUriPathParams(uri: string | null | undefined): Set<string> {
  const params = new Set<string>()
  if (typeof uri !== 'string' || uri.length === 0) return params
  SANIC_URI_PARAM_REGEX.lastIndex = 0
  let match = SANIC_URI_PARAM_REGEX.exec(uri)
  while (match !== null) {
    params.add(match[1])
    match = SANIC_URI_PARAM_REGEX.exec(uri)
  }
  return params
}

export interface SanicLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface SanicSourceScopeEntry {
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

export interface SanicNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: SanicLoc
  insideNestedClass: boolean
  shadowedParams: Set<string>
}

/**
 * Checks whether a module or symbol name belongs to the sanic package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is sanic or a submodule of sanic
 */
export function isSanicModuleName(name: string): boolean {
  return name === 'sanic' || name.startsWith('sanic.')
}

/**
 * Checks whether a canonical symbol name refers to Sanic application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical points to sanic.Sanic or sanic.app.Sanic
 */
export function isSanicAppCanonical(canonical: string | null): boolean {
  return canonical === 'sanic.Sanic' || canonical === 'sanic.app.Sanic'
}

/**
 * Checks whether a canonical symbol name refers to Sanic Blueprint class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical points to sanic.Blueprint or sanic.blueprints.Blueprint
 */
export function isSanicBlueprintCanonical(canonical: string | null): boolean {
  return canonical === 'sanic.Blueprint' || canonical === 'sanic.blueprints.Blueprint'
}

/**
 * Checks whether a canonical symbol name refers to Sanic Blueprint.group.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical points to Blueprint.group
 */
export function isSanicBlueprintGroupCanonical(canonical: string | null): boolean {
  return canonical === 'sanic.Blueprint.group' || canonical === 'sanic.blueprints.Blueprint.group'
}

/**
 * Checks whether a canonical symbol name refers to Sanic HTTPMethodView class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical points to HTTPMethodView
 */
export function isSanicHttpMethodViewCanonical(canonical: string | null): boolean {
  return canonical === 'sanic.views.HTTPMethodView' || canonical === 'sanic.HTTPMethodView'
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
export function isWithinSourceBounds(loc: SanicLoc | undefined, rule: SanicSourceScopeEntry): boolean {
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
export function matchesFunctionLoc(funcLoc: SanicLoc | undefined, rule: SanicSourceScopeEntry): boolean {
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
 * Checks whether a Sanic scoped source rule matches an AST node and context.
 * @param nodeLoc Location of the AST node being checked
 * @param identName Identifier name being checked
 * @param rule Scoped Sanic source rule
 * @param expectedAttr Expected Sanic source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedSanicSource(
  nodeLoc: SanicLoc | undefined,
  identName: string,
  rule: SanicSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: SanicNodeEnclosingContext | undefined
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
 * Checks whether a MemberAccess node reads a Sanic request attribute.
 * @param node UAST AST node
 * @returns {string | null} Receiver identifier name if it matches <req>.<attr>, else null
 */
export function getSanicRequestAttrReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const receiver = node.object
  const prop = node.property
  if (receiver?.type !== 'Identifier' || typeof receiver.name !== 'string') {
    return null
  }
  const propName = prop?.type === 'Identifier' ? prop.name : undefined
  if (typeof propName !== 'string' || !SANIC_REQUEST_ATTRS.has(propName)) {
    return null
  }
  return receiver.name
}

/**
 * Checks whether a CallExpression invokes recv/receive on a websocket identifier.
 * @param node UAST CallExpression node
 * @returns {string | null} Websocket receiver identifier name or null
 */
export function getSanicWebsocketRecvReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !SANIC_WEBSOCKET_RECV_METHODS.has(methodName)) {
    return null
  }
  if (callee.object?.type === 'Identifier' && typeof callee.object.name === 'string') {
    return callee.object.name
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a dict-style getter on a Sanic request attribute.
 * Example: request.args.get("x"), request.form.getlist("k").
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver identifier name or null
 */
export function getSanicRequestDictCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess') {
    return null
  }
  const methodName = callee.property?.name
  if (typeof methodName !== 'string' || !SANIC_DICT_ACCESS_METHODS.has(methodName)) {
    return null
  }
  return getSanicRequestAttrReceiver(callee.object)
}

/**
 * Checks whether a Sanic middleware decorator argument targets request phase.
 * Returns true when positional arg 0 or keyword attach_to equals "request".
 * @param decorator CallExpression node for middleware(...)
 * @returns {boolean} True when middleware attaches to request phase
 */
export function isRequestPhaseMiddlewareCall(decorator: any): boolean {
  const args = Array.isArray(decorator?.arguments) ? decorator.arguments : []
  if (args.length === 0) {
    return false
  }
  const firstArg = args[0]
  if (firstArg?.type === 'Literal' && typeof firstArg.value === 'string' && firstArg.value === 'request') {
    return true
  }
  for (const arg of args) {
    if (
      arg?.type === 'VariableDeclaration' &&
      arg.id?.name === 'attach_to' &&
      arg.init?.type === 'Literal' &&
      arg.init.value === 'request'
    ) {
      return true
    }
  }
  return false
}

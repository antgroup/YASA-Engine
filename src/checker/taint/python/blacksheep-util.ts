import * as path from 'path'

export const BLACKSHEEP_CHECKER_ID = 'taint_flow_python_blacksheep_input'
export const BLACKSHEEP_TAINT_TAG = 'PYTHON_INPUT'
export const BLACKSHEEP_REQUEST_SOURCE_ATTR = 'blacksheep_request'
export const BLACKSHEEP_PARAM_SOURCE_ATTR = 'blacksheep_param'
export const BLACKSHEEP_BINDER_SOURCE_ATTR = 'blacksheep_binder'

export const BLACKSHEEP_REQUEST_ATTRS = new Set<string>(['query', 'headers', 'cookies', 'route_values', 'url', 'scope'])

export const BLACKSHEEP_REQUEST_METHODS = new Set<string>([
  'json',
  'form',
  'text',
  'read',
  'files',
  'get_first_header',
  'get_headers',
  'get_cookie',
])

export const BLACKSHEEP_DICT_ACCESS_METHODS = new Set<string>(['get', 'items', 'values', 'keys'])

export const BLACKSHEEP_ROUTE_DECORATOR_METHODS = new Set<string>([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'head',
  'options',
  'route',
])

export const BLACKSHEEP_IMPERATIVE_ADD_METHODS = new Set<string>([
  'add_get',
  'add_post',
  'add_put',
  'add_delete',
  'add_patch',
  'add_head',
  'add_options',
  'add',
])

export const BLACKSHEEP_BINDER_CLASSES = new Set<string>([
  'FromQuery',
  'FromHeader',
  'FromJSON',
  'FromForm',
  'FromCookie',
  'FromBytes',
  'FromText',
])

export const BLACKSHEEP_IGNORED_PARAMS = new Set<string>(['self', 'cls'])

export interface BlackSheepLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface BlackSheepSourceScopeEntry {
  introPoint?: number | string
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

export interface BlackSheepNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: BlackSheepLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
}

const BLACKSHEEP_PREFIX = 'blacksheep.'
const BLACKSHEEP_CONTROLLERS_PREFIX = 'blacksheep.server.controllers.'

const APPLICATION_CANONICALS = new Set<string>(['blacksheep.Application', 'blacksheep.server.application.Application'])

const ROUTER_CANONICALS = new Set<string>(['blacksheep.Router', 'blacksheep.server.routing.Router'])

const CONTROLLER_CANONICALS = new Set<string>(['blacksheep.Controller', `${BLACKSHEEP_CONTROLLERS_PREFIX}Controller`])

const REQUEST_CANONICALS = new Set<string>(['blacksheep.Request', 'blacksheep.messages.Request'])

const DECORATOR_MODULE_PREFIXES = [BLACKSHEEP_PREFIX, 'blacksheep.server.routing.', BLACKSHEEP_CONTROLLERS_PREFIX]

const BINDER_MODULE_PREFIXES = [BLACKSHEEP_PREFIX, 'blacksheep.server.bindings.', BLACKSHEEP_CONTROLLERS_PREFIX]

const BINDER_MODULE_EXACT = new Set<string>([
  'blacksheep',
  'blacksheep.server.bindings',
  'blacksheep.server.controllers',
])

const REQUEST_MODULE_EXACT = new Set<string>(['blacksheep', 'blacksheep.messages'])

const MAX_RECEIVER_CHAIN_DEPTH = 32

/**
 * Checks whether a canonical symbol names a BlackSheep module that exports binder classes.
 * @param canonical Resolved canonical module path
 * @returns {boolean} True when canonical exports binder classes directly
 */
export function isBlackSheepBinderModuleCanonical(canonical: string): boolean {
  return BINDER_MODULE_EXACT.has(canonical)
}

/**
 * Checks whether a canonical symbol names a BlackSheep module that exports Request.
 * @param canonical Resolved canonical module path
 * @returns {boolean} True when canonical exports Request directly
 */
export function isBlackSheepRequestModuleCanonical(canonical: string): boolean {
  return REQUEST_MODULE_EXACT.has(canonical)
}

/**
 * Checks whether a parameter varType carries an explicit Python type annotation.
 * Unannotated parameters in uast4py emit null/undefined or DynamicType with null id.
 * @param varType Parameter varType AST node
 * @returns {boolean} True when an explicit annotation is present
 */
export function hasExplicitTypeAnnotation(varType: any): boolean {
  if (!varType || typeof varType !== 'object') return false
  if (varType.type === 'DynamicType') {
    if (typeof varType.id === 'string' && varType.id.length > 0) return true
    if (varType.id && typeof varType.id === 'object' && typeof varType.id.name === 'string') return true
    return Array.isArray(varType.typeArguments) && varType.typeArguments.length > 0
  }
  return true
}

/**
 * Checks whether a value is a finite integer.
 * @param value Candidate numeric value
 * @returns {boolean} True when value is a finite integer
 */
function isFiniteInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value)
}

/**
 * Validates that a 4-coordinate span uses finite, non-negative, non-inverted bounds.
 * Lines must be >= 1 and columns >= 0 per uast4py conventions.
 * @param startLine Start line number
 * @param startCol Start column number
 * @param endLine End line number
 * @param endCol End column number
 * @returns {boolean} True when all coordinates are valid and end is not before start
 */
export function isValidCoordSpan(startLine: unknown, startCol: unknown, endLine: unknown, endCol: unknown): boolean {
  if (
    !isFiniteInteger(startLine) ||
    !isFiniteInteger(startCol) ||
    !isFiniteInteger(endLine) ||
    !isFiniteInteger(endCol)
  ) {
    return false
  }
  if (startLine < 1 || endLine < 1 || startCol < 0 || endCol < 0) {
    return false
  }
  return endLine > startLine || (endLine === startLine && endCol >= startCol)
}

/**
 * Checks whether a module or symbol name belongs to the blacksheep package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is blacksheep or a submodule of blacksheep
 */
export function isBlackSheepModuleName(name: string): boolean {
  return name === 'blacksheep' || name.startsWith('blacksheep.')
}

/**
 * Checks whether a canonical symbol refers to BlackSheep Application.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for blacksheep.Application or blacksheep.server.application.Application
 */
export function isBlackSheepApplicationCanonical(canonical: string | null): boolean {
  return canonical !== null && APPLICATION_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to BlackSheep Router.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for blacksheep.Router or blacksheep.server.routing.Router
 */
export function isBlackSheepRouterCanonical(canonical: string | null): boolean {
  return canonical !== null && ROUTER_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to BlackSheep Controller.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for blacksheep.Controller or blacksheep.server.controllers.Controller
 */
export function isBlackSheepControllerCanonical(canonical: string | null): boolean {
  return canonical !== null && CONTROLLER_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to BlackSheep Request.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for blacksheep.Request or blacksheep.messages.Request
 */
export function isBlackSheepRequestCanonical(canonical: string | null): boolean {
  return canonical !== null && REQUEST_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol matches a target set under allowed module prefixes.
 * @param canonical Resolved canonical symbol name
 * @param prefixes Allowed dotted module prefixes ending with '.'
 * @param names Allowed final symbol names
 * @returns {boolean} True when canonical matches prefix + name
 */
function matchesCanonicalSymbolSet(canonical: string | null, prefixes: string[], names: Set<string>): boolean {
  if (!canonical) return false
  for (const prefix of prefixes) {
    if (canonical.startsWith(prefix)) {
      const member = canonical.slice(prefix.length)
      if (names.has(member)) return true
    }
  }
  return false
}

/**
 * Checks whether a canonical symbol refers to a BlackSheep route decorator shortcut.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for get/post/put/delete/patch/head/options/route from BlackSheep
 */
export function isBlackSheepRouteDecoratorCanonical(canonical: string | null): boolean {
  return matchesCanonicalSymbolSet(canonical, DECORATOR_MODULE_PREFIXES, BLACKSHEEP_ROUTE_DECORATOR_METHODS)
}

/**
 * Checks whether a canonical symbol refers to a BlackSheep binder class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for FromQuery/FromHeader/FromJSON/FromForm/FromCookie/FromBytes/FromText
 */
export function isBlackSheepBinderCanonical(canonical: string | null): boolean {
  return matchesCanonicalSymbolSet(canonical, BINDER_MODULE_PREFIXES, BLACKSHEEP_BINDER_CLASSES)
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
 * Validates that a location object has valid finite, non-inverted line and column bounds.
 * @param loc AST node location
 * @returns {boolean} True when start/end line and column numbers are all valid
 */
export function hasCompleteLocBounds(loc: BlackSheepLoc | undefined): boolean {
  return isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)
}

/**
 * Validates that a source rule has valid finite, non-inverted line and column bounds.
 * @param rule Source scope entry
 * @returns {boolean} True when rule start/end lines and columns are all valid
 */
function hasCompleteRuleBounds(rule: BlackSheepSourceScopeEntry): boolean {
  return isValidCoordSpan(rule.locStart, rule.locColumnStart, rule.locEnd, rule.locColumnEnd)
}

/**
 * Checks whether a FunctionClosure matches all four exact coordinates recorded on an EntryPoint.
 * Fails closed when any line or column coordinate is missing, non-finite, negative, or inverted.
 * @param fclos Candidate function closure
 * @param entryPoint BlackSheep EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns are valid and match exactly
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as BlackSheepLoc | undefined
  if (!hasCompleteLocBounds(loc)) return false
  if (
    !isValidCoordSpan(
      entryPoint?.funcLocStart,
      entryPoint?.funcColStart,
      entryPoint?.funcLocEnd,
      entryPoint?.funcColEnd
    )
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
 * Fails closed when any line or column number is missing, non-finite, negative, or inverted.
 * @param loc AST node location
 * @param rule Source scope entry containing start/end lines and columns
 * @returns {boolean} True when loc is strictly inside rule bounds
 */
export function isWithinSourceBounds(loc: BlackSheepLoc | undefined, rule: BlackSheepSourceScopeEntry): boolean {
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
 * Fails closed when any line or column metadata is missing or invalid.
 * @param funcLoc Enclosing FunctionDefinition location
 * @param rule Source scope entry
 * @returns {boolean} True when line and column bounds match exactly
 */
export function matchesFunctionLoc(funcLoc: BlackSheepLoc | undefined, rule: BlackSheepSourceScopeEntry): boolean {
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
 * Checks whether a BlackSheep scoped source rule matches an AST node and context.
 * Rejects any reference whose full source path or root identifier is shadowed.
 * @param nodeLoc Location of the AST node being checked
 * @param sourcePath Parameter name or request receiver path
 * @param rule Scoped BlackSheep source rule
 * @param expectedAttr Expected BlackSheep source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedBlackSheepSource(
  nodeLoc: BlackSheepLoc | undefined,
  sourcePath: string,
  rule: BlackSheepSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: BlackSheepNodeEnclosingContext | undefined
): boolean {
  if (rule.attribute !== expectedAttr || rule.path !== sourcePath) {
    return false
  }
  if (typeof nodeLoc?.sourcefile !== 'string' || !nodeLoc.sourcefile) {
    return false
  }
  if (!context || context.insideNestedClass) {
    return false
  }
  const rootName = sourcePath.split('.')[0]
  if (context.shadowedReceivers.has(sourcePath) || context.shadowedReceivers.has(rootName)) {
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
 * Extracts route path parameter names from a BlackSheep route pattern.
 * Supports plain `{item_id}` and typed `{int:item_id}` placeholders.
 * @param pattern Route pattern literal string
 * @returns {string[]} Extracted parameter identifier names
 */
export function extractRouteParamNames(pattern: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  const regex = /\{(?:[a-zA-Z_]\w*:)?([a-zA-Z_]\w*)\}/g
  let match = regex.exec(pattern)
  while (match !== null) {
    const paramName = match[1]
    if (paramName && !seen.has(paramName)) {
      seen.add(paramName)
      names.push(paramName)
    }
    match = regex.exec(pattern)
  }
  return names
}

/**
 * Extracts a single non-computed Identifier property segment from a MemberAccess node.
 * @param node AST node to inspect
 * @returns {string | null} Property identifier name or null
 */
function getStaticMemberPropName(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed || node.property?.type !== 'Identifier') {
    return null
  }
  return typeof node.property.name === 'string' && node.property.name ? node.property.name : null
}

/**
 * Formats a simple Identifier or dotted MemberAccess chain into a dotted receiver path.
 * Returns null if any segment is computed, non-identifier, cyclic, or exceeds depth limit.
 * @param node AST expression node
 * @returns {string | null} Dotted receiver path (e.g. "request", "req") or null
 */
export function getDottedReceiverPath(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  const parts: string[] = []
  const visited = new Set<object>()
  let cur = node
  for (let depth = 0; cur && typeof cur === 'object' && depth <= MAX_RECEIVER_CHAIN_DEPTH; depth++) {
    if (visited.has(cur)) return null
    visited.add(cur)
    if (cur.type === 'Identifier' && typeof cur.name === 'string') {
      parts.unshift(cur.name)
      return parts.join('.')
    }
    const propName = getStaticMemberPropName(cur)
    if (!propName) return null
    parts.unshift(propName)
    cur = cur.object
  }
  return null
}

/**
 * Checks whether a MemberAccess node reads a BlackSheep Request attribute.
 * Example: request.query, req.headers, request.cookies, request.route_values, request.url, request.scope.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getBlackSheepRequestAttrReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string' || !BLACKSHEEP_REQUEST_ATTRS.has(propName)) {
    return null
  }
  return getDottedReceiverPath(node.object)
}

/**
 * Checks whether a MemberAccess node performs subscript access on a BlackSheep Request attribute.
 * Handles uast4py's quirk where string/bytes subscripts have computed=false and property.type === 'Literal'.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getBlackSheepRequestSubscriptReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const isSubscript = node.computed === true || node.property?.type === 'Literal'
  if (!isSubscript) {
    return null
  }
  return getBlackSheepRequestAttrReceiver(node.object)
}

/**
 * Checks whether a MemberAccess node reads `.value` on a BlackSheep binder parameter.
 * @param node UAST AST node
 * @returns {string | null} Binder parameter identifier name if matched, else null
 */
export function getBlackSheepBinderValueReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (propName !== 'value') {
    return null
  }
  return node.object?.type === 'Identifier' && typeof node.object.name === 'string' ? node.object.name : null
}

/**
 * Checks whether a CallExpression invokes a BlackSheep Request read/header/cookie method
 * or a dict getter on a BlackSheep Request attribute.
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getBlackSheepRequestCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) {
    return null
  }
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string') {
    return null
  }
  if (BLACKSHEEP_REQUEST_METHODS.has(methodName)) {
    return getDottedReceiverPath(callee.object)
  }
  if (BLACKSHEEP_DICT_ACCESS_METHODS.has(methodName)) {
    return getBlackSheepRequestAttrReceiver(callee.object)
  }
  return null
}

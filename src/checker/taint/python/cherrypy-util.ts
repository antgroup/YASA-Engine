import * as path from 'path'

export const CHERRYPY_CHECKER_ID = 'taint_flow_python_cherrypy_input'
export const CHERRYPY_TAINT_TAG = 'PYTHON_INPUT'
export const CHERRYPY_PARAM_SOURCE_ATTR = 'cherrypy_param'
export const CHERRYPY_REQUEST_SOURCE_ATTR = 'cherrypy_request'

export const CHERRYPY_DIRECT_REQUEST_ATTRS = new Set<string>([
  'params',
  'headers',
  'cookie',
  'json',
  'body',
  'query_string',
  'path_info',
  'request_line',
])

export const CHERRYPY_DICT_ACCESS_METHODS = new Set<string>(['get', 'items', 'values', 'keys', 'pop'])
export const CHERRYPY_BODY_READ_METHODS = new Set<string>(['read', 'readline', 'readlines'])

export const CHERRYPY_HTTP_VERB_METHODS = new Set<string>(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])

export const CHERRYPY_IGNORED_PARAMS = new Set<string>(['self', 'cls'])

export interface CherryPyLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface CherryPySourceScopeEntry {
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

export interface CherryPyNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: CherryPyLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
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
 * Checks whether a module or symbol name belongs to the cherrypy package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is cherrypy or a submodule of cherrypy
 */
export function isCherryPyModuleName(name: string): boolean {
  return name === 'cherrypy' || name.startsWith('cherrypy.')
}

/**
 * Checks whether a canonical symbol refers to cherrypy.expose.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for cherrypy.expose
 */
export function isCherryPyExposeCanonical(canonical: string | null): boolean {
  return canonical === 'cherrypy.expose'
}

/**
 * Checks whether a canonical symbol refers to cherrypy.request.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for cherrypy.request
 */
export function isCherryPyRequestCanonical(canonical: string | null): boolean {
  return canonical === 'cherrypy.request'
}

/**
 * Checks whether a canonical symbol refers to cherrypy.tree.mount.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for cherrypy.tree.mount
 */
export function isCherryPyTreeMountCanonical(canonical: string | null): boolean {
  return canonical === 'cherrypy.tree.mount'
}

/**
 * Checks whether a canonical symbol refers to cherrypy.quickstart.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for cherrypy.quickstart
 */
export function isCherryPyQuickstartCanonical(canonical: string | null): boolean {
  return canonical === 'cherrypy.quickstart'
}

/**
 * Checks whether a canonical symbol refers to cherrypy.dispatch.MethodDispatcher.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for cherrypy.dispatch.MethodDispatcher
 */
export function isCherryPyMethodDispatcherCanonical(canonical: string | null): boolean {
  return canonical === 'cherrypy.dispatch.MethodDispatcher'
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
export function hasCompleteLocBounds(loc: CherryPyLoc | undefined): boolean {
  return isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)
}

/**
 * Validates that a source rule has valid finite, non-inverted line and column bounds.
 * @param rule Source scope entry
 * @returns {boolean} True when rule start/end lines and columns are all valid
 */
function hasCompleteRuleBounds(rule: CherryPySourceScopeEntry): boolean {
  return isValidCoordSpan(rule.locStart, rule.locColumnStart, rule.locEnd, rule.locColumnEnd)
}

/**
 * Checks whether a FunctionClosure matches all four exact coordinates recorded on an EntryPoint.
 * Fails closed when any line or column coordinate is missing, non-finite, negative, or inverted.
 * @param fclos Candidate function closure
 * @param entryPoint CherryPy EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns are valid and match exactly
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as CherryPyLoc | undefined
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
export function isWithinSourceBounds(loc: CherryPyLoc | undefined, rule: CherryPySourceScopeEntry): boolean {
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
export function matchesFunctionLoc(funcLoc: CherryPyLoc | undefined, rule: CherryPySourceScopeEntry): boolean {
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
 * Checks whether a CherryPy scoped source rule matches an AST node and context.
 * Rejects any reference whose full path or root identifier is shadowed.
 * @param nodeLoc Location of the AST node being checked
 * @param sourcePath Dotted receiver path or parameter name being checked
 * @param rule Scoped CherryPy source rule
 * @param expectedAttr Expected CherryPy source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedCherryPySource(
  nodeLoc: CherryPyLoc | undefined,
  sourcePath: string,
  rule: CherryPySourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: CherryPyNodeEnclosingContext | undefined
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

const MAX_RECEIVER_CHAIN_DEPTH = 32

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
 * @returns {string | null} Dotted receiver path (e.g. "cherrypy.request", "cp.request", "request") or null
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
 * Checks whether a MemberAccess node reads a CherryPy request attribute.
 * Supports direct attributes (request.params, cp.request.headers) and request.remote.ip.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path (e.g. "cherrypy.request", "cp.request", "request") or null
 */
export function getCherryPyRequestAttrReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string') return null
  if (CHERRYPY_DIRECT_REQUEST_ATTRS.has(propName)) {
    return getDottedReceiverPath(node.object)
  }
  if (
    propName === 'ip' &&
    node.object?.type === 'MemberAccess' &&
    !node.object.computed &&
    node.object.property?.type === 'Identifier' &&
    node.object.property.name === 'remote'
  ) {
    return getDottedReceiverPath(node.object.object)
  }
  return null
}

/**
 * Checks whether a MemberAccess node performs subscript access on a CherryPy request attribute.
 * Handles uast4py's quirk where string-key subscripts (request.params['k']) have computed=false
 * and property.type === 'Literal'.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path or null
 */
export function getCherryPyRequestSubscriptReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const isSubscript = node.computed === true || node.property?.type === 'Literal'
  if (!isSubscript) {
    return null
  }
  return getCherryPyRequestAttrReceiver(node.object)
}

/**
 * Checks whether a MemberAccess node reads `.value` from a CherryPy cookie subscript
 * such as `cherrypy.request.cookie['sid'].value`.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path or null
 */
export function getCherryPyCookieValueReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  if (node.property?.type !== 'Identifier' || node.property.name !== 'value') {
    return null
  }
  const target = node.object
  if (target?.type !== 'MemberAccess') return null
  const isSubscript = target.computed === true || target.property?.type === 'Literal'
  if (!isSubscript) return null
  const attrNode = target.object
  if (
    attrNode?.type !== 'MemberAccess' ||
    attrNode.computed ||
    attrNode.property?.type !== 'Identifier' ||
    attrNode.property.name !== 'cookie'
  ) {
    return null
  }
  return getDottedReceiverPath(attrNode.object)
}

/**
 * Checks whether a CallExpression invokes a dict getter on a CherryPy request attribute
 * or a body read method on `request.body` (e.g. `request.params.get('q')`, `request.body.read()`).
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver path or null
 */
export function getCherryPyRequestCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) {
    return null
  }
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string') return null
  const obj = callee.object
  if (CHERRYPY_DICT_ACCESS_METHODS.has(methodName)) {
    return getCherryPyRequestAttrReceiver(obj)
  }
  if (
    CHERRYPY_BODY_READ_METHODS.has(methodName) &&
    obj?.type === 'MemberAccess' &&
    !obj.computed &&
    obj.property?.type === 'Identifier' &&
    obj.property.name === 'body'
  ) {
    return getDottedReceiverPath(obj.object)
  }
  return null
}

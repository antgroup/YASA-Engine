import * as path from 'path'

export const PYRAMID_CHECKER_ID = 'taint_flow_python_pyramid_input'
export const PYRAMID_TAINT_TAG = 'PYTHON_INPUT'
export const PYRAMID_REQUEST_SOURCE_ATTR = 'pyramid_request'

export const PYRAMID_REQUEST_ATTRS = new Set<string>([
  'params',
  'GET',
  'POST',
  'json_body',
  'json',
  'matchdict',
  'headers',
  'cookies',
  'body',
  'text',
  'url',
  'path',
  'path_info',
  'query_string',
  'subpath',
  'environ',
])

export const PYRAMID_DICT_ACCESS_METHODS = new Set<string>(['get', 'getall', 'getone', 'dict_of_lists', 'mixed'])

export interface PyramidLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface PyramidSourceScopeEntry {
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

export interface PyramidNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: PyramidLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
}

/**
 * Checks whether a module or symbol name belongs to the pyramid package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is pyramid or a submodule of pyramid
 */
export function isPyramidModuleName(name: string): boolean {
  return name === 'pyramid' || name.startsWith('pyramid.')
}

/**
 * Checks whether a canonical symbol refers to pyramid.view.view_config.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for pyramid.view.view_config
 */
export function isPyramidViewConfigCanonical(canonical: string | null): boolean {
  return canonical === 'pyramid.view.view_config'
}

/**
 * Checks whether a canonical symbol refers to pyramid.view.view_defaults.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for pyramid.view.view_defaults
 */
export function isPyramidViewDefaultsCanonical(canonical: string | null): boolean {
  return canonical === 'pyramid.view.view_defaults'
}

/**
 * Checks whether a canonical symbol refers to pyramid.config.Configurator.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for pyramid.config.Configurator
 */
export function isPyramidConfiguratorCanonical(canonical: string | null): boolean {
  return canonical === 'pyramid.config.Configurator'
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
function hasCompleteLocBounds(loc: PyramidLoc | undefined): boolean {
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
function hasCompleteRuleBounds(rule: PyramidSourceScopeEntry): boolean {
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
 * @param entryPoint Pyramid EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns all match
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as PyramidLoc | undefined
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
export function isWithinSourceBounds(loc: PyramidLoc | undefined, rule: PyramidSourceScopeEntry): boolean {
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
export function matchesFunctionLoc(funcLoc: PyramidLoc | undefined, rule: PyramidSourceScopeEntry): boolean {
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
 * Checks whether a Pyramid scoped source rule matches an AST node and context.
 * Rejects any reference whose full receiver path or root identifier is shadowed.
 * @param nodeLoc Location of the AST node being checked
 * @param receiverPath Dotted receiver path being checked (e.g. "request", "self.request")
 * @param rule Scoped Pyramid source rule
 * @param expectedAttr Expected Pyramid source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function, and shadowing checks pass
 */
export function matchesScopedPyramidSource(
  nodeLoc: PyramidLoc | undefined,
  receiverPath: string,
  rule: PyramidSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: PyramidNodeEnclosingContext | undefined
): boolean {
  if (rule.attribute !== expectedAttr || rule.path !== receiverPath) {
    return false
  }
  if (typeof nodeLoc?.sourcefile !== 'string' || !nodeLoc.sourcefile) {
    return false
  }
  if (!context || context.insideNestedClass) {
    return false
  }
  const rootName = receiverPath.split('.')[0]
  if (context.shadowedReceivers.has(receiverPath) || context.shadowedReceivers.has(rootName)) {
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
 * @returns {string | null} Dotted receiver path (e.g. "request", "self.request") or null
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
 * Checks whether a MemberAccess node reads a Pyramid request attribute.
 * Supports both direct parameters (request.params) and class attributes (self.request.GET).
 * @param node UAST AST node
 * @returns {string | null} Receiver path if it matches <req>.<attr>, else null
 */
export function getPyramidRequestAttrReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string' || !PYRAMID_REQUEST_ATTRS.has(propName)) {
    return null
  }
  return getDottedReceiverPath(node.object)
}

/**
 * Checks whether a MemberAccess node performs subscript access on a Pyramid request attribute.
 * Handles uast4py's quirk where string-key subscripts (req.POST['x']) have computed=false
 * and property.type === 'Literal'.
 * @param node UAST AST node
 * @returns {string | null} Receiver path if it matches <req>.<attr>[...], else null
 */
export function getPyramidRequestSubscriptReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') {
    return null
  }
  const isSubscript = node.computed === true || node.property?.type === 'Literal'
  if (!isSubscript) {
    return null
  }
  return getPyramidRequestAttrReceiver(node.object)
}

/**
 * Checks whether a CallExpression invokes a WebOb MultiDict/dict getter on a Pyramid request attribute.
 * Example: request.params.get("q"), self.request.GET.getall("a"), request.headers.get("X-Id").
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver path or null
 */
export function getPyramidDictCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') {
    return null
  }
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) {
    return null
  }
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string' || !PYRAMID_DICT_ACCESS_METHODS.has(methodName)) {
    return null
  }
  return getPyramidRequestAttrReceiver(callee.object)
}

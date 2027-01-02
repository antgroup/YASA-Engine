import * as path from 'path'

export const ROBYN_CHECKER_ID = 'taint_flow_python_robyn_input'
export const ROBYN_TAINT_TAG = 'PYTHON_INPUT'
export const ROBYN_REQUEST_SOURCE_ATTR = 'robyn_request'
export const ROBYN_PARAM_SOURCE_ATTR = 'robyn_param'
export const ROBYN_DI_SOURCE_ATTR = 'robyn_di'
export const ROBYN_WS_SOURCE_ATTR = 'robyn_ws'
export const ROBYN_WS_LEGACY_SOURCE_ATTR = 'robyn_ws_legacy'
export const ROBYN_WS_MSG_SOURCE_ATTR = 'robyn_ws_msg'

export const ROBYN_REQUEST_ATTRS = new Set<string>([
  'query_params',
  'path_params',
  'headers',
  'body',
  'form_data',
  'files',
  'url',
  'ip_addr',
  'identity',
])

export const ROBYN_REQUEST_METHODS = new Set<string>(['json'])

export const ROBYN_WS_ATTRS = new Set<string>(['query_params', 'headers', 'path_params', 'cookies'])

export const ROBYN_WS_LEGACY_ATTRS = new Set<string>(['query_params'])

export const ROBYN_WS_METHODS = new Set<string>(['receive_text', 'receive_json', 'receive_bytes', 'receive'])

export const ROBYN_DICT_ACCESS_METHODS = new Set<string>([
  'get',
  'get_all',
  'to_dict',
  'items',
  'values',
  'keys',
  'first',
])

export const ROBYN_ROUTE_DECORATOR_METHODS = new Set<string>([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'head',
  'options',
  'connect',
  'trace',
])

export const ROBYN_ADD_ROUTE_STR_METHODS = new Set<string>(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])

export const ROBYN_HTTP_METHOD_ENUM_MEMBERS = new Set<string>([
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
  'CONNECT',
  'TRACE',
])

export const ROBYN_MIDDLEWARE_DECORATOR_METHODS = new Set<string>(['before_request', 'after_request'])

export const ROBYN_WS_EVENTS = new Set<string>(['message', 'connect', 'close'])

export const ROBYN_DI_CLASSES = new Set<string>(['QueryParams', 'PathParams', 'Headers', 'FormData', 'Files', 'Body'])

export const ROBYN_RESERVED_REQUEST_PARAM_NAMES = new Set<string>(['r', 'req', 'request'])

export const ROBYN_RESERVED_DI_PARAM_NAMES = new Set<string>([
  'query_params',
  'path_params',
  'headers',
  'form_data',
  'files',
  'body',
  'url',
  'ip_addr',
  'identity',
  'method',
])

export const ROBYN_IGNORED_PARAMS = new Set<string>(['self', 'cls'])

export const ROBYN_INTERNAL_DEP_PARAMS = new Set<string>(['global_dependencies', 'router_dependencies'])

export const ROBYN_MIDDLEWARE_RESPONSE_NAMES = new Set<string>(['response', 'res', 'resp'])

export const ROBYN_NON_REQUEST_PARAM_NAMES = new Set<string>([
  'ws',
  'websocket',
  'global_dependencies',
  'router_dependencies',
])

const STANDALONE_SCALAR_TYPE_NAMES = new Set<string>([
  'str',
  'bytes',
  'int',
  'float',
  'bool',
  'Any',
  'typing.Any',
  'Optional',
  'typing.Optional',
  'Union',
  'typing.Union',
])

export interface RobynLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface RobynSourceScopeEntry {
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

export interface RobynNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: RobynLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
  localAndParamNames?: Set<string>
  parentContext?: RobynNodeEnclosingContext
}

const APP_CANONICALS = new Set<string>(['robyn.Robyn', 'robyn.robyn.Robyn', 'robyn.app.Robyn'])

const SUBROUTER_CANONICALS = new Set<string>(['robyn.SubRouter', 'robyn.robyn.SubRouter', 'robyn.router.SubRouter'])

const WEBSOCKET_CANONICALS = new Set<string>(['robyn.WebSocket', 'robyn.ws.WebSocket', 'robyn.robyn.WebSocket'])

const REQUEST_CANONICALS = new Set<string>(['robyn.Request', 'robyn.robyn.Request', 'robyn.types.Request'])

const HTTP_METHOD_CANONICALS = new Set<string>(['robyn.HttpMethod', 'robyn.robyn.HttpMethod', 'robyn.types.HttpMethod'])

const DI_MODULE_PREFIXES = ['robyn.', 'robyn.robyn.', 'robyn.types.']

const MAX_RECEIVER_CHAIN_DEPTH = 32
const MAX_LEXICAL_CHAIN_DEPTH = 32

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
 * Checks whether a module or symbol name belongs to the robyn package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is robyn or a submodule of robyn
 */
export function isRobynModuleName(name: string): boolean {
  return name === 'robyn' || name.startsWith('robyn.')
}

/**
 * Checks whether a canonical symbol refers to the Robyn application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for robyn.Robyn or equivalent submodule paths
 */
export function isRobynAppCanonical(canonical: string | null): boolean {
  return canonical !== null && APP_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to Robyn SubRouter.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for robyn.SubRouter or equivalent submodule paths
 */
export function isRobynSubRouterCanonical(canonical: string | null): boolean {
  return canonical !== null && SUBROUTER_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to Robyn WebSocket.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for robyn.WebSocket or equivalent submodule paths
 */
export function isRobynWebSocketCanonical(canonical: string | null): boolean {
  return canonical !== null && WEBSOCKET_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to Robyn Request.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for robyn.Request or equivalent submodule paths
 */
export function isRobynRequestCanonical(canonical: string | null): boolean {
  return canonical !== null && REQUEST_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to Robyn HttpMethod enum.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for robyn.HttpMethod or equivalent submodule paths
 */
export function isRobynHttpMethodCanonical(canonical: string | null): boolean {
  return canonical !== null && HTTP_METHOD_CANONICALS.has(canonical)
}

/**
 * Checks whether a canonical symbol refers to a Robyn dependency-injected request type.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for QueryParams, PathParams, Headers, FormData, Files, or Body
 */
export function isRobynDiCanonical(canonical: string | null): boolean {
  if (!canonical) return false
  for (const prefix of DI_MODULE_PREFIXES) {
    if (canonical.startsWith(prefix)) {
      const member = canonical.slice(prefix.length)
      if (ROBYN_DI_CLASSES.has(member)) return true
    }
  }
  return false
}

/**
 * Checks whether a string literal route_type in `add_route` is a valid uppercase HTTP verb.
 * Rejects lowercase verbs, CONNECT, TRACE, and unknown strings per Robyn runtime validation.
 * @param value Raw string literal value
 * @returns {boolean} True when value is in GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS
 */
export function isValidAddRouteStringMethod(value: string): boolean {
  return ROBYN_ADD_ROUTE_STR_METHODS.has(value)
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
export function hasCompleteLocBounds(loc: RobynLoc | undefined): boolean {
  return isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)
}

/**
 * Validates that a source rule has valid finite, non-inverted line and column bounds.
 * @param rule Source scope entry
 * @returns {boolean} True when rule start/end lines and columns are all valid
 */
function hasCompleteRuleBounds(rule: RobynSourceScopeEntry): boolean {
  return isValidCoordSpan(rule.locStart, rule.locColumnStart, rule.locEnd, rule.locColumnEnd)
}

/**
 * Checks whether a FunctionClosure matches all four exact coordinates recorded on an EntryPoint.
 * Fails closed when any line or column coordinate is missing, non-finite, negative, or inverted.
 * @param fclos Candidate function closure
 * @param entryPoint Robyn EntryPoint metadata
 * @returns {boolean} True when start/end lines and columns are valid and match exactly
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc as RobynLoc | undefined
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
export function isWithinSourceBounds(loc: RobynLoc | undefined, rule: RobynSourceScopeEntry): boolean {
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
export function matchesFunctionLoc(funcLoc: RobynLoc | undefined, rule: RobynSourceScopeEntry): boolean {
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
 * Walks the lexical enclosing function chain to check whether a scoped rule matches
 * the current function or an unshadowed outer handler closure.
 * @param context Innermost enclosing function context
 * @param rule Scoped Robyn source rule
 * @param sourcePath Full source path or identifier
 * @param rootName Root identifier segment of sourcePath
 * @returns {boolean} True when an unshadowed enclosing frame matches the rule
 */
function matchesLexicalFunctionChain(
  context: RobynNodeEnclosingContext,
  rule: RobynSourceScopeEntry,
  sourcePath: string,
  rootName: string
): boolean {
  let cur: RobynNodeEnclosingContext | undefined = context
  for (let depth = 0; cur && depth <= MAX_LEXICAL_CHAIN_DEPTH; depth++) {
    if (cur.shadowedReceivers.has(sourcePath) || cur.shadowedReceivers.has(rootName)) {
      return false
    }
    if (cur.enclosingFuncName === rule.scopeFunc && matchesFunctionLoc(cur.enclosingFuncLoc, rule)) {
      return true
    }
    if (cur.localAndParamNames && (cur.localAndParamNames.has(sourcePath) || cur.localAndParamNames.has(rootName))) {
      return false
    }
    cur = cur.parentContext
  }
  return false
}

/**
 * Checks whether a Robyn scoped source rule matches an AST node and lexical context chain.
 * Allows nested closures to read unshadowed outer handler sources while blocking local/param shadowing.
 * @param nodeLoc Location of the AST node being checked
 * @param sourcePath Parameter name or receiver path
 * @param rule Scoped Robyn source rule
 * @param expectedAttr Expected Robyn source attribute tag
 * @param baseDir Project root directory for resolving relative rule paths
 * @param context Pre-indexed enclosing function context for the AST node
 * @returns {boolean} True when file, bounds, enclosing function chain, and shadowing checks pass
 */
export function matchesScopedRobynSource(
  nodeLoc: RobynLoc | undefined,
  sourcePath: string,
  rule: RobynSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: RobynNodeEnclosingContext | undefined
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
  if (resolveRuleFilePath(rule.scopeFile, baseDir) !== normalizeSourcePath(nodeLoc.sourcefile)) {
    return false
  }
  if (!isWithinSourceBounds(nodeLoc, rule)) {
    return false
  }
  const rootName = sourcePath.split('.')[0]
  return matchesLexicalFunctionChain(context, rule, sourcePath, rootName)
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
 * Extracts route path parameter names from a Robyn route pattern using official `:param` syntax.
 * @param pattern Route pattern literal string
 * @returns {string[]} Deduplicated extracted parameter identifier names
 */
export function extractRouteParamNames(pattern: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  const colonRegex = /(?:^|\/):([a-zA-Z_\u0080-\uffff][\w\u0080-\uffff]*)/g
  let colonMatch = colonRegex.exec(pattern)
  while (colonMatch !== null) {
    const candidate = colonMatch[1]
    if (candidate && !seen.has(candidate)) {
      seen.add(candidate)
      names.push(candidate)
    }
    colonMatch = colonRegex.exec(pattern)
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
 * Checks whether a parameter varType is absent or names a scalar/optional/union query/path type.
 * Handles uast4py PrimitiveType nodes (for str, int, float, bool, bytes) and rejects custom classes.
 * @param varType Parameter varType AST node
 * @returns {boolean} True when parameter can be injected as a standalone query/path value
 */
export function isStandaloneParamType(varType: any): boolean {
  if (!hasExplicitTypeAnnotation(varType)) return true
  if (varType?.type === 'PrimitiveType') return true
  if (typeof varType?.id === 'string') {
    return STANDALONE_SCALAR_TYPE_NAMES.has(varType.id)
  }
  if (varType?.id?.type === 'Identifier' && typeof varType.id.name === 'string') {
    return STANDALONE_SCALAR_TYPE_NAMES.has(varType.id.name)
  }
  if (varType?.type === 'MemberAccess' && !varType.computed) {
    const dotted = getDottedReceiverPath(varType)
    return dotted !== null && STANDALONE_SCALAR_TYPE_NAMES.has(dotted)
  }
  return false
}

/**
 * Checks whether a MemberAccess node reads an attribute from an allowed set on a dotted receiver.
 * @param node UAST AST node
 * @param attrSet Allowed attribute names
 * @returns {string | null} Receiver path if matched, else null
 */
function getAttrReceiver(node: any, attrSet: Set<string>): string | null {
  if (node?.type !== 'MemberAccess' || node.computed) {
    return null
  }
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string' || !attrSet.has(propName)) {
    return null
  }
  return getDottedReceiverPath(node.object)
}

/**
 * Checks whether a MemberAccess node reads a Robyn Request attribute.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getRobynRequestAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, ROBYN_REQUEST_ATTRS)
}

/**
 * Checks whether a MemberAccess node reads a modern Robyn WebSocket attribute.
 * @param node UAST AST node
 * @returns {string | null} WebSocket receiver path if matched, else null
 */
export function getRobynWsAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, ROBYN_WS_ATTRS)
}

/**
 * Checks whether a MemberAccess node reads a legacy v0.65.0 WebSocketConnector attribute (`query_params`).
 * @param node UAST AST node
 * @returns {string | null} WebSocketConnector receiver path if matched, else null
 */
export function getRobynWsLegacyAttrReceiver(node: any): string | null {
  return getAttrReceiver(node, ROBYN_WS_LEGACY_ATTRS)
}

/**
 * Checks whether a MemberAccess node performs subscript access.
 * Handles uast4py's quirk where string/bytes subscripts have computed=false and property.type === 'Literal'.
 * @param node UAST AST node
 * @returns {boolean} True when node represents subscript access
 */
function isSubscriptMemberAccess(node: any): boolean {
  if (node?.type !== 'MemberAccess') return false
  return node.computed === true || node.property?.type === 'Literal'
}

/**
 * Checks whether a MemberAccess node performs subscript access on a Robyn Request attribute.
 * @param node UAST AST node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getRobynRequestSubscriptReceiver(node: any): string | null {
  if (!isSubscriptMemberAccess(node)) return null
  return getRobynRequestAttrReceiver(node.object)
}

/**
 * Checks whether a MemberAccess node performs subscript access on a modern Robyn WebSocket attribute.
 * @param node UAST AST node
 * @returns {string | null} WebSocket receiver path if matched, else null
 */
export function getRobynWsSubscriptReceiver(node: any): string | null {
  if (!isSubscriptMemberAccess(node)) return null
  return getRobynWsAttrReceiver(node.object)
}

/**
 * Checks whether a MemberAccess node performs subscript access on a legacy WebSocketConnector attribute.
 * @param node UAST AST node
 * @returns {string | null} WebSocketConnector receiver path if matched, else null
 */
export function getRobynWsLegacySubscriptReceiver(node: any): string | null {
  if (!isSubscriptMemberAccess(node)) return null
  return getRobynWsLegacyAttrReceiver(node.object)
}

/**
 * Checks whether a MemberAccess node reads an attribute or subscript on a DI-injected parameter.
 * @param node UAST AST node
 * @returns {string | null} Parameter identifier name if matched, else null
 */
export function getRobynDiMemberReceiver(node: any): string | null {
  if (node?.type !== 'MemberAccess') return null
  return getDottedReceiverPath(node.object)
}

/**
 * Checks whether a CallExpression invokes a Robyn Request method (e.g. json())
 * or a dict getter on a Robyn Request attribute (e.g. request.query_params.get("cmd")).
 * @param node UAST CallExpression node
 * @returns {string | null} Request receiver path if matched, else null
 */
export function getRobynRequestCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') return null
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) return null
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string') return null
  if (ROBYN_REQUEST_METHODS.has(methodName)) {
    return getDottedReceiverPath(callee.object)
  }
  if (ROBYN_DICT_ACCESS_METHODS.has(methodName)) {
    return getRobynRequestAttrReceiver(callee.object)
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a modern Robyn WebSocket receive method
 * or a dict getter on a modern WebSocket attribute.
 * @param node UAST CallExpression node
 * @returns {string | null} WebSocket receiver path if matched, else null
 */
export function getRobynWsCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') return null
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) return null
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string') return null
  if (ROBYN_WS_METHODS.has(methodName)) {
    return getDottedReceiverPath(callee.object)
  }
  if (ROBYN_DICT_ACCESS_METHODS.has(methodName)) {
    return getRobynWsAttrReceiver(callee.object)
  }
  return null
}

/**
 * Checks whether a CallExpression invokes a dict getter on a legacy WebSocketConnector `query_params`.
 * Legacy v0.65.0 WebSocketConnector does not provide `receive_text()`.
 * @param node UAST CallExpression node
 * @returns {string | null} WebSocketConnector receiver path if matched, else null
 */
export function getRobynWsLegacyCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') return null
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) return null
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string' || !ROBYN_DICT_ACCESS_METHODS.has(methodName)) return null
  return getRobynWsLegacyAttrReceiver(callee.object)
}

/**
 * Checks whether a CallExpression invokes a dict access method directly on a DI parameter.
 * @param node UAST CallExpression node
 * @returns {string | null} DI parameter receiver path if matched, else null
 */
export function getRobynDiCallReceiver(node: any): string | null {
  if (node?.type !== 'CallExpression') return null
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) return null
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string' || !ROBYN_DICT_ACCESS_METHODS.has(methodName)) return null
  return getDottedReceiverPath(callee.object)
}

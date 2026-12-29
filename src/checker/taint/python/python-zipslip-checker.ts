type ResultManagerLike = Record<string, unknown>
type TaintFindingLike = Record<string, unknown>

const CheckerBase = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_python_zipslip'
const DEFAULT_DESCRIPTION =
  'Archive extraction path traversal (CWE-22 Zip-Slip / Tar-Slip): untrusted archive member paths can escape the target directory.'

const ZIPFILE_CONSTRUCTOR = 'zipfile.ZipFile'
const TARFILE_OPEN = 'tarfile.open'
const TARFILE_CLASS = 'tarfile.TarFile'
const TARFILE_CLASS_OPEN = 'tarfile.TarFile.open'
const SHUTIL_UNPACK_ARCHIVE = 'shutil.unpack_archive'
const SHUTIL_COPYFILEOBJ = 'shutil.copyfileobj'

const SAFE_TARFILE_FILTERS = new Set(['data', 'tar'])
const SAFE_TARFILE_FILTER_FUNCS = new Set(['data_filter', 'tar_filter'])
const ARCHIVE_EXTRACT_METHODS = new Set(['extractall', 'extract'])
const PATH_WRITE_METHODS = new Set(['write_bytes', 'write_text'])
const PATHLIB_CLASSES = new Set(['Path', 'PurePath', 'PosixPath', 'WindowsPath', 'PurePosixPath', 'PureWindowsPath'])
const PATH_MODULE_NAMES = new Set(['os.path', 'posixpath', 'ntpath'])
const EXIT_STATEMENT_TYPES = new Set(['ThrowStatement', 'ReturnStatement', 'ContinueStatement', 'BreakStatement'])
const WRITE_MODE_REGEX = /[wax+]/
const MEMBER_NAME_PROPS = new Set(['filename', 'name'])

type ArchiveKind = 'zipfile' | 'tarfile'
type GuardPolarity = 'true' | 'false'

interface AstNode {
  type?: string
  name?: string
  value?: unknown
  literalType?: string
  operator?: string
  object?: AstNode
  property?: AstNode
  callee?: AstNode
  arguments?: AstNode[]
  id?: AstNode
  init?: AstNode
  left?: AstNode
  right?: AstNode
  argument?: AstNode
  expression?: AstNode
  expressions?: AstNode[]
  body?: AstNode | AstNode[]
  test?: AstNode
  consequent?: AstNode
  alternate?: AstNode
  from?: AstNode
  imported?: AstNode
  properties?: Array<{ key?: AstNode; value?: AstNode }>
  elements?: AstNode[]
  parameters?: AstNode[]
  varType?: AstNode
  loc?: {
    sourcefile?: string
    start?: { line?: number; column?: number }
    end?: { line?: number; column?: number }
  }
  _meta?: {
    nodehash?: string
  }
  [key: string]: unknown
}

interface ImportContext {
  modules: Map<string, string>
  symbols: Map<string, string>
  wildcards: Set<string>
}

interface ArchiveOrigin {
  kind: ArchiveKind
  node?: AstNode
}

interface MemberLoopInfo {
  archiveKind: ArchiveKind
  memberVar: string
  isObjectMember: boolean
  loopNode: AstNode
}

interface FunctionContext {
  imports: ImportContext
  archives: Map<string, ArchiveOrigin>
  resolvedVars: Set<string>
  funcName: string
  sourceFile: string
}

interface LoopState {
  loop: MemberLoopInfo
  taintedVars: Set<string>
  guardedVars: Set<string>
  reportedHandles: Set<string>
}

interface PathTarget {
  name: string
  resolved: boolean
}

interface ZipSlipFindingSpec {
  ruleId: string
  sinkNode: AstNode
  sourceNode?: AstNode
  description: string
  funcName: string
  sourceFile: string
}

/**
 * Create a fresh copy of an ImportContext for nested scopes.
 * @param parent - Optional parent import context to inherit from.
 * @returns {ImportContext} Newly allocated import context.
 */
function cloneImportContext(parent?: ImportContext): ImportContext {
  return {
    modules: new Map(parent?.modules),
    symbols: new Map(parent?.symbols),
    wildcards: new Set(parent?.wildcards),
  }
}

/**
 * Remove any module or symbol import binding shadowed by a parameter or reassignment.
 * @param name - Local identifier name shadowing an import.
 * @param imports - Import context to update.
 * @returns {void}
 */
function shadowImportBinding(name: string, imports: ImportContext): void {
  imports.modules.delete(name)
  imports.symbols.delete(name)
}

/**
 * Convert an AST node's body into an array of statement nodes.
 * @param body - AST body property (single node or array).
 * @returns {AstNode[]} Normalized statement array.
 */
function getStatements(body: AstNode | AstNode[] | undefined): AstNode[] {
  if (!body) return []
  if (Array.isArray(body)) return body
  if (body.type === 'ScopedStatement' && Array.isArray(body.body)) {
    return body.body
  }
  if (body.type === 'Sequence' && Array.isArray(body.expressions)) {
    return body.expressions
  }
  return [body]
}

/**
 * Extract dotted identifier path from an Identifier / MemberAccess chain.
 * @param node - AST expression node.
 * @returns {string | null} Dotted name or null if dynamic/unsupported.
 */
function getDottedName(node: AstNode | undefined): string | null {
  if (!node) return null
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return node.name
  }
  if (node.type === 'MemberAccess' && node.property?.type === 'Identifier' && typeof node.property.name === 'string') {
    const base = getDottedName(node.object)
    return base ? `${base}.${node.property.name}` : null
  }
  return null
}

/**
 * Resolve a dotted expression against imported module and symbol aliases.
 * @param dotted - Raw dotted name from source code.
 * @param imports - Import context for the current scope.
 * @returns {string | null} Canonical qualified name, or null if not imported.
 */
function resolveImportedName(dotted: string, imports: ImportContext): string | null {
  if (imports.symbols.has(dotted)) {
    return imports.symbols.get(dotted) ?? null
  }
  const parts = dotted.split('.')
  for (let i = parts.length; i >= 1; i--) {
    const prefix = parts.slice(0, i).join('.')
    const rest = parts.slice(i).join('.')
    const mappedSym = imports.symbols.get(prefix)
    if (mappedSym) {
      return rest ? `${mappedSym}.${rest}` : mappedSym
    }
    const mappedMod = imports.modules.get(prefix)
    if (mappedMod) {
      return rest ? `${mappedMod}.${rest}` : mappedMod
    }
  }
  return null
}

/**
 * Read the target name from an ImportExpression.imported node.
 * @param imported - Imported AST node.
 * @returns {string | null} Module or symbol name if statically known.
 */
function getImportedTargetName(imported: AstNode | undefined): string | null {
  if (!imported) return null
  if (imported.type === 'Literal' && typeof imported.value === 'string') {
    return imported.value
  }
  if (imported.type === 'Identifier' && typeof imported.name === 'string') {
    return imported.name
  }
  return null
}

/**
 * Register a single ImportExpression declaration into an ImportContext.
 * @param decl - VariableDeclaration wrapping an ImportExpression.
 * @param imports - Import context to mutate.
 * @returns {void}
 */
function recordImportDeclaration(decl: AstNode, imports: ImportContext): void {
  const { init } = decl
  if (!init || init.type !== 'ImportExpression') return
  const localName = decl.id?.type === 'Identifier' && typeof decl.id.name === 'string' ? decl.id.name : undefined
  const fromName = init.from && typeof init.from.value === 'string' ? init.from.value : undefined
  const importedName = getImportedTargetName(init.imported)
  if (!fromName) {
    if (localName && importedName) {
      imports.modules.set(localName, importedName)
    }
    return
  }
  if (importedName === '*') {
    imports.wildcards.add(fromName)
    return
  }
  if (localName && importedName) {
    imports.symbols.set(localName, `${fromName}.${importedName}`)
  }
}

/**
 * Collect import declarations directly inside a statement list.
 * @param statements - Statements to scan for imports.
 * @param imports - Target import context.
 * @returns {void}
 */
function collectImportsFromStatements(statements: AstNode[], imports: ImportContext): void {
  for (const stmt of statements) {
    if (stmt.type === 'VariableDeclaration') {
      recordImportDeclaration(stmt, imports)
    } else if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
      collectImportsFromStatements(stmt.expressions, imports)
    }
  }
}

/**
 * Extract positional arguments and keyword arguments from a CallExpression.
 * @param args - Raw AST argument nodes.
 * @returns {{ positional: AstNode[]; keywords: Map<string, AstNode> }} Parsed call arguments.
 */
function parseCallArgs(args: AstNode[] | undefined): { positional: AstNode[]; keywords: Map<string, AstNode> } {
  const positional: AstNode[] = []
  const keywords = new Map<string, AstNode>()
  if (!Array.isArray(args)) return { positional, keywords }
  for (const arg of args) {
    if (
      arg?.type === 'VariableDeclaration' &&
      arg.id?.type === 'Identifier' &&
      typeof arg.id.name === 'string' &&
      arg.init
    ) {
      keywords.set(arg.id.name, arg.init)
    } else {
      positional.push(arg)
    }
  }
  return { positional, keywords }
}

/**
 * Check whether an AST node is a string literal and return its value.
 * @param node - AST node to inspect.
 * @returns {string | null} String value or null.
 */
function getStringLiteral(node: AstNode | undefined): string | null {
  if (!node || node.type !== 'Literal') return null
  return typeof node.value === 'string' ? node.value : null
}

/**
 * Resolve unqualified constructor names when wildcard imports are present.
 * @param dotted - Unqualified or dotted name.
 * @param imports - Current import context.
 * @returns {string | null} Qualified name if matched by wildcard import.
 */
function matchWildcardSymbol(dotted: string, imports: ImportContext): string | null {
  if (dotted.includes('.')) return null
  if (dotted === 'ZipFile' && imports.wildcards.has('zipfile')) {
    return ZIPFILE_CONSTRUCTOR
  }
  if ((dotted === 'open' || dotted === 'TarFile') && imports.wildcards.has('tarfile')) {
    return `tarfile.${dotted}`
  }
  if (dotted === 'unpack_archive' && imports.wildcards.has('shutil')) {
    return SHUTIL_UNPACK_ARCHIVE
  }
  return null
}

/**
 * Check whether a canonical qualified name represents an archive constructor.
 * @param resolved - Resolved canonical symbol name.
 * @returns {ArchiveKind | null} Archive kind or null.
 */
function getArchiveKindForConstructor(resolved: string | null): ArchiveKind | null {
  if (resolved === ZIPFILE_CONSTRUCTOR) return 'zipfile'
  if (resolved === TARFILE_OPEN || resolved === TARFILE_CLASS || resolved === TARFILE_CLASS_OPEN) {
    return 'tarfile'
  }
  return null
}

/**
 * Infer archive kind from a parameter type annotation if available.
 * @param param - Parameter AST node.
 * @param imports - Current import context.
 * @returns {ArchiveKind | null} Archive kind or null.
 */
function getArchiveKindFromTypeAnnotation(param: AstNode, imports: ImportContext): ArchiveKind | null {
  const dotted = getDottedName(param.varType)
  if (!dotted) return null
  const resolved = resolveImportedName(dotted, imports)
  if (resolved === ZIPFILE_CONSTRUCTOR) return 'zipfile'
  if (resolved === TARFILE_CLASS) return 'tarfile'
  return null
}

/**
 * Determine if an expression denotes a zipfile or tarfile archive handle.
 * @param expr - AST expression node.
 * @param ctx - Current function analysis context.
 * @returns {ArchiveOrigin | null} Archive origin metadata or null.
 */
function getArchiveOrigin(expr: AstNode | undefined, ctx: FunctionContext): ArchiveOrigin | null {
  if (!expr) return null
  if (expr.type === 'Identifier' && typeof expr.name === 'string') {
    return ctx.archives.get(expr.name) ?? null
  }
  if (expr.type === 'CallExpression') {
    const dotted = getDottedName(expr.callee)
    if (!dotted) return null
    const resolved = resolveImportedName(dotted, ctx.imports) ?? matchWildcardSymbol(dotted, ctx.imports)
    const kind = getArchiveKindForConstructor(resolved)
    if (kind) return { kind, node: expr }
  }
  return null
}

/**
 * Resolve a call callee against os.path / posixpath / ntpath helpers.
 * @param callee - CallExpression callee node.
 * @param imports - Current import context.
 * @returns {string | null} Helper method name (e.g. 'basename', 'commonpath') or null.
 */
function getOsPathHelperName(callee: AstNode | undefined, imports: ImportContext): string | null {
  const dotted = getDottedName(callee)
  if (!dotted) return null
  const resolved = resolveImportedName(dotted, imports)
  if (!resolved) return null
  for (const modName of PATH_MODULE_NAMES) {
    if (resolved.startsWith(`${modName}.`)) {
      return resolved.slice(modName.length + 1)
    }
  }
  return null
}

/**
 * Check whether an AST node constructs a pathlib Path instance.
 * @param node - AST node to inspect.
 * @param imports - Current import context.
 * @returns {boolean} True when node calls a pathlib Path constructor.
 */
function isPathConstructorCall(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node || node.type !== 'CallExpression') return false
  const dotted = getDottedName(node.callee)
  if (!dotted) return false
  const resolved = resolveImportedName(dotted, imports)
  if (resolved) {
    const parts = resolved.split('.')
    if (parts.length === 2 && parts[0] === 'pathlib' && PATHLIB_CLASSES.has(parts[1])) {
      return true
    }
  }
  return imports.wildcards.has('pathlib') && PATHLIB_CLASSES.has(dotted)
}

/**
 * Check whether an expression strips directory traversal components via basename or Path.name.
 * @param node - AST expression node.
 * @param imports - Current import context.
 * @returns {boolean} True if directory components are stripped.
 */
function isBasenameSanitized(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node) return false
  if (node.type === 'CallExpression' && getOsPathHelperName(node.callee, imports) === 'basename') {
    return true
  }
  return Boolean(
    node.type === 'MemberAccess' &&
    node.property?.type === 'Identifier' &&
    node.property.name === 'name' &&
    isPathConstructorCall(node.object, imports)
  )
}

/**
 * Check whether an expression resolves to a pathlib Path.resolve() or os.path.realpath/abspath call.
 * @param node - AST expression node.
 * @param imports - Current import context.
 * @returns {boolean} True if the expression normalizes/resolves a path.
 */
function isResolvedPathExpression(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node || node.type !== 'CallExpression') return false
  if (
    node.callee?.type === 'MemberAccess' &&
    node.callee.property?.type === 'Identifier' &&
    node.callee.property.name === 'resolve'
  ) {
    return true
  }
  const helper = getOsPathHelperName(node.callee, imports)
  return helper === 'realpath' || helper === 'abspath'
}

/**
 * Extract the inner expression wrapped by a path resolution call (`.resolve()`, `realpath`, `abspath`).
 * @param node - CallExpression AST node.
 * @param imports - Current import context.
 * @returns {AstNode | undefined} Inner path expression if resolved, otherwise undefined.
 */
function unwrapResolvedPathCall(node: AstNode, imports: ImportContext): AstNode | undefined {
  if (node.callee?.type === 'MemberAccess' && node.callee.property?.name === 'resolve') {
    return node.callee.object
  }
  const helper = getOsPathHelperName(node.callee, imports)
  if (helper === 'realpath' || helper === 'abspath') {
    const { positional } = parseCallArgs(node.arguments)
    return positional[0]
  }
  return undefined
}

/**
 * Extract the exact variable name and canonicalization status of a path expression.
 * @param node - AST path expression.
 * @param ctx - Current function context.
 * @returns {PathTarget | null} Path target info, or null if not bound to a concrete identifier.
 */
function extractPathTarget(node: AstNode | undefined, ctx: FunctionContext): PathTarget | null {
  if (!node) return null
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return { name: node.name, resolved: ctx.resolvedVars.has(node.name) }
  }
  if (node.type !== 'CallExpression') return null
  const inner = extractPathTarget(unwrapResolvedPathCall(node, ctx.imports), ctx)
  return inner ? { name: inner.name, resolved: true } : null
}

/**
 * Check whether a tarfile extraction call specifies a safe filter parameter.
 * @param node - CallExpression node for tarfile extractall/extract.
 * @param imports - Current import context.
 * @returns {boolean} True if filter='data', filter='tar', or safe filter function is passed.
 */
function hasSafeTarfileFilter(node: AstNode, imports: ImportContext): boolean {
  const { keywords } = parseCallArgs(node.arguments)
  const filterArg = keywords.get('filter')
  if (!filterArg) return false
  const filterLiteral = getStringLiteral(filterArg)
  if (filterLiteral && SAFE_TARFILE_FILTERS.has(filterLiteral)) return true
  const dotted = getDottedName(filterArg)
  if (!dotted) return false
  const resolved = resolveImportedName(dotted, imports)
  if (resolved && resolved.startsWith('tarfile.')) {
    return SAFE_TARFILE_FILTER_FUNCS.has(resolved.slice('tarfile.'.length))
  }
  return false
}

/**
 * Check whether an expression represents a trailing path separator suffix (e.g. os.sep, '/').
 * @param node - Right operand of a `+` expression.
 * @param imports - Current import context.
 * @returns {boolean} True when the operand is a path separator.
 */
function isPathSeparatorNode(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node) return false
  const lit = getStringLiteral(node)
  if (lit === '/' || lit === '\\') return true
  const dotted = getDottedName(node)
  if (!dotted) return false
  const resolved = resolveImportedName(dotted, imports)
  return resolved === 'os.sep' || resolved === 'os.path.sep'
}

/**
 * Check whether an expression appends a trailing path separator (required for safe startswith checks).
 * @param node - Prefix argument passed to `.startswith(...)`.
 * @param imports - Current import context.
 * @returns {boolean} True if the prefix is separator-terminated.
 */
function hasTrailingSeparator(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node) return false
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isPathSeparatorNode(node.right, imports)
  }
  if (node.type === 'CallExpression' && getOsPathHelperName(node.callee, imports) === 'join') {
    const { positional } = parseCallArgs(node.arguments)
    const last = positional[positional.length - 1]
    return getStringLiteral(last) === ''
  }
  const lit = getStringLiteral(node)
  return Boolean(lit && (lit.endsWith('/') || lit.endsWith('\\')))
}

/**
 * Extract elements from a Python list/tuple UAST node (ObjectExpression or ArrayExpression).
 * @param node - AST collection node.
 * @returns {AstNode[]} Extracted element expressions.
 */
function getCollectionElements(node: AstNode | undefined): AstNode[] {
  if (!node) return []
  if (node.type === 'ObjectExpression' && Array.isArray(node.properties)) {
    return node.properties.map((prop) => prop.value).filter((v): v is AstNode => Boolean(v))
  }
  if (Array.isArray(node.elements)) {
    return node.elements
  }
  return []
}

/**
 * Check if a node is a call to `os.path.commonpath`.
 * @param node - AST node to inspect.
 * @param imports - Current import context.
 * @returns {boolean} True when node calls commonpath.
 */
function isCommonpathCall(node: AstNode | undefined, imports: ImportContext): boolean {
  if (!node || node.type !== 'CallExpression') return false
  return getOsPathHelperName(node.callee, imports) === 'commonpath'
}

/**
 * Split a commonpath comparison into the call node and compared root expression.
 * @param node - BinaryExpression (`==` or `!=`).
 * @param imports - Current import context.
 * @returns {{ callNode: AstNode; compared: AstNode } | null} Extracted operands or null.
 */
function splitCommonpathComparison(
  node: AstNode,
  imports: ImportContext
): { callNode: AstNode; compared: AstNode } | null {
  if (isCommonpathCall(node.left, imports) && node.right) {
    return { callNode: node.left as AstNode, compared: node.right }
  }
  if (isCommonpathCall(node.right, imports) && node.left) {
    return { callNode: node.right as AstNode, compared: node.left }
  }
  return null
}

/**
 * Select the non-root target variable from a 2-element commonpath pair.
 * @param root - Compared root path target.
 * @param first - First commonpath list element.
 * @param second - Second commonpath list element.
 * @returns {PathTarget | null} Matched resolved target distinct from root, or null.
 */
function selectCommonpathTarget(
  root: PathTarget | null,
  first: PathTarget | null,
  second: PathTarget | null
): PathTarget | null {
  if (!root?.resolved || !first || !second) return null
  let candidate: PathTarget | null = null
  if (first.name === root.name) candidate = second
  else if (second.name === root.name) candidate = first
  if (!candidate?.resolved || candidate.name === root.name) return null
  return candidate
}

/**
 * Check whether a comparison operator matches the required guard polarity.
 * @param operator - Comparison operator (`==` or `!=`).
 * @param polarity - Control-flow truth polarity.
 * @returns {boolean} True when operator proves containment under polarity.
 */
function isMatchingCommonpathPolarity(operator: string | undefined, polarity: GuardPolarity): boolean {
  return (operator === '==' && polarity === 'true') || (operator === '!=' && polarity === 'false')
}

/**
 * Match `os.path.commonpath([base, target]) == base` (or `!=` when polarity is false).
 * Requires exact 2-element list, resolved root/target, and matching root identity.
 * @param node - Comparison BinaryExpression node.
 * @param polarity - Control-flow truth polarity required for containment.
 * @param ctx - Current function context.
 * @returns {Set<string>} Exact target variable name proven contained, or empty set.
 */
function matchCommonpathGuards(node: AstNode, polarity: GuardPolarity, ctx: FunctionContext): Set<string> {
  if (!isMatchingCommonpathPolarity(node.operator, polarity)) return new Set()
  const split = splitCommonpathComparison(node, ctx.imports)
  if (!split) return new Set()
  const { positional } = parseCallArgs(split.callNode.arguments)
  const items = getCollectionElements(positional[0])
  if (items.length !== 2) return new Set()
  const target = selectCommonpathTarget(
    extractPathTarget(split.compared, ctx),
    extractPathTarget(items[0], ctx),
    extractPathTarget(items[1], ctx)
  )
  return target ? new Set([target.name]) : new Set()
}

/**
 * Match `resolved_target.is_relative_to(base)` or `resolved_target.startswith(base + os.sep)`.
 * @param node - CallExpression node.
 * @param polarity - Control-flow truth polarity required for containment.
 * @param ctx - Current function context.
 * @returns {Set<string>} Exact receiver variable name proven contained, or empty set.
 */
function matchMethodBoundaryGuards(node: AstNode, polarity: GuardPolarity, ctx: FunctionContext): Set<string> {
  if (polarity !== 'true' || node.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') {
    return new Set()
  }
  const method = node.callee.property?.name
  const target = extractPathTarget(node.callee.object, ctx)
  if (!target || !target.resolved) return new Set()
  const { positional } = parseCallArgs(node.arguments)
  if (method === 'is_relative_to') {
    const base = extractPathTarget(positional[0], ctx)
    if (!base || base.name === target.name) return new Set()
    return new Set([target.name])
  }
  if (method === 'startswith' && hasTrailingSeparator(positional[0], ctx.imports)) {
    return new Set([target.name])
  }
  return new Set()
}

/**
 * Combine two variable guard sets by union.
 * @param a - First guard set.
 * @param b - Second guard set.
 * @returns {Set<string>} Union of both sets.
 */
function unionSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set(a)
  b.forEach((item) => out.add(item))
  return out
}

/**
 * Combine two variable guard sets by intersection.
 * @param a - First guard set.
 * @param b - Second guard set.
 * @returns {Set<string>} Intersection of both sets.
 */
function intersectSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>()
  a.forEach((item) => {
    if (b.has(item)) out.add(item)
  })
  return out
}

/**
 * Combine child guard sets for a logical operator (`&&` / `||`) using De Morgan soundness.
 * @param operator - Logical operator (`&&` or `||`).
 * @param left - Guard set from left operand.
 * @param right - Guard set from right operand.
 * @param polarity - Required truth polarity.
 * @returns {Set<string>} Combined guaranteed guard set.
 */
function combineLogicalGuards(
  operator: string,
  left: Set<string>,
  right: Set<string>,
  polarity: GuardPolarity
): Set<string> {
  const useUnion = (operator === '&&' && polarity === 'true') || (operator === '||' && polarity === 'false')
  return useUnion ? unionSets(left, right) : intersectSets(left, right)
}

/**
 * Compute variables guaranteed contained when `test` evaluates to `polarity` (De Morgan sound).
 * @param test - IfStatement condition AST node.
 * @param polarity - `'true'` for consequent branch, `'false'` for else / post-exit continuation.
 * @param ctx - Current function context.
 * @returns {Set<string>} Exact target variable names guaranteed safe under the given polarity.
 */
function matchEffectiveGuards(test: AstNode | undefined, polarity: GuardPolarity, ctx: FunctionContext): Set<string> {
  if (!test) return new Set()
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    const flipped: GuardPolarity = polarity === 'true' ? 'false' : 'true'
    return matchEffectiveGuards(test.argument, flipped, ctx)
  }
  if (test.type === 'BinaryExpression') {
    if (test.operator === '&&' || test.operator === '||') {
      const left = matchEffectiveGuards(test.left, polarity, ctx)
      const right = matchEffectiveGuards(test.right, polarity, ctx)
      return combineLogicalGuards(test.operator, left, right, polarity)
    }
    return matchCommonpathGuards(test, polarity, ctx)
  }
  return matchMethodBoundaryGuards(test, polarity, ctx)
}

/**
 * Determine if a statement unconditionally exits the current control-flow path.
 * @param body - Consequent body of an IfStatement.
 * @returns {boolean} True when the branch raises, returns, continues, or breaks.
 */
function blockAlwaysExits(body: AstNode | undefined): boolean {
  const stmts = getStatements(body)
  if (stmts.length === 0) return false
  const last = stmts[stmts.length - 1]
  return Boolean(last.type && EXIT_STATEMENT_TYPES.has(last.type))
}

/**
 * Check whether an expression opens a file in write/append/create/update mode.
 * @param callNode - CallExpression for `open`, `aiofiles.open`, or `Path.open`.
 * @returns {boolean} True if mode permits writing.
 */
function isWriteOpenCall(callNode: AstNode): boolean {
  const { positional, keywords } = parseCallArgs(callNode.arguments)
  const modeNode = keywords.get('mode') ?? positional[1]
  const modeStr = getStringLiteral(modeNode)
  if (!modeStr) return false
  return WRITE_MODE_REGEX.test(modeStr)
}

/**
 * Check whether a CallExpression opens a file via builtin `open` or `aiofiles.open`.
 * @param callNode - CallExpression node.
 * @param imports - Current import context.
 * @returns {boolean} True if the call is a file open call.
 */
function isFileOpenCallee(callNode: AstNode, imports: ImportContext): boolean {
  const dotted = getDottedName(callNode.callee)
  if (!dotted) return false
  if (dotted === 'open') return true
  const resolved = resolveImportedName(dotted, imports)
  return resolved === 'aiofiles.open' || resolved === 'io.open'
}

/**
 * Check whether a CallExpression is `shutil.copyfileobj`.
 * @param callNode - CallExpression node.
 * @param imports - Current import context.
 * @returns {boolean} True if the call is shutil.copyfileobj.
 */
function isCopyfileobjCall(callNode: AstNode, imports: ImportContext): boolean {
  const dotted = getDottedName(callNode.callee)
  if (!dotted) return false
  return resolveImportedName(dotted, imports) === SHUTIL_COPYFILEOBJ
}

/**
 * Check whether a CallExpression is `shutil.unpack_archive`.
 * @param callNode - CallExpression node.
 * @param imports - Current import context.
 * @returns {boolean} True if the call is shutil.unpack_archive.
 */
function isUnpackArchiveCall(callNode: AstNode, imports: ImportContext): boolean {
  const dotted = getDottedName(callNode.callee)
  if (!dotted) return false
  const resolved = resolveImportedName(dotted, imports) ?? matchWildcardSymbol(dotted, imports)
  return resolved === SHUTIL_UNPACK_ARCHIVE
}

/**
 * Classify an archive iterator method name as object-member or string-member.
 * @param kind - Archive kind ('zipfile' or 'tarfile').
 * @param method - Called method name.
 * @returns {'object' | 'string' | null} Iterator kind or null if unrelated.
 */
function classifyArchiveIteratorMethod(kind: ArchiveKind, method: string): 'object' | 'string' | null {
  if (kind === 'zipfile') {
    if (method === 'infolist') return 'object'
    if (method === 'namelist') return 'string'
    return null
  }
  if (method === 'getmembers') return 'object'
  if (method === 'getnames') return 'string'
  return null
}

/**
 * Extract the member-iteration loop metadata from a RangeStatement, if applicable.
 * @param stmt - RangeStatement node.
 * @param ctx - Current function context.
 * @returns {MemberLoopInfo | null} Loop metadata or null.
 */
function matchArchiveMemberLoop(stmt: AstNode, ctx: FunctionContext): MemberLoopInfo | null {
  const { right } = stmt
  if (stmt.type !== 'RangeStatement' || right?.type !== 'CallExpression') {
    return null
  }
  const method = right.callee?.type === 'MemberAccess' ? right.callee.property?.name : undefined
  if (typeof method !== 'string') return null
  const origin = getArchiveOrigin(right.callee?.object, ctx)
  const iterKind = origin ? classifyArchiveIteratorMethod(origin.kind, method) : null
  const loopVar = stmt.value as AstNode | undefined
  const memberVar = loopVar?.type === 'Identifier' && typeof loopVar.name === 'string' ? loopVar.name : undefined
  if (!origin || !iterKind || !memberVar) return null
  return {
    archiveKind: origin.kind,
    memberVar,
    isObjectMember: iterKind === 'object',
    loopNode: stmt,
  }
}

/**
 * Check whether a MemberAccess reads an archive member filename/name property.
 * @param node - MemberAccess AST node.
 * @param loop - Active loop metadata.
 * @returns {boolean} True when reading member.filename or member.name.
 */
function isMemberNameAccess(node: AstNode, loop: MemberLoopInfo): boolean {
  const prop = node.property?.name
  return Boolean(
    loop.isObjectMember &&
    node.object?.type === 'Identifier' &&
    node.object.name === loop.memberVar &&
    typeof prop === 'string' &&
    MEMBER_NAME_PROPS.has(prop)
  )
}

/**
 * Check whether an Identifier node carries an unguarded archive member taint.
 * @param name - Identifier name.
 * @param state - Active member-extraction loop state.
 * @returns {boolean} True when tainted and not boundary-guarded.
 */
function isIdentifierTainted(name: string, state: LoopState): boolean {
  if (state.guardedVars.has(name)) return false
  if (state.taintedVars.has(name)) return true
  return !state.loop.isObjectMember && name === state.loop.memberVar
}

/**
 * Inspect compound child expressions for tainted archive member propagation.
 * @param node - AST expression node.
 * @param check - Recursive taint predicate.
 * @returns {boolean} True if any child carries tainted member data.
 */
function hasTaintedCompoundChild(node: AstNode, check: (child: AstNode | undefined) => boolean): boolean {
  if (node.type === 'CallExpression') {
    const args = Array.isArray(node.arguments) ? node.arguments : []
    if (args.some((arg) => check(arg))) return true
    return node.callee?.type === 'MemberAccess' && check(node.callee.object)
  }
  if (node.type === 'BinaryExpression') {
    return check(node.left) || check(node.right)
  }
  if (Array.isArray(node.expressions)) {
    return node.expressions.some((expr) => check(expr))
  }
  return check(node.expression ?? node.argument)
}

/**
 * Check whether an expression carries an un-sanitized archive member path.
 * @param node - AST expression node.
 * @param state - Active member-extraction loop state.
 * @param imports - Current import context.
 * @returns {boolean} True if tainted by the loop's archive member path.
 */
function isExprTaintedByMember(node: AstNode | undefined, state: LoopState, imports: ImportContext): boolean {
  if (!node || typeof node !== 'object' || isBasenameSanitized(node, imports)) return false
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return isIdentifierTainted(node.name, state)
  }
  const check = (child: AstNode | undefined): boolean => isExprTaintedByMember(child, state, imports)
  if (node.type === 'MemberAccess') {
    return isMemberNameAccess(node, state.loop) || check(node.object)
  }
  return hasTaintedCompoundChild(node, check)
}

/**
 * Clone a LoopState for exploring a branch with extra guarded variables.
 * @param state - Parent loop state.
 * @param extraGuards - Additional variable names proven safe in the branch.
 * @returns {LoopState} Derived loop state.
 */
function withExtraGuards(state: LoopState, extraGuards: Set<string>): LoopState {
  if (extraGuards.size === 0) return state
  return {
    loop: state.loop,
    taintedVars: new Set(state.taintedVars),
    guardedVars: unionSets(state.guardedVars, extraGuards),
    reportedHandles: state.reportedHandles,
  }
}

/**
 * Build a trace array pairing an archive/loop origin with the sink node.
 * @param spec - Finding specification.
 * @returns {Array<Record<string, unknown>>} Trace items for SARIF codeFlows.
 */
function buildTrace(spec: ZipSlipFindingSpec): Array<Record<string, unknown>> {
  const trace: Array<Record<string, unknown>> = []
  if (spec.sourceNode && spec.sourceNode !== spec.sinkNode) {
    trace.push({
      file: spec.sourceFile,
      line: spec.sourceNode.loc?.start?.line ?? 0,
      tag: 'SOURCE: ',
      node: spec.sourceNode,
      affectedNodeName: spec.funcName,
    })
  }
  trace.push({
    file: spec.sourceFile,
    line: spec.sinkNode.loc?.start?.line ?? 0,
    tag: 'SINK: ',
    node: spec.sinkNode,
    affectedNodeName: spec.ruleId,
  })
  return trace
}

/**
 * Check whether an import context references zipfile, tarfile, or shutil.
 * @param imports - Collected import context.
 * @returns {boolean} True if any supported archive module is imported.
 */
function hasRelevantArchiveImport(imports: ImportContext): boolean {
  for (const mod of imports.modules.values()) {
    if (mod === 'zipfile' || mod === 'tarfile' || mod === 'shutil') {
      return true
    }
  }
  for (const sym of imports.symbols.values()) {
    if (sym.startsWith('zipfile.') || sym.startsWith('tarfile.') || sym.startsWith('shutil.')) {
      return true
    }
  }
  return imports.wildcards.has('zipfile') || imports.wildcards.has('tarfile') || imports.wildcards.has('shutil')
}

/**
 * Check whether a call expression is a Path write method or write-mode Path.open call.
 * @param callNode - CallExpression node.
 * @returns {boolean} True if the call matches a Path write sink.
 */
function isPathWriteCall(callNode: AstNode): boolean {
  if (callNode.callee?.type !== 'MemberAccess') return false
  const method = callNode.callee.property?.name
  return Boolean(
    (typeof method === 'string' && PATH_WRITE_METHODS.has(method)) || (method === 'open' && isWriteOpenCall(callNode))
  )
}

/**
 * Dedicated Python security checker for Zip-Slip / Tar-Slip archive extraction path traversal (CWE-22).
 * Focuses on high-confidence patterns: manual member-iteration file writes, unsafe tarfile extraction
 * without filter='data'/'tar' (relevant on Python < 3.14 or explicit filter='fully_trusted'), and
 * shutil.unpack_archive on non-literal, non-zip archive paths.
 */
class PythonZipSlipChecker extends CheckerBase {
  private analyzedUnits: WeakSet<object>

  private analyzedFiles: Set<string>

  desc: string

  /**
   * Construct a PythonZipSlipChecker instance.
   * @param resultManager - YASA result manager receiving emitted findings.
   */
  constructor(resultManager: ResultManagerLike) {
    super(resultManager, CHECKER_ID)
    this.analyzedUnits = new WeakSet<object>()
    this.analyzedFiles = new Set<string>()
    this.desc = DEFAULT_DESCRIPTION
  }

  /**
   * Analyze a parsed Python CompileUnit for unsafe archive extractions and member loops.
   * @param _analyzer - Active analyzer instance.
   * @param _scope - Current symbol scope.
   * @param node - CompileUnit AST node.
   * @returns {boolean} Always false (does not interrupt analyzer processing).
   */
  triggerAtCompileUnit(_analyzer: unknown, _scope: unknown, node: AstNode): boolean {
    if (!node || node.type !== 'CompileUnit') return false
    const sourceFile = node.loc?.sourcefile ?? ''
    if (this.analyzedUnits.has(node)) return false
    if (sourceFile && this.analyzedFiles.has(sourceFile)) return false
    this.analyzedUnits.add(node)
    if (sourceFile) this.analyzedFiles.add(sourceFile)

    const body = getStatements(node.body)
    const moduleImports = cloneImportContext()
    collectImportsFromStatements(body, moduleImports)

    if (!hasRelevantArchiveImport(moduleImports)) return false

    const moduleCtx: FunctionContext = {
      imports: moduleImports,
      archives: new Map(),
      resolvedVars: new Set(),
      funcName: '<module>',
      sourceFile,
    }
    this.scanStatements(body, moduleCtx, null)
    return false
  }

  /**
   * Scan a sequence of statements inside a module, function, or loop body.
   * @param statements - Statements to inspect in execution order.
   * @param ctx - Current function context.
   * @param loopState - Active archive member loop state, if inside one.
   * @returns {void}
   */
  private scanStatements(statements: AstNode[], ctx: FunctionContext, loopState: LoopState | null): void {
    collectImportsFromStatements(statements, ctx.imports)
    let activeLoopState = loopState
    for (const stmt of statements) {
      if (stmt.type === 'FunctionDefinition') {
        this.scanFunctionDefinition(stmt, ctx)
      } else if (stmt.type === 'ClassDefinition') {
        this.scanStatements(getStatements(stmt.body), ctx, null)
      } else if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
        this.scanStatements(stmt.expressions, ctx, activeLoopState)
      } else if (stmt.type === 'RangeStatement') {
        this.scanRangeStatement(stmt, ctx, activeLoopState)
      } else if (stmt.type === 'IfStatement') {
        activeLoopState = this.scanIfStatement(stmt, ctx, activeLoopState)
      } else {
        this.scanSingleStatement(stmt, ctx, activeLoopState)
      }
    }
  }

  /**
   * Scan a FunctionDefinition with an isolated archive/resolution context and parameter shadowing.
   * @param funcNode - FunctionDefinition AST node.
   * @param parentCtx - Enclosing lexical context.
   * @returns {void}
   */
  private scanFunctionDefinition(funcNode: AstNode, parentCtx: FunctionContext): void {
    const imports = cloneImportContext(parentCtx.imports)
    const archives = new Map<string, ArchiveOrigin>()
    const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
    for (const param of params) {
      const paramName = param.id?.type === 'Identifier' ? param.id.name : undefined
      if (!paramName) continue
      const kind = getArchiveKindFromTypeAnnotation(param, parentCtx.imports)
      shadowImportBinding(paramName, imports)
      if (kind) {
        archives.set(paramName, { kind, node: param })
      }
    }
    const funcName =
      funcNode.id?.type === 'Identifier' && typeof funcNode.id.name === 'string' ? funcNode.id.name : '<anonymous>'
    const funcCtx: FunctionContext = {
      imports,
      archives,
      resolvedVars: new Set(),
      funcName,
      sourceFile: parentCtx.sourceFile,
    }
    this.scanStatements(getStatements(funcNode.body), funcCtx, null)
  }

  /**
   * Scan a RangeStatement, activating member-loop tracking for archive iterators.
   * @param stmt - RangeStatement AST node.
   * @param ctx - Current function context.
   * @param outerLoop - Any enclosing archive member loop state.
   * @returns {void}
   */
  private scanRangeStatement(stmt: AstNode, ctx: FunctionContext, outerLoop: LoopState | null): void {
    this.inspectExpression(stmt.right, ctx, outerLoop)
    const matched = matchArchiveMemberLoop(stmt, ctx)
    if (matched) {
      const loopState: LoopState = {
        loop: matched,
        taintedVars: new Set(),
        guardedVars: new Set(),
        reportedHandles: new Set(),
      }
      this.scanStatements(getStatements(stmt.body), ctx, loopState)
      return
    }
    this.scanStatements(getStatements(stmt.body), ctx, outerLoop)
  }

  /**
   * Scan an IfStatement while propagating polarity-accurate path-containment boundary guards.
   * @param stmt - IfStatement AST node.
   * @param ctx - Current function context.
   * @param loopState - Active archive member loop state, if any.
   * @returns {LoopState | null} Possibly strengthened loop state for subsequent statements.
   */
  private scanIfStatement(stmt: AstNode, ctx: FunctionContext, loopState: LoopState | null): LoopState | null {
    this.inspectExpression(stmt.test, ctx, loopState)
    if (!loopState) {
      this.scanStatements(getStatements(stmt.consequent), ctx, null)
      if (stmt.alternate) {
        this.scanStatements(getStatements(stmt.alternate), ctx, null)
      }
      return null
    }
    const trueGuards = matchEffectiveGuards(stmt.test, 'true', ctx)
    const falseGuards = matchEffectiveGuards(stmt.test, 'false', ctx)
    this.scanStatements(getStatements(stmt.consequent), ctx, withExtraGuards(loopState, trueGuards))
    if (stmt.alternate) {
      this.scanStatements(getStatements(stmt.alternate), ctx, withExtraGuards(loopState, falseGuards))
    }
    return blockAlwaysExits(stmt.consequent) ? withExtraGuards(loopState, falseGuards) : loopState
  }

  /**
   * Scan a non-compound statement for assignments, archive calls, and file write sinks.
   * @param stmt - AST statement node.
   * @param ctx - Current function context.
   * @param loopState - Active archive member loop state, if any.
   * @returns {void}
   */
  private scanSingleStatement(stmt: AstNode, ctx: FunctionContext, loopState: LoopState | null): void {
    if (stmt.type === 'VariableDeclaration' && stmt.id?.type === 'Identifier' && typeof stmt.id.name === 'string') {
      if (stmt.init?.type === 'ImportExpression') return
      this.handleAssignment(stmt.id.name, stmt.init, ctx, loopState)
      return
    }
    if (
      stmt.type === 'AssignmentExpression' &&
      stmt.left?.type === 'Identifier' &&
      typeof stmt.left.name === 'string'
    ) {
      this.handleAssignment(stmt.left.name, stmt.right, ctx, loopState)
      return
    }
    if (stmt.type === 'ExpressionStatement') {
      this.inspectExpression(stmt.expression, ctx, loopState)
      return
    }
    if (stmt.type === 'ReturnStatement') {
      this.inspectExpression(stmt.argument, ctx, loopState)
      return
    }
    if (stmt.type === 'TryStatement' || stmt.type === 'ScopedStatement') {
      this.scanStatements(getStatements(stmt.body), ctx, loopState)
      return
    }
    this.inspectExpression(stmt, ctx, loopState)
  }

  /**
   * Update archive handles, import shadows, resolved-path tracking, and member taint on assignment.
   * Always invalidates stale bindings when the RHS no longer represents the prior category.
   * @param targetName - Assigned identifier name.
   * @param rhs - Right-hand side AST expression.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state, if any.
   * @returns {void}
   */
  private handleAssignment(
    targetName: string,
    rhs: AstNode | undefined,
    ctx: FunctionContext,
    loopState: LoopState | null
  ): void {
    this.inspectExpression(rhs, ctx, loopState)
    shadowImportBinding(targetName, ctx.imports)
    const origin = getArchiveOrigin(rhs, ctx)
    if (origin) {
      ctx.archives.set(targetName, origin)
    } else {
      ctx.archives.delete(targetName)
    }
    if (isResolvedPathExpression(rhs, ctx.imports)) {
      ctx.resolvedVars.add(targetName)
    } else {
      ctx.resolvedVars.delete(targetName)
    }
    if (!loopState) return
    loopState.guardedVars.delete(targetName)
    loopState.reportedHandles.delete(targetName)
    if (rhs && isExprTaintedByMember(rhs, loopState, ctx.imports)) {
      loopState.taintedVars.add(targetName)
    } else {
      loopState.taintedVars.delete(targetName)
    }
    if (rhs && this.isReportedOpenCall(rhs, ctx, loopState)) {
      loopState.reportedHandles.add(targetName)
    }
  }

  /**
   * Check whether an RHS expression is a file open call that already emitted a finding.
   * @param expr - AST expression node.
   * @param ctx - Current function context.
   * @param loopState - Active loop state.
   * @returns {boolean} True if this open call targeted a tainted variable.
   */
  private isReportedOpenCall(expr: AstNode, ctx: FunctionContext, loopState: LoopState): boolean {
    if (expr.type !== 'CallExpression') return false
    if (!isFileOpenCallee(expr, ctx.imports) || !isWriteOpenCall(expr)) {
      return false
    }
    const { positional, keywords } = parseCallArgs(expr.arguments)
    const pathArg = keywords.get('file') ?? positional[0]
    return Boolean(pathArg && isExprTaintedByMember(pathArg, loopState, ctx.imports))
  }

  /**
   * Recursively inspect an expression for direct archive extractions and manual write sinks.
   * @param expr - AST expression node.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state, if any.
   * @returns {void}
   */
  private inspectExpression(expr: AstNode | undefined, ctx: FunctionContext, loopState: LoopState | null): void {
    if (!expr || typeof expr !== 'object') return
    if (expr.type === 'CallExpression') {
      this.checkCallExpression(expr, ctx, loopState)
      if (Array.isArray(expr.arguments)) {
        expr.arguments.forEach((arg) => this.inspectExpression(arg, ctx, loopState))
      }
      if (expr.callee?.type === 'MemberAccess') {
        this.inspectExpression(expr.callee.object, ctx, loopState)
      }
      return
    }
    if (expr.type === 'MemberAccess') {
      this.inspectExpression(expr.object, ctx, loopState)
    } else if (expr.type === 'BinaryExpression') {
      this.inspectExpression(expr.left, ctx, loopState)
      this.inspectExpression(expr.right, ctx, loopState)
    } else if (expr.type === 'UnaryExpression') {
      this.inspectExpression(expr.argument, ctx, loopState)
    } else if (expr.type === 'ExpressionStatement') {
      this.inspectExpression(expr.expression, ctx, loopState)
    }
  }

  /**
   * Check a CallExpression against direct extraction APIs and manual extraction write sinks.
   * @param callNode - CallExpression AST node.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state, if any.
   * @returns {void}
   */
  private checkCallExpression(callNode: AstNode, ctx: FunctionContext, loopState: LoopState | null): void {
    if (this.checkDirectArchiveExtraction(callNode, ctx, loopState)) return
    if (this.checkUnpackArchive(callNode, ctx)) return
    if (loopState) {
      this.checkLoopWriteSink(callNode, ctx, loopState)
    }
  }

  /**
   * Detect unsafe tarfile `.extractall(...)` / `.extract(...)` calls.
   * CPython's zipfile.ZipFile.extractall/extract already sanitizes `..` and leading slashes internally,
   * so direct zipfile extractions are not flagged (manual zipfile member loops are still checked).
   * @param callNode - CallExpression node.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state, if any.
   * @returns {boolean} True if this call matched an archive extraction API.
   */
  private checkDirectArchiveExtraction(callNode: AstNode, ctx: FunctionContext, loopState: LoopState | null): boolean {
    if (callNode.callee?.type !== 'MemberAccess') return false
    const method = callNode.callee.property?.name
    if (typeof method !== 'string' || !ARCHIVE_EXTRACT_METHODS.has(method)) {
      return false
    }
    const origin = getArchiveOrigin(callNode.callee.object, ctx)
    if (!origin) return false
    if (origin.kind === 'zipfile') {
      // CPython ZipFile.extractall/extract internally normalizes and strips '..' / leading slashes.
      return true
    }
    if (hasSafeTarfileFilter(callNode, ctx.imports)) {
      return true
    }
    if (method === 'extract' && this.isSafeExtractCall(callNode, ctx, loopState)) {
      return true
    }
    const ruleId = `python.zipslip.tarfile.${method}`
    this.emitFinding({
      ruleId,
      sinkNode: callNode,
      sourceNode: origin.node,
      description: `Unsafe tarfile.${method}() without filter='data' or filter='tar' may allow Tar-Slip path traversal on Python < 3.14 (CWE-22).`,
      funcName: ctx.funcName,
      sourceFile: ctx.sourceFile,
    })
    return true
  }

  /**
   * Check whether `tarfile.extract(member, ...)` is sanitized by basename, safe literal,
   * or an explicit boundary guard on the exact member identifier passed to extract().
   * @param callNode - CallExpression node.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state, if any.
   * @returns {boolean} True if the exact member argument is proven safe.
   */
  private isSafeExtractCall(callNode: AstNode, ctx: FunctionContext, loopState: LoopState | null): boolean {
    const { positional, keywords } = parseCallArgs(callNode.arguments)
    const memberArg = keywords.get('member') ?? positional[0]
    if (!memberArg) return false
    if (isBasenameSanitized(memberArg, ctx.imports)) return true
    const lit = getStringLiteral(memberArg)
    if (lit && !lit.includes('..') && !lit.startsWith('/')) return true
    return Boolean(
      loopState &&
      memberArg.type === 'Identifier' &&
      typeof memberArg.name === 'string' &&
      loopState.guardedVars.has(memberArg.name)
    )
  }

  /**
   * Detect unsafe `shutil.unpack_archive(...)` calls with dynamic non-zip archive paths.
   * @param callNode - CallExpression node.
   * @param ctx - Current function context.
   * @returns {boolean} True if this call matched shutil.unpack_archive.
   */
  private checkUnpackArchive(callNode: AstNode, ctx: FunctionContext): boolean {
    if (!isUnpackArchiveCall(callNode, ctx.imports)) return false
    const { positional, keywords } = parseCallArgs(callNode.arguments)
    const filenameArg = keywords.get('filename') ?? positional[0]
    if (!filenameArg || getStringLiteral(filenameArg) !== null) return true
    const formatArg = keywords.get('format') ?? positional[2]
    if (getStringLiteral(formatArg) === 'zip') return true
    this.emitFinding({
      ruleId: 'python.zipslip.shutil.unpack_archive',
      sinkNode: callNode,
      sourceNode: filenameArg,
      description:
        'Unsafe shutil.unpack_archive() with dynamic tar/unknown archive path may allow path traversal on Python < 3.14 (CWE-22).',
      funcName: ctx.funcName,
      sourceFile: ctx.sourceFile,
    })
    return true
  }

  /**
   * Detect file write sinks inside manual archive member-iteration loops.
   * @param callNode - CallExpression node inside a member loop.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state.
   * @returns {void}
   */
  private checkLoopWriteSink(callNode: AstNode, ctx: FunctionContext, loopState: LoopState): void {
    const ruleId = `python.zipslip.${loopState.loop.archiveKind}.manual_extract`
    if (isFileOpenCallee(callNode, ctx.imports) && isWriteOpenCall(callNode)) {
      const { positional, keywords } = parseCallArgs(callNode.arguments)
      const pathArg = keywords.get('file') ?? positional[0]
      if (pathArg && isExprTaintedByMember(pathArg, loopState, ctx.imports)) {
        this.emitFinding({
          ruleId,
          sinkNode: callNode,
          sourceNode: loopState.loop.loopNode,
          description:
            'Manual archive member extraction writes to an unvalidated member path (CWE-22 Zip-Slip / Tar-Slip).',
          funcName: ctx.funcName,
          sourceFile: ctx.sourceFile,
        })
      }
      return
    }
    this.checkPathOrCopySink(callNode, ctx, loopState, ruleId)
  }

  /**
   * Detect `Path.write_bytes`, `Path.write_text`, `Path.open`, and `shutil.copyfileobj` sinks.
   * @param callNode - CallExpression node inside a member loop.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state.
   * @param ruleId - Rule identifier to report.
   * @returns {void}
   */
  private checkPathOrCopySink(callNode: AstNode, ctx: FunctionContext, loopState: LoopState, ruleId: string): void {
    const receiver = callNode.callee?.object
    if (isPathWriteCall(callNode) && receiver && isExprTaintedByMember(receiver, loopState, ctx.imports)) {
      this.emitFinding({
        ruleId,
        sinkNode: callNode,
        sourceNode: loopState.loop.loopNode,
        description:
          'Manual archive member extraction writes to an unvalidated Path target (CWE-22 Zip-Slip / Tar-Slip).',
        funcName: ctx.funcName,
        sourceFile: ctx.sourceFile,
      })
      return
    }
    this.checkCopyfileobjSink(callNode, ctx, loopState, ruleId)
  }

  /**
   * Detect `shutil.copyfileobj(src, dst)` sinks writing to an unvalidated archive path.
   * @param callNode - CallExpression node inside a member loop.
   * @param ctx - Current function context.
   * @param loopState - Active member-extraction loop state.
   * @param ruleId - Rule identifier to report.
   * @returns {void}
   */
  private checkCopyfileobjSink(callNode: AstNode, ctx: FunctionContext, loopState: LoopState, ruleId: string): void {
    if (!isCopyfileobjCall(callNode, ctx.imports)) return
    const { positional, keywords } = parseCallArgs(callNode.arguments)
    const dst = keywords.get('fdst') ?? positional[1]
    const dstName = dst?.type === 'Identifier' ? dst.name : undefined
    const alreadyReported = Boolean(dstName && loopState.reportedHandles.has(dstName))
    if (dst && !alreadyReported && isExprTaintedByMember(dst, loopState, ctx.imports)) {
      this.emitFinding({
        ruleId,
        sinkNode: callNode,
        sourceNode: loopState.loop.loopNode,
        description:
          'shutil.copyfileobj() writes archive member content to an unvalidated path (CWE-22 Zip-Slip / Tar-Slip).',
        funcName: ctx.funcName,
        sourceFile: ctx.sourceFile,
      })
    }
  }

  /**
   * Construct and register a CWE-22 finding through YASA's TaintOutputStrategy.
   * Note: YASA's SARIF serializer (`sarif.ts`) emits `sinkInfo.sinkRule` and `sinkInfo.sinkAttribute`
   * (along with `locations` and `codeFlows`); top-level `ruleId`/`cwe` are kept on the internal finding object.
   * @param spec - Finding details.
   * @returns {void}
   */
  private emitFinding(spec: ZipSlipFindingSpec): void {
    const line = spec.sinkNode.loc?.start?.line ?? 0
    const finding: TaintFindingLike = {
      type: CHECKER_ID,
      ruleId: spec.ruleId,
      sinkRule: spec.ruleId,
      sinkAttribute: ['CWE-22'],
      sinkInfo: {
        sinkRule: spec.ruleId,
        sinkAttribute: ['CWE-22'],
      },
      cwe: 'CWE-22',
      severity: 1,
      desc: spec.description,
      node: spec.sinkNode,
      line,
      sourcefile: spec.sourceFile,
      entrypoint: {
        filePath: spec.sourceFile,
        functionName: spec.funcName,
        attribute: 'archive_extraction',
        type: 'functionCall',
      },
      trace: buildTrace(spec),
      matchedSanitizerTags: [],
      callstack: [],
    }
    if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) return
    this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
  }
}

module.exports = PythonZipSlipChecker

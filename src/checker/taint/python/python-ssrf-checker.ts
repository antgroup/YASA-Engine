const lodash = require('lodash')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)

const CHECKER_ID = 'python_ssrf_checker'
const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const CWE_918 = 'CWE-918'

const COPY_CLONE_TAG_REGEX = /<(?:copied|cloned|nested)_[^>]*>/g
const FIXED_BASE_URL_REGEX = /^https?:\/\/[^/?#@\s]+(?:\/[^?#]*)?(?:\?[^#]*)?$/i
const SAFE_SEGMENT_BUILTINS = new Set(['int', 'float', 'bool'])
const STATIC_COLLECTION_CTORS = new Set(['frozenset', 'set', 'tuple', 'list'])
const MUTATING_COLLECTION_METHODS = new Set([
  'add',
  'append',
  'extend',
  'insert',
  'update',
  'pop',
  'remove',
  'clear',
  'discard',
  'setdefault',
  'intersection_update',
  'difference_update',
  'symmetric_difference_update',
])
const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request'])
const DIRECT_MODULES = new Set(['requests', 'httpx'])
const SHADOWABLE_TOP_MODULES = new Set(['requests', 'urllib', 'httpx', 'aiohttp'])
const SYMUUID_PREFIX_REGEX = /^symuuid_[0-9a-f]+\.([A-Za-z_][A-Za-z0-9_]*)$/
const REQUESTS_CLIENT_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?requests\.(Session|session)\(/
const HTTPX_CLIENT_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?httpx\.(Client|AsyncClient)\(/
const AIOHTTP_CLIENT_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?aiohttp\.(ClientSession)\(/
const DIRECT_HTTP_SINK_REGEX = /^<global>\.(?:syslib_from\.)?(requests|httpx)\.([A-Za-z_][A-Za-z0-9_]*)$/
const REQUEST_WRAPPER_QID_REGEX = /^<global>\.(?:syslib_from\.)?(?:[^.]+\.)?urllib\.request\.Request\(/
const URLLIB_PARSE_MOD = 'urllib.parse'
const URLLIB_REQUEST_MOD = 'urllib.request'
const TRUSTED_STDLIB_IMPORT_MODULES = new Set([URLLIB_PARSE_MOD, URLLIB_REQUEST_MOD, 'urllib', 'ipaddress', 'uuid'])
const DIRECT_URL_CATEGORY: 'direct-url' = 'direct-url'
const SAFE_URL_RESULT: UrlRiskClassification = { safe: true, category: DIRECT_URL_CATEGORY, reason: '' }

interface AstNodeLike {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  literalType?: string | null
  id?: { name?: string }
  left?: AstNodeLike
  right?: AstNodeLike
  init?: AstNodeLike
  test?: AstNodeLike
  callee?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  argument?: AstNodeLike
  consequent?: AstNodeLike | AstNodeLike[]
  alternative?: AstNodeLike | AstNodeLike[]
  alternate?: AstNodeLike | AstNodeLike[]
  arguments?: AstNodeLike[]
  elements?: AstNodeLike[]
  expressions?: AstNodeLike[]
  properties?: Array<{ key?: AstNodeLike; value?: AstNodeLike }>
  parameters?: Array<{ id?: { name?: string } }>
  body?: AstNodeLike | AstNodeLike[]
  handlers?: Array<{ body?: AstNodeLike | AstNodeLike[] }>
  finalizer?: AstNodeLike | AstNodeLike[]
  expression?: AstNodeLike
  from?: { value?: string } | null
  imported?: { name?: string; value?: string } | null
  local?: { name?: string } | null
  loc?: { sourcefile?: string; start?: { line?: number; column?: number } }
  _meta?: { nodehash?: string }
}

interface SymbolicValueLike {
  qid?: string
  sid?: string
  uuid?: string
  vtype?: string
  value?: unknown
  literalType?: string | null
  node_module?: boolean
  ast?: { node?: AstNodeLike }
  _this?: SymbolicValueLike
  taint?: {
    isTaintedRec?: boolean
    getFirstTrace?: () => unknown
  }
  getThisObj?: () => SymbolicValueLike | undefined
}

interface CallArgLike {
  index: number
  value?: unknown
  name?: string
  kind: string
}

interface CallInfoLike {
  callArgs?: {
    receiver?: SymbolicValueLike
    args: CallArgLike[]
  }
}

interface ResolvedKwargs {
  entries: Map<string, SymbolicValueLike | undefined>
  hasPosSpread: boolean
  hasUnknownKwSpread: boolean
  ambiguous: boolean
}

interface TaintMatchResult {
  nd: SymbolicValueLike
  matchedSanitizerTags: unknown[]
}

interface SinkMatch {
  sinkRule: string
  apiName: string
  urlPosIndex: number
  isUrllibOpen: boolean
}

interface FileImportInfo {
  urllibRequestAliases: Set<string>
  urllibRequestFuncs: Map<string, string>
  urllibParseAliases: Set<string>
  urlparseNames: Set<string>
  quoteNames: Set<string>
  quotePlusNames: Set<string>
  ipaddressAliases: Set<string>
  ipAddressNames: Set<string>
  uuidAliases: Set<string>
  uuidCtorNames: Set<string>
  requestsAliases: Set<string>
  requestsFuncs: Map<string, string>
  requestsSessionCtors: Set<string>
  httpxAliases: Set<string>
  httpxFuncs: Map<string, string>
  httpxClientCtors: Map<string, string>
  aiohttpAliases: Set<string>
  aiohttpSessionCtors: Set<string>
}

interface GuardFacts {
  parsedAliases: Map<string, string>
  hostAliases: Map<string, string>
  ipAliases: Map<string, string>
  reqAliases: Map<string, string>
  allowlistAliases: Map<string, string>
  trustedAllowlists: Set<string>
  unstableModuleAllowlists: Set<string>
  safeUrlVars: Set<string>
  safeSegmentVars: Set<string>
  urlDefExprs: Map<string, AstNodeLike>
  shadowedVars: Set<string>
}

interface CallSiteSnapshot {
  safeUrlVars: Set<string>
  safeSegmentVars: Set<string>
  reqAliases: Map<string, string>
  urlDefExprs: Map<string, AstNodeLike>
  shadowedVars: Set<string>
}

interface GuardBranchResult {
  positive: Set<string>
  negative: Set<string>
  posIpDenied: Map<string, Set<string>>
  negIpDenied: Map<string, Set<string>>
}

interface UrlRiskClassification {
  safe: boolean
  category: 'direct-url' | 'url-construction' | 'partial-url-path'
  reason: string
}

/**
 * Create an empty `FileImportInfo` container.
 * @returns {FileImportInfo} Empty import tracking record.
 */
function createEmptyImportInfo(): FileImportInfo {
  return {
    urllibRequestAliases: new Set(),
    urllibRequestFuncs: new Map(),
    urllibParseAliases: new Set(),
    urlparseNames: new Set(),
    quoteNames: new Set(),
    quotePlusNames: new Set(),
    ipaddressAliases: new Set(),
    ipAddressNames: new Set(),
    uuidAliases: new Set(),
    uuidCtorNames: new Set(),
    requestsAliases: new Set(),
    requestsFuncs: new Map(),
    requestsSessionCtors: new Set(),
    httpxAliases: new Set(),
    httpxFuncs: new Map(),
    httpxClientCtors: new Map(),
    aiohttpAliases: new Set(),
    aiohttpSessionCtors: new Set(),
  }
}

/**
 * Create an empty flow-sensitive `GuardFacts` state.
 * @returns {GuardFacts} Empty guard tracking state.
 */
function createEmptyGuardFacts(): GuardFacts {
  return {
    parsedAliases: new Map(),
    hostAliases: new Map(),
    ipAliases: new Map(),
    reqAliases: new Map(),
    allowlistAliases: new Map(),
    trustedAllowlists: new Set(),
    unstableModuleAllowlists: new Set(),
    safeUrlVars: new Set(),
    safeSegmentVars: new Set(),
    urlDefExprs: new Map(),
    shadowedVars: new Set(),
  }
}

/**
 * Deep-clone a `GuardFacts` instance for branch isolation.
 * @param facts - Source guard facts.
 * @returns {GuardFacts} Independent cloned guard facts.
 */
function cloneGuardFacts(facts: GuardFacts): GuardFacts {
  return {
    parsedAliases: new Map(facts.parsedAliases),
    hostAliases: new Map(facts.hostAliases),
    ipAliases: new Map(facts.ipAliases),
    reqAliases: new Map(facts.reqAliases),
    allowlistAliases: new Map(facts.allowlistAliases),
    trustedAllowlists: new Set(facts.trustedAllowlists),
    unstableModuleAllowlists: new Set(facts.unstableModuleAllowlists),
    safeUrlVars: new Set(facts.safeUrlVars),
    safeSegmentVars: new Set(facts.safeSegmentVars),
    urlDefExprs: new Map(facts.urlDefExprs),
    shadowedVars: new Set(facts.shadowedVars),
  }
}

/**
 * Convert live `GuardFacts` to an immutable call-site snapshot.
 * @param facts - Active guard facts at a call expression.
 * @returns {CallSiteSnapshot} Captured call-site snapshot.
 */
function snapshotGuardFacts(facts: GuardFacts): CallSiteSnapshot {
  return {
    safeUrlVars: new Set(facts.safeUrlVars),
    safeSegmentVars: new Set(facts.safeSegmentVars),
    reqAliases: new Map(facts.reqAliases),
    urlDefExprs: new Map(facts.urlDefExprs),
    shadowedVars: new Set(facts.shadowedVars),
  }
}

/**
 * Intersect two string sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Elements present in both sets.
 */
function intersectSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>()
  for (const item of a) {
    if (b.has(item)) out.add(item)
  }
  return out
}

/**
 * Merge two string sets into a new union set.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Union of both sets.
 */
function unionSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set(a)
  for (const item of b) out.add(item)
  return out
}

/**
 * Intersect two string maps, retaining only identical key/value pairs.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, string>} Common identical mappings.
 */
function intersectMaps(a: Map<string, string>, b: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of a) {
    if (b.get(k) === v) out.set(k, v)
  }
  return out
}

/**
 * Conservatively join two `GuardFacts` states after control-flow branches reconverge.
 * @param a - First branch exit state.
 * @param b - Second branch exit state.
 * @returns {GuardFacts} Joined guard facts.
 */
function intersectGuardFacts(a: GuardFacts, b: GuardFacts): GuardFacts {
  const urlDefExprs = new Map<string, AstNodeLike>()
  for (const [k, v] of a.urlDefExprs) {
    if (b.urlDefExprs.get(k) === v) urlDefExprs.set(k, v)
  }
  return {
    parsedAliases: intersectMaps(a.parsedAliases, b.parsedAliases),
    hostAliases: intersectMaps(a.hostAliases, b.hostAliases),
    ipAliases: intersectMaps(a.ipAliases, b.ipAliases),
    reqAliases: intersectMaps(a.reqAliases, b.reqAliases),
    allowlistAliases: intersectMaps(a.allowlistAliases, b.allowlistAliases),
    trustedAllowlists: intersectSets(a.trustedAllowlists, b.trustedAllowlists),
    unstableModuleAllowlists: unionSets(a.unstableModuleAllowlists, b.unstableModuleAllowlists),
    safeUrlVars: intersectSets(a.safeUrlVars, b.safeUrlVars),
    safeSegmentVars: intersectSets(a.safeSegmentVars, b.safeSegmentVars),
    urlDefExprs,
    shadowedVars: unionSets(a.shadowedVars, b.shadowedVars),
  }
}

/**
 * Copy all fields from a merged `GuardFacts` object into a mutable target state.
 * @param target - Destination guard facts mutated in place.
 * @param source - Source merged guard facts.
 * @returns {void}
 */
function assignGuardFacts(target: GuardFacts, source: GuardFacts): void {
  target.parsedAliases = source.parsedAliases
  target.hostAliases = source.hostAliases
  target.ipAliases = source.ipAliases
  target.reqAliases = source.reqAliases
  target.allowlistAliases = source.allowlistAliases
  target.trustedAllowlists = source.trustedAllowlists
  target.unstableModuleAllowlists = source.unstableModuleAllowlists
  target.safeUrlVars = source.safeUrlVars
  target.safeSegmentVars = source.safeSegmentVars
  target.urlDefExprs = source.urlDefExprs
  target.shadowedVars = source.shadowedVars
}

/**
 * Normalize a file path to forward slashes with collapsed duplicate separators.
 * @param filePath - File path string.
 * @returns {string} Normalized path string.
 */
function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/\/+/g, '/')
}

/**
 * Extract the normalized parent directory path for a source file.
 * @param sourceFile - File path string.
 * @returns {string} Parent directory path.
 */
function getNormalizedDir(sourceFile: string): string {
  const normalized = normalizePath(sourceFile)
  const lastSlash = normalized.lastIndexOf('/')
  return lastSlash >= 0 ? normalized.slice(0, lastSlash) : ''
}

/**
 * Normalize a file path relative to `Config.maindir` for consistent deduplication keys.
 * @param rawPath - Raw file path from finding or AST node.
 * @returns {string} Canonical project-relative path.
 */
function toCanonicalRelativePath(rawPath: string): string {
  const norm = normalizePath(rawPath)
  const mainDir = Config.maindir ? normalizePath(String(Config.maindir)).replace(/\/$/, '') : ''
  if (mainDir && norm.startsWith(`${mainDir}/`)) {
    return norm.slice(mainDir.length + 1)
  }
  return norm.replace(/^\/+/, '')
}

/**
 * Strip YASA copy/clone/nested tags from a qualified symbol ID.
 * @param qid - Raw qualified symbol ID.
 * @returns {string} Cleaned qualified symbol ID.
 */
function stripCopyCloneTags(qid: string): string {
  return qid.replace(COPY_CLONE_TAG_REGEX, '')
}

/**
 * Determine whether a symbolic value originates from local project AST rather than an external library.
 * @param val - Symbolic value to inspect.
 * @returns {boolean} True when backed by local project code.
 */
function isLocalProjectSymbol(val: SymbolicValueLike | undefined): boolean {
  if (!val) return true
  return val.vtype === 'fclos' || Boolean(val.ast?.node) || val.node_module === false
}

/**
 * Determine whether a client receiver value represents a local class or function definition.
 * @param receiver - Receiver symbolic value.
 * @returns {boolean} True when local definition.
 */
function isLocalClientReceiver(receiver: SymbolicValueLike | undefined): boolean {
  if (!receiver || receiver.vtype === 'fclos') return true
  const astType = receiver.ast?.node?.type
  return astType === 'ClassDefinition' || astType === 'FunctionDefinition'
}

/**
 * Flatten a MemberAccess chain into a dotted identifier string.
 * @param node - AST expression node.
 * @returns {string} Dotted name or empty string when dynamic.
 */
function getDottedAstName(node: AstNodeLike | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  if (node.type === 'MemberAccess' && typeof node.property?.name === 'string') {
    const prefix = getDottedAstName(node.object)
    return prefix ? `${prefix}.${node.property.name}` : ''
  }
  return ''
}

/**
 * Build candidate importing-module prefixes for a source file.
 * @param sourceFile - Source file path.
 * @returns {Set<string>} Valid module prefix strings without `<global>.`.
 */
function getFileModulePrefixes(sourceFile: string | undefined): Set<string> {
  const prefixes = new Set<string>()
  if (!sourceFile) return prefixes
  const rel = toCanonicalRelativePath(sourceFile).replace(/\.py$/, '')
  if (!rel) return prefixes
  const dotted = rel.replace(/\//g, '.')
  prefixes.add(dotted)
  const parts = dotted.split('.')
  const baseName = parts[parts.length - 1]
  if (baseName) prefixes.add(baseName)
  return prefixes
}

/**
 * Match a qualified ID against `<global>.(syslib_from.|<fileMod>.)?<suffix>`.
 * @param cleanQid - Cleaned qualified symbol ID.
 * @param suffix - Expected module/symbol suffix.
 * @param sourceFile - Source file path containing the call.
 * @returns {boolean} True when matched.
 */
function matchesExternalSymbol(cleanQid: string, suffix: string, sourceFile: string | undefined): boolean {
  if (cleanQid === `<global>.${suffix}` || cleanQid === `<global>.syslib_from.${suffix}`) return true
  if (!cleanQid.startsWith('<global>.') || !cleanQid.endsWith(`.${suffix}`)) return false
  const middle = cleanQid.slice('<global>.'.length, cleanQid.length - suffix.length - 1)
  return Boolean(middle && getFileModulePrefixes(sourceFile).has(middle))
}

/**
 * Record a package-level shadow when a file is `pkg/__init__.py` or `urllib/request.py`.
 * @param dir - Normalized parent directory path.
 * @param base - File basename.
 * @param addShadow - Callback registering a shadowed module directory.
 * @returns {void}
 */
function recordPackageShadow(dir: string, base: string, addShadow: (modName: string, targetDir: string) => void): void {
  if (base !== '__init__.py' && base !== 'request.py') return
  const parentSlash = dir.lastIndexOf('/')
  const parentBase = parentSlash >= 0 ? dir.slice(parentSlash + 1) : dir
  const parentDir = parentSlash >= 0 ? dir.slice(0, parentSlash) : ''
  if (SHADOWABLE_TOP_MODULES.has(parentBase)) addShadow(parentBase, parentDir)
}

/**
 * Collect local project files/packages that shadow tracked HTTP client modules per directory.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map from module name to normalized parent directory paths.
 */
function collectLocalShadowedModules(fileManager: Record<string, unknown>): Map<string, Set<string>> {
  const shadowed = new Map<string, Set<string>>()
  const addShadow = (modName: string, dir: string): void => {
    const dirs = shadowed.get(modName) ?? new Set<string>()
    dirs.add(dir)
    shadowed.set(modName, dirs)
  }

  for (const filename of Object.keys(fileManager || {})) {
    const normalized = normalizePath(filename)
    const lastSlash = normalized.lastIndexOf('/')
    const dir = lastSlash >= 0 ? normalized.slice(0, lastSlash) : ''
    const base = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized
    if (!base.endsWith('.py')) continue
    const modName = base.slice(0, -3)
    if (SHADOWABLE_TOP_MODULES.has(modName)) addShadow(modName, dir)
    recordPackageShadow(dir, base, addShadow)
  }
  return shadowed
}

/**
 * Check whether a top-level module name is shadowed by a local file/package in the same directory.
 * @param moduleName - Module name (`requests`, `urllib`, `httpx`, `aiohttp`).
 * @param sourceFile - Source file path.
 * @param shadowedModules - Collected shadowed module map.
 * @returns {boolean} True when shadowed.
 */
function isModuleShadowed(
  moduleName: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): boolean {
  if (!sourceFile) return false
  const dirs = shadowedModules.get(moduleName)
  return Boolean(dirs && dirs.has(getNormalizedDir(sourceFile)))
}

/**
 * Register `from urllib...` imports into `FileImportInfo`.
 * @param info - Import accumulator.
 * @param fromVal - Module path.
 * @param importedName - Imported symbol name.
 * @param localName - Local binding name.
 * @returns {void}
 */
function recordUrllibFromImport(info: FileImportInfo, fromVal: string, importedName: string, localName: string): void {
  if (fromVal === 'urllib') {
    if (importedName === 'request') info.urllibRequestAliases.add(localName)
    if (importedName === 'parse') info.urllibParseAliases.add(localName)
    return
  }
  if (fromVal === URLLIB_REQUEST_MOD && ['urlopen', 'urlretrieve', 'Request'].includes(importedName)) {
    info.urllibRequestFuncs.set(localName, importedName)
    return
  }
  if (fromVal !== URLLIB_PARSE_MOD) return
  if (importedName === 'urlparse') info.urlparseNames.add(localName)
  if (importedName === 'quote') info.quoteNames.add(localName)
  if (importedName === 'quote_plus') info.quotePlusNames.add(localName)
}

/**
 * Register `from requests ...` or `from httpx ...` imports into `FileImportInfo`.
 * @param info - Import accumulator.
 * @param fromVal - Module path (`requests` or `httpx`).
 * @param importedName - Imported symbol name.
 * @param localName - Local binding name.
 * @returns {void}
 */
function recordRequestsOrHttpxImport(
  info: FileImportInfo,
  fromVal: string,
  importedName: string,
  localName: string
): void {
  if (fromVal === 'requests') {
    if (HTTP_METHODS.has(importedName)) info.requestsFuncs.set(localName, importedName)
    if (importedName === 'Session' || importedName === 'session') info.requestsSessionCtors.add(localName)
    return
  }
  if (fromVal === 'httpx') {
    if (HTTP_METHODS.has(importedName)) info.httpxFuncs.set(localName, importedName)
    if (importedName === 'Client' || importedName === 'AsyncClient') info.httpxClientCtors.set(localName, importedName)
  }
}

/**
 * Register `from requests/httpx/aiohttp/ipaddress/uuid ...` imports into `FileImportInfo`.
 * @param info - Import accumulator.
 * @param fromVal - Module path.
 * @param importedName - Imported symbol name.
 * @param localName - Local binding name.
 * @returns {void}
 */
function recordClientFromImport(info: FileImportInfo, fromVal: string, importedName: string, localName: string): void {
  if (fromVal === 'ipaddress' && importedName === 'ip_address') info.ipAddressNames.add(localName)
  if (fromVal === 'uuid' && importedName === 'UUID') info.uuidCtorNames.add(localName)
  if (fromVal === 'aiohttp' && importedName === 'ClientSession') info.aiohttpSessionCtors.add(localName)
  recordRequestsOrHttpxImport(info, fromVal, importedName, localName)
}

/**
 * Register a `from <mod> import <name> as <local>` binding into `FileImportInfo`.
 * @param info - Import accumulator for a single file.
 * @param fromVal - Module path string from `ImportExpression.from`.
 * @param importedName - Original imported symbol name.
 * @param localName - Local bound identifier name.
 * @returns {void}
 */
function recordFromImport(info: FileImportInfo, fromVal: string, importedName: string, localName: string): void {
  recordUrllibFromImport(info, fromVal, importedName, localName)
  recordClientFromImport(info, fromVal, importedName, localName)
}

/**
 * Register a bare `import <mod> as <local>` binding into `FileImportInfo`.
 * @param info - Import accumulator for a single file.
 * @param modName - Imported module name.
 * @param localName - Local bound identifier name.
 * @returns {void}
 */
function recordDirectImport(info: FileImportInfo, modName: string, localName: string): void {
  if (modName === URLLIB_REQUEST_MOD) info.urllibRequestAliases.add(localName)
  if (modName === URLLIB_PARSE_MOD) info.urllibParseAliases.add(localName)
  if (modName === 'ipaddress') info.ipaddressAliases.add(localName)
  if (modName === 'uuid') info.uuidAliases.add(localName)
  if (modName === 'requests') info.requestsAliases.add(localName)
  if (modName === 'httpx') info.httpxAliases.add(localName)
  if (modName === 'aiohttp') info.aiohttpAliases.add(localName)
}

/**
 * Extract the imported symbol name string from an `ImportExpression`.
 * @param init - `ImportExpression` AST node.
 * @returns {string | undefined} Symbol name if statically present.
 */
function extractImportedName(init: AstNodeLike): string | undefined {
  if (typeof init.imported?.name === 'string') return init.imported.name
  if (typeof init.imported?.value === 'string') return init.imported.value
  return undefined
}

/**
 * Parse top-level import declarations in a Python module `CompileUnit.body`.
 * @param body - Top-level AST statement list.
 * @returns {FileImportInfo} Resolved import alias tables.
 */
function collectFileImports(body: AstNodeLike[]): FileImportInfo {
  const info = createEmptyImportInfo()
  for (const stmt of body) {
    if (stmt?.type !== 'VariableDeclaration') continue
    const localName = stmt.id?.name
    const { init } = stmt
    if (typeof localName !== 'string' || init?.type !== 'ImportExpression') continue
    const fromVal = typeof init.from?.value === 'string' ? init.from.value : undefined
    const importedName = extractImportedName(init)
    if (!importedName) continue
    if (fromVal) recordFromImport(info, fromVal, importedName, localName)
    else recordDirectImport(info, importedName, localName)
  }
  return info
}

/**
 * Extract the AST argument node at a given positional index or keyword name on a `CallExpression`.
 * @param callNode - CallExpression AST node.
 * @param posIndex - Positional argument index.
 * @param kwName - Keyword argument name.
 * @returns {AstNodeLike | undefined} Matching AST argument expression node.
 */
function getAstArgExpr(callNode: AstNodeLike | undefined, posIndex: number, kwName: string): AstNodeLike | undefined {
  const astArgs = callNode?.arguments
  if (!Array.isArray(astArgs)) return undefined
  let positionalIdx = 0
  for (const arg of astArgs) {
    if (arg?.type === 'VariableDeclaration') {
      if (arg.id?.name === kwName) return arg.init
      continue
    }
    if (positionalIdx === posIndex) return arg
    positionalIdx++
  }
  return undefined
}

/**
 * Check whether an AST call matches an imported stdlib function or module member.
 * @param callee - CallExpression callee AST node.
 * @param directNames - Allowed direct imported function names.
 * @param moduleAliases - Allowed module alias names.
 * @param memberName - Expected member name on module aliases.
 * @param shadowed - Variable names shadowed locally.
 * @returns {boolean} True when verified.
 */
function isVerifiedStdlibCall(
  callee: AstNodeLike | undefined,
  directNames: Set<string>,
  moduleAliases: Set<string>,
  memberName: string,
  shadowed: Set<string>
): boolean {
  if (!callee) return false
  if (callee.type === 'Identifier' && typeof callee.name === 'string') {
    return directNames.has(callee.name) && !shadowed.has(callee.name)
  }
  if (callee.type === 'MemberAccess' && callee.property?.name === memberName) {
    const dotted = getDottedAstName(callee.object)
    const root = dotted.split('.')[0]
    return Boolean(dotted && moduleAliases.has(dotted) && !shadowed.has(root))
  }
  return false
}

/**
 * Check whether an AST call is a verified `urllib.parse.urlparse(expr)` call.
 * @param node - AST expression node.
 * @param imports - File import metadata.
 * @param shadowed - Locally shadowed names.
 * @returns {AstNodeLike | undefined} First argument expression when matched.
 */
function extractUrlparseArg(
  node: AstNodeLike | undefined,
  imports: FileImportInfo,
  shadowed: Set<string>
): AstNodeLike | undefined {
  if (node?.type !== 'CallExpression') return undefined
  if (!isVerifiedStdlibCall(node.callee, imports.urlparseNames, imports.urllibParseAliases, 'urlparse', shadowed)) {
    return undefined
  }
  return getAstArgExpr(node, 0, 'url')
}

/**
 * Check whether an AST call is a verified `ipaddress.ip_address(expr)` call.
 * @param node - AST expression node.
 * @param imports - File import metadata.
 * @param shadowed - Locally shadowed names.
 * @returns {AstNodeLike | undefined} First argument expression when matched.
 */
function extractIpAddressArg(
  node: AstNodeLike | undefined,
  imports: FileImportInfo,
  shadowed: Set<string>
): AstNodeLike | undefined {
  if (node?.type !== 'CallExpression') return undefined
  if (!isVerifiedStdlibCall(node.callee, imports.ipAddressNames, imports.ipaddressAliases, 'ip_address', shadowed)) {
    return undefined
  }
  return getAstArgExpr(node, 0, 'address')
}

/**
 * Check whether an AST call is a verified `urllib.request.Request(url, ...)` call.
 * @param node - AST expression node.
 * @param imports - File import metadata.
 * @param shadowed - Locally shadowed names.
 * @returns {string | undefined} Wrapped URL variable name when simple Identifier.
 */
function extractUrllibRequestUrlVar(
  node: AstNodeLike | undefined,
  imports: FileImportInfo,
  shadowed: Set<string>
): string | undefined {
  if (node?.type !== 'CallExpression') return undefined
  const directReqs = new Set<string>()
  for (const [k, v] of imports.urllibRequestFuncs) {
    if (v === 'Request') directReqs.add(k)
  }
  if (!isVerifiedStdlibCall(node.callee, directReqs, imports.urllibRequestAliases, 'Request', shadowed)) {
    return undefined
  }
  const arg0 = getAstArgExpr(node, 0, 'url')
  return arg0?.type === 'Identifier' && typeof arg0.name === 'string' ? arg0.name : undefined
}

/**
 * Resolve a `urllib.parse.quote` / `quote_plus` call and check whether `safe=""` is guaranteed.
 * Python `quote()` defaults to `safe="/"`; `quote_plus()` defaults to `safe=""` but still accepts
 * an explicit `safe` argument that can leave path/query delimiters unescaped.
 * @param node - AST call expression node.
 * @param imports - File import metadata.
 * @param shadowed - Locally shadowed names.
 * @returns {'safe' | 'default_slash' | 'unsafe_safe_arg' | 'none'} Sanitization status.
 */
function classifyQuoteCall(
  node: AstNodeLike,
  imports: FileImportInfo,
  shadowed: Set<string>
): 'safe' | 'default_slash' | 'unsafe_safe_arg' | 'none' {
  const isQuotePlus = isVerifiedStdlibCall(
    node.callee,
    imports.quotePlusNames,
    imports.urllibParseAliases,
    'quote_plus',
    shadowed
  )
  const isQuote = isVerifiedStdlibCall(node.callee, imports.quoteNames, imports.urllibParseAliases, 'quote', shadowed)
  if (!isQuotePlus && !isQuote) return 'none'
  const safeArg = getAstArgExpr(node, 1, 'safe')
  if (!safeArg) return isQuotePlus ? 'safe' : 'default_slash'
  if (safeArg.type === 'Literal' && safeArg.value === '') return 'safe'
  return isQuote ? 'default_slash' : 'unsafe_safe_arg'
}

/**
 * Determine whether an AST expression produces a guaranteed single-path-segment-safe value.
 * @param node - AST expression node.
 * @param imports - File import metadata.
 * @param safeSegmentVars - Variables previously assigned safe segment expressions.
 * @param shadowed - Locally shadowed names.
 * @returns {boolean} True when safe as a URL path/query segment.
 */
function isSafePathSegmentExpr(
  node: AstNodeLike | undefined,
  imports: FileImportInfo,
  safeSegmentVars: Set<string>,
  shadowed: Set<string>
): boolean {
  if (!node) return false
  if (node.type === 'Literal') return true
  if (node.type === 'Identifier' && typeof node.name === 'string') return safeSegmentVars.has(node.name)
  if (node.type !== 'CallExpression') return false
  if (
    node.callee?.type === 'Identifier' &&
    typeof node.callee.name === 'string' &&
    SAFE_SEGMENT_BUILTINS.has(node.callee.name) &&
    !shadowed.has(node.callee.name)
  ) {
    return true
  }
  if (isVerifiedStdlibCall(node.callee, imports.uuidCtorNames, imports.uuidAliases, 'UUID', shadowed)) return true
  if (node.callee?.type === 'Identifier' && node.callee.name === 'str' && !shadowed.has('str')) {
    return isSafePathSegmentExpr(getAstArgExpr(node, 0, 'object'), imports, safeSegmentVars, shadowed)
  }
  return classifyQuoteCall(node, imports, shadowed) === 'safe'
}

/**
 * Resolve an expression (possibly through `parsedAliases` or `urlparse(...)`) to a target URL variable name.
 * @param expr - AST expression representing a URL or hostname source.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {string | undefined} Target URL variable name when resolvable.
 */
function resolveUrlVarFromHostnameSource(
  expr: AstNodeLike | undefined,
  facts: GuardFacts,
  imports: FileImportInfo
): string | undefined {
  if (!expr) return undefined
  if (expr.type === 'Identifier' && typeof expr.name === 'string') {
    if (facts.parsedAliases.has(expr.name)) return facts.parsedAliases.get(expr.name)
    return undefined
  }
  const urlparseArg = extractUrlparseArg(expr, imports, facts.shadowedVars)
  if (urlparseArg?.type === 'Identifier' && typeof urlparseArg.name === 'string') return urlparseArg.name
  return undefined
}

/**
 * Resolve an expression representing a hostname or parsed object to its originating URL variable.
 * @param expr - AST expression node.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {string | undefined} Originating URL variable name.
 */
function resolveUrlVarFromHostOrUrl(
  expr: AstNodeLike | undefined,
  facts: GuardFacts,
  imports: FileImportInfo
): string | undefined {
  if (!expr) return undefined
  if (expr.type === 'Identifier' && typeof expr.name === 'string') {
    return facts.hostAliases.get(expr.name) ?? expr.name
  }
  if (expr.type === 'MemberAccess' && expr.property?.name === 'hostname') {
    return resolveUrlVarFromHostnameSource(expr.object, facts, imports)
  }
  return undefined
}

/**
 * Check whether an AST node is a non-empty string literal.
 * @param node - AST node to inspect.
 * @returns {boolean} True when non-empty static string literal.
 */
function isNonEmptyStringLiteral(node: AstNodeLike | undefined): boolean {
  return node?.type === 'Literal' && typeof node.value === 'string' && node.value.trim().length > 0
}

/**
 * Check whether an `ObjectExpression` represents a non-empty Python static string set/list/dict.
 * List/set entries use numeric keys with string values; dict entries use string keys.
 * @param expr - `ObjectExpression` AST node.
 * @returns {boolean} True when every membership element is a non-empty string literal.
 */
function isStaticStringObjectExpr(expr: AstNodeLike): boolean {
  const props = expr.properties ?? []
  if (props.length === 0) return false
  const isSequence = props.every((p) => p?.key?.type === 'Literal' && typeof p.key.value === 'number')
  if (isSequence) return props.every((p) => isNonEmptyStringLiteral(p?.value))
  return props.every((p) => isNonEmptyStringLiteral(p?.key))
}

/**
 * Verify whether an AST expression is a non-empty static collection of string hostnames.
 * @param expr - AST expression node.
 * @param shadowed - Locally shadowed names.
 * @returns {boolean} True only for provably static non-empty string collections.
 */
function isStaticStringCollection(expr: AstNodeLike | undefined, shadowed: Set<string>): boolean {
  if (!expr) return false
  if (expr.type === 'TupleExpression' || expr.type === 'ArrayExpression') {
    const elems = expr.elements ?? []
    return elems.length > 0 && elems.every((el) => isNonEmptyStringLiteral(el))
  }
  if (expr.type === 'ObjectExpression') return isStaticStringObjectExpr(expr)
  if (
    expr.type === 'CallExpression' &&
    expr.callee?.type === 'Identifier' &&
    typeof expr.callee.name === 'string' &&
    STATIC_COLLECTION_CTORS.has(expr.callee.name) &&
    !shadowed.has(expr.callee.name)
  ) {
    return isStaticStringCollection(getAstArgExpr(expr, 0, 'iterable'), shadowed)
  }
  return false
}

/**
 * Check whether an allowlist RHS is backed by a verified static non-empty string collection.
 * Never trusts variable names alone.
 * @param rhs - Right-hand side of `in` / `not in`.
 * @param facts - Active guard facts.
 * @returns {boolean} True when provably a static non-empty string allowlist.
 */
function isAllowlistRhs(rhs: AstNodeLike | undefined, facts: GuardFacts): boolean {
  if (!rhs) return false
  if (rhs.type === 'Identifier' && typeof rhs.name === 'string') {
    return facts.trustedAllowlists.has(rhs.name)
  }
  return isStaticStringCollection(rhs, facts.shadowedVars)
}

/**
 * Create an empty `GuardBranchResult`.
 * @returns {GuardBranchResult} Empty branch result.
 */
function createEmptyBranchResult(): GuardBranchResult {
  return { positive: new Set(), negative: new Set(), posIpDenied: new Map(), negIpDenied: new Map() }
}

/**
 * Merge two `Map<string, Set<string>>` records by unioning per-key flag sets.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, Set<string>>} Merged flag map.
 */
function unionFlagMaps(a: Map<string, Set<string>>, b: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  for (const [k, v] of a) out.set(k, new Set(v))
  for (const [k, v] of b) {
    const existing = out.get(k) ?? new Set<string>()
    for (const item of v) existing.add(item)
    out.set(k, existing)
  }
  return out
}

/**
 * Intersect two `Map<string, Set<string>>` records by intersecting per-key flag sets.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, Set<string>>} Common flag map.
 */
function intersectFlagMaps(a: Map<string, Set<string>>, b: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  for (const [k, v] of a) {
    const other = b.get(k)
    if (!other) continue
    const common = intersectSets(v, other)
    if (common.size > 0) out.set(k, common)
  }
  return out
}

/**
 * Collect any variable name that is mutated in-place (via mutating method call or subscript write)
 * within an AST expression subtree.
 * @param expr - AST expression node.
 * @param out - Accumulator set of mutated variable names.
 * @returns {void}
 */
function collectMutatedNamesInExpr(expr: AstNodeLike | undefined, out: Set<string>): void {
  if (!expr || typeof expr !== 'object') return
  if (
    expr.type === 'CallExpression' &&
    expr.callee?.type === 'MemberAccess' &&
    expr.callee.object?.type === 'Identifier' &&
    typeof expr.callee.object.name === 'string' &&
    typeof expr.callee.property?.name === 'string' &&
    MUTATING_COLLECTION_METHODS.has(expr.callee.property.name)
  ) {
    out.add(expr.callee.object.name)
  }
  collectMutatedNamesInExpr(expr.left, out)
  collectMutatedNamesInExpr(expr.right, out)
  collectMutatedNamesInExpr(expr.object, out)
  collectMutatedNamesInExpr(expr.argument, out)
  collectMutatedNamesInExpr(expr.init, out)
  collectMutatedNamesInExpr(expr.expression, out)
  collectMutatedNamesInExpr(expr.test, out)
  if (expr.type === 'CallExpression') {
    for (const arg of expr.arguments ?? []) {
      collectMutatedNamesInExpr(arg?.type === 'VariableDeclaration' ? arg.init : arg, out)
    }
  }
}

/**
 * Record an undirected alias edge between two collection variable names for mutation propagation.
 * @param edges - Undirected alias adjacency map.
 * @param a - First variable name.
 * @param b - Second variable name.
 * @returns {void}
 */
function addAliasEdge(edges: Map<string, Set<string>>, a: string, b: string): void {
  const setA = edges.get(a) ?? new Set<string>()
  setA.add(b)
  edges.set(a, setA)
  const setB = edges.get(b) ?? new Set<string>()
  setB.add(a)
  edges.set(b, setB)
}

/**
 * Propagate instability across all connected collection aliases.
 * @param unstable - Mutable set of unstable variable names.
 * @param edges - Undirected alias adjacency map.
 * @returns {void}
 */
function propagateUnstableAliases(unstable: Set<string>, edges: Map<string, Set<string>>): void {
  const queue = [...unstable]
  while (queue.length > 0) {
    const current = queue.pop() as string
    for (const neighbor of edges.get(current) ?? []) {
      if (!unstable.has(neighbor)) {
        unstable.add(neighbor)
        queue.push(neighbor)
      }
    }
  }
}

/**
 * Normalize a statement container into a flat statement array.
 * @param block - AST block node or statement array.
 * @returns {AstNodeLike[]} Child statements.
 */
function getBlockStatements(block: AstNodeLike | AstNodeLike[] | undefined): AstNodeLike[] {
  if (!block) return []
  if (Array.isArray(block)) return block
  if (block.type === 'ScopedStatement' && Array.isArray(block.body)) return block.body
  if (block.type === 'Sequence' && Array.isArray(block.expressions)) return block.expressions
  return [block]
}

/**
 * Record any `global` declaration or local binding from a single statement node.
 * @param stmt - Statement AST node inside a function body.
 * @param locals - Accumulator for local variable names.
 * @param globals - Accumulator for `global` declared names.
 * @returns {void}
 */
function collectStmtScopeNames(stmt: AstNodeLike | undefined, locals: Set<string>, globals: Set<string>): void {
  if (!stmt) return
  if (stmt.type === 'Sequence') {
    for (const expr of stmt.expressions ?? []) {
      if (expr?.type === 'VariableDeclaration' && expr.init === null && typeof expr.id === 'string') {
        globals.add(expr.id)
      }
    }
    return
  }
  if (stmt.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier' && typeof stmt.left.name === 'string') {
    locals.add(stmt.left.name)
    return
  }
  if ((stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') && typeof stmt.id?.name === 'string') {
    locals.add(stmt.id.name)
  }
}

/**
 * Collect names explicitly declared `global` or locally bound (parameters/defs/plain assignments)
 * inside a Python function body so unrelated local variables do not poison module-level allowlists.
 * @param fnNode - `FunctionDefinition` or `ClassDefinition` AST node.
 * @returns {{ locals: Set<string>; globals: Set<string> }} Local and global variable sets.
 */
function collectFunctionScopeNames(fnNode: AstNodeLike): { locals: Set<string>; globals: Set<string> } {
  const locals = new Set<string>()
  const globals = new Set<string>()
  for (const param of fnNode.parameters ?? []) {
    if (typeof param?.id?.name === 'string') locals.add(param.id.name)
  }
  for (const stmt of getBlockStatements(fnNode.body)) collectStmtScopeNames(stmt, locals, globals)
  for (const g of globals) locals.delete(g)
  return { locals, globals }
}

/**
 * Mark all module roots referenced by a local alias (or the name itself when visible) unstable.
 * @param name - Mutated identifier or receiver name.
 * @param unstable - Set of unstable module-level names.
 * @param isTopLevel - Whether executing at module top level.
 * @param fnLocals - Local names of the enclosing function.
 * @param fnGlobals - Names declared `global` in the enclosing function.
 * @param localToModule - Map from local aliases to sets of possible module-level binding roots.
 * @returns {void}
 */
function markMutatedNameUnstable(
  name: string,
  unstable: Set<string>,
  isTopLevel: boolean,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>
): void {
  const aliasedRoots = localToModule.get(name)
  if (aliasedRoots && aliasedRoots.size > 0) {
    for (const root of aliasedRoots) unstable.add(root)
    return
  }
  if (isTopLevel || !fnLocals.has(name) || fnGlobals.has(name)) unstable.add(name)
}

/**
 * Mark an expression's mutated receiver names unstable when visible at module scope.
 * @param expr - AST expression node to inspect.
 * @param unstable - Set of unstable module-level names.
 * @param isTopLevel - Whether executing at module top level.
 * @param fnLocals - Local names of the enclosing function.
 * @param fnGlobals - Names declared `global` in the enclosing function.
 * @param localToModule - Map from local aliases to sets of possible module-level binding roots.
 * @returns {void}
 */
function recordVisibleMutations(
  expr: AstNodeLike | undefined,
  unstable: Set<string>,
  isTopLevel: boolean,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>
): void {
  const mutated = new Set<string>()
  collectMutatedNamesInExpr(expr, mutated)
  for (const name of mutated) {
    markMutatedNameUnstable(name, unstable, isTopLevel, fnLocals, fnGlobals, localToModule)
  }
}

/**
 * Merge or replace possible module-level roots recorded for a local alias.
 * @param localToModule - Mutable map from local alias name to possible module-level root bindings.
 * @param lhsName - Local alias variable name being assigned.
 * @param newRoots - Possible module-level root names referenced by the right-hand side.
 * @param isConditional - Whether executing inside a nested branch/loop (union instead of replace).
 * @returns {void}
 */
function applyLocalAliasRoots(
  localToModule: Map<string, Set<string>>,
  lhsName: string,
  newRoots: Iterable<string>,
  isConditional: boolean
): void {
  const target = isConditional ? (localToModule.get(lhsName) ?? new Set<string>()) : new Set<string>()
  for (const root of newRoots) target.add(root)
  if (target.size > 0) localToModule.set(lhsName, target)
}

/**
 * Update the per-function map linking local aliases to sets of shared module-level bindings.
 * Replaces roots on unconditional assignments, unions roots on conditional assignments,
 * and detaches the alias when unconditionally rebound to an independent expression.
 * @param stmt - `AssignmentExpression` AST node inside a function.
 * @param fnLocals - Function-local variable names.
 * @param fnGlobals - Names declared `global` in the function.
 * @param localToModule - Mutable map from local alias name to sets of module-level root bindings.
 * @param isConditional - Whether executing inside a nested branch/loop.
 * @returns {void}
 */
function updateLocalToModuleAlias(
  stmt: AstNodeLike,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>,
  isConditional: boolean
): void {
  const lhsName = stmt.left?.name
  if (typeof lhsName !== 'string') return
  if (stmt.right?.type === 'Identifier' && typeof stmt.right.name === 'string') {
    const rhsName = stmt.right.name
    const rhsRoots = localToModule.get(rhsName)
    if (rhsRoots && rhsRoots.size > 0) {
      applyLocalAliasRoots(localToModule, lhsName, rhsRoots, isConditional)
      return
    }
    if (!fnLocals.has(rhsName) || fnGlobals.has(rhsName)) {
      applyLocalAliasRoots(localToModule, lhsName, [rhsName], isConditional)
      return
    }
  }
  if (!isConditional) localToModule.delete(lhsName)
}

/**
 * Record an assignment statement's target for module-level allowlist stability tracking.
 * Distinguishes unrelated local assignments from module-level bindings, tracks module alias edges,
 * and maps function-local aliases back to any shared module-level allowlist they reference.
 * @param stmt - `AssignmentExpression` AST node.
 * @param assignCounts - Top-level assignment count map.
 * @param unstable - Names proven mutated or rebound at module scope.
 * @param aliasEdges - Undirected alias adjacency map for in-place mutation linkage.
 * @param isTopLevel - Whether executing at module top level.
 * @param fnLocals - Function-local names when inside a nested scope.
 * @param fnGlobals - Names declared `global` inside the enclosing function.
 * @param localToModule - Map from local aliases to shared module-level binding roots.
 * @param isConditional - Whether inside a nested branch/loop within the function.
 * @returns {void}
 */
/**
 * Record an identifier assignment target for stability tracking.
 * @param stmt - `AssignmentExpression` AST node with an identifier LHS.
 * @param assignCounts - Top-level assignment count map.
 * @param unstable - Names proven mutated or rebound at module scope.
 * @param aliasEdges - Undirected alias adjacency map.
 * @param isTopLevel - Whether executing at module top level.
 * @param fnLocals - Function-local variable names.
 * @param fnGlobals - Names declared `global` in the function.
 * @param localToModule - Map from local aliases to shared module-level binding roots.
 * @param isConditional - Whether inside a nested branch/loop within the function.
 * @returns {void}
 */
function recordIdentifierAssignStability(
  stmt: AstNodeLike,
  assignCounts: Map<string, number>,
  unstable: Set<string>,
  aliasEdges: Map<string, Set<string>>,
  isTopLevel: boolean,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>,
  isConditional: boolean
): void {
  const lhsName = stmt.left?.name as string
  if (isTopLevel) {
    assignCounts.set(lhsName, (assignCounts.get(lhsName) ?? 0) + 1)
    if (stmt.right?.type === 'Identifier' && typeof stmt.right.name === 'string') {
      addAliasEdge(aliasEdges, lhsName, stmt.right.name)
    }
    return
  }
  if (fnGlobals.has(lhsName)) unstable.add(lhsName)
  else updateLocalToModuleAlias(stmt, fnLocals, fnGlobals, localToModule, isConditional)
}

/**
 * Record module-level allowlist stability impacts from an assignment statement.
 * @param stmt - Assignment AST node to inspect.
 * @param assignCounts - Module-level assignment counts by identifier name.
 * @param unstable - Set of module binding names invalidated by mutation or reassignment.
 * @param aliasEdges - Alias graph connecting module bindings.
 * @param isTopLevel - True when scanning module top-level statements.
 * @param fnLocals - Local variable names declared in the enclosing function.
 * @param fnGlobals - Global variable names declared in the enclosing function.
 * @param localToModule - Active mapping from function-local aliases to module binding roots.
 * @param isConditional - True when inside a conditional or nested control-flow branch.
 */
function recordAssignmentStability(
  stmt: AstNodeLike,
  assignCounts: Map<string, number>,
  unstable: Set<string>,
  aliasEdges: Map<string, Set<string>>,
  isTopLevel: boolean,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>,
  isConditional: boolean
): void {
  recordVisibleMutations(stmt.right, unstable, isTopLevel, fnLocals, fnGlobals, localToModule)
  if (stmt.left?.type === 'Identifier' && typeof stmt.left.name === 'string') {
    recordIdentifierAssignStability(
      stmt,
      assignCounts,
      unstable,
      aliasEdges,
      isTopLevel,
      fnLocals,
      fnGlobals,
      localToModule,
      isConditional
    )
    return
  }
  const objName = stmt.left?.type === 'MemberAccess' ? stmt.left.object?.name : undefined
  if (stmt.left?.object?.type !== 'Identifier' || typeof objName !== 'string') return
  markMutatedNameUnstable(objName, unstable, isTopLevel, fnLocals, fnGlobals, localToModule)
}

/**
 * Collect child blocks of a `TryStatement` for allowlist stability scanning.
 * @param stmt - `TryStatement` AST node.
 * @returns {Array<{ stmts: AstNodeLike[]; topLevel: boolean }>} Non-top-level child blocks.
 */
function collectTryChildBlocks(stmt: AstNodeLike): Array<{ stmts: AstNodeLike[]; topLevel: boolean }> {
  const blocks: Array<{ stmts: AstNodeLike[]; topLevel: boolean }> = [
    { stmts: getBlockStatements(stmt.body), topLevel: false },
  ]
  for (const h of stmt.handlers ?? []) {
    blocks.push({ stmts: getBlockStatements(h.body), topLevel: false })
  }
  if (stmt.finalizer) blocks.push({ stmts: getBlockStatements(stmt.finalizer), topLevel: false })
  return blocks
}

/**
 * Collect direct child statement blocks to scan recursively for allowlist stability.
 * @param stmt - Compound statement AST node.
 * @param unstable - Set of unstable variable names.
 * @param isTopLevel - Whether currently at module top level.
 * @returns {Array<{ stmts: AstNodeLike[]; topLevel: boolean }>} Child blocks with scope flags.
 */
function getStabilityChildBlocks(
  stmt: AstNodeLike,
  unstable: Set<string>,
  isTopLevel: boolean
): Array<{ stmts: AstNodeLike[]; topLevel: boolean }> {
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    if (isTopLevel && typeof stmt.id?.name === 'string') unstable.add(stmt.id.name)
    return [{ stmts: getBlockStatements(stmt.body), topLevel: false }]
  }
  if (stmt.type === 'Sequence' || stmt.type === 'ScopedStatement') {
    return [{ stmts: getBlockStatements(stmt), topLevel: isTopLevel }]
  }
  if (stmt.type === 'IfStatement') {
    collectMutatedNamesInExpr(stmt.test, unstable)
    const blocks = [{ stmts: getBlockStatements(stmt.consequent), topLevel: false }]
    const alt = stmt.alternative ?? stmt.alternate
    if (alt) blocks.push({ stmts: getBlockStatements(alt), topLevel: false })
    return blocks
  }
  if (stmt.type === 'TryStatement') return collectTryChildBlocks(stmt)
  if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
    return [{ stmts: getBlockStatements(stmt.body), topLevel: false }]
  }
  return []
}

/**
 * Scan a statement subtree for any reassignment, subscript write, or mutating collection call.
 * @param stmts - Statement array.
 * @param assignCounts - Top-level assignment count map (only incremented when `isTopLevel` is true).
 * @param unstable - Names proven mutated or rebound after initial binding.
 * @param aliasEdges - Undirected alias adjacency map for in-place mutation propagation.
 * @param isTopLevel - Whether scanning module top-level statements.
 * @param fnLocals - Function-local variable names when inside a nested scope.
 * @param fnGlobals - Names declared `global` inside the enclosing function.
 * @param localToModule - Per-function map from local aliases to shared module bindings.
 * @param isConditional - Whether scanning a conditional/loop child block inside a function.
 * @returns {void}
 */
/**
 * Derive nested scope metadata for a compound statement during stability scanning.
 * @param stmt - Compound statement AST node.
 * @param fnLocals - Enclosing function local variable names.
 * @param fnGlobals - Enclosing function global variable names.
 * @param localToModule - Enclosing local-to-module alias map.
 * @param isConditional - Enclosing conditional flag.
 * @returns {{ locals: Set<string>; globals: Set<string>; aliasMap: Map<string, Set<string>>; conditional: boolean }} Child context.
 */
function deriveChildStabilityScope(
  stmt: AstNodeLike,
  fnLocals: Set<string>,
  fnGlobals: Set<string>,
  localToModule: Map<string, Set<string>>,
  isConditional: boolean
): { locals: Set<string>; globals: Set<string>; aliasMap: Map<string, Set<string>>; conditional: boolean } {
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    const scopeNames = collectFunctionScopeNames(stmt)
    return { ...scopeNames, aliasMap: new Map<string, Set<string>>(), conditional: false }
  }
  return {
    locals: fnLocals,
    globals: fnGlobals,
    aliasMap: localToModule,
    conditional: isConditional || stmt.type !== 'Sequence',
  }
}

/**
 * Scan statements to track module-level allowlist reassignment, aliasing, and in-place mutations.
 * @param stmts - Statement list to walk.
 * @param assignCounts - Module-level assignment counts by identifier name.
 * @param unstable - Set of module binding names invalidated by mutation or reassignment.
 * @param aliasEdges - Alias graph connecting module bindings.
 * @param isTopLevel - True when scanning module top-level statements.
 * @param fnLocals - Local variable names declared in the enclosing function.
 * @param fnGlobals - Global variable names declared in the enclosing function.
 * @param localToModule - Active mapping from function-local aliases to module binding roots.
 * @param isConditional - True when inside a conditional or nested control-flow branch.
 */
function scanModuleAllowlistStability(
  stmts: AstNodeLike[],
  assignCounts: Map<string, number>,
  unstable: Set<string>,
  aliasEdges: Map<string, Set<string>>,
  isTopLevel: boolean,
  fnLocals: Set<string> = new Set(),
  fnGlobals: Set<string> = new Set(),
  localToModule: Map<string, Set<string>> = new Map(),
  isConditional: boolean = false
): void {
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (stmt.type === 'AssignmentExpression') {
      recordAssignmentStability(
        stmt,
        assignCounts,
        unstable,
        aliasEdges,
        isTopLevel,
        fnLocals,
        fnGlobals,
        localToModule,
        isConditional
      )
      continue
    }
    if (stmt.type === 'ExpressionStatement' || stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') {
      recordVisibleMutations(stmt.expression ?? stmt.argument, unstable, isTopLevel, fnLocals, fnGlobals, localToModule)
      continue
    }
    const nextScope = deriveChildStabilityScope(stmt, fnLocals, fnGlobals, localToModule, isConditional)
    for (const child of getStabilityChildBlocks(stmt, unstable, isTopLevel)) {
      scanModuleAllowlistStability(
        child.stmts,
        assignCounts,
        unstable,
        aliasEdges,
        child.topLevel,
        nextScope.locals,
        nextScope.globals,
        nextScope.aliasMap,
        nextScope.conditional
      )
    }
  }
}

/**
 * Compute module-level allowlist names assigned once to a static non-empty string collection
 * and never reassigned or mutated (directly or via alias) at module scope.
 * @param body - Top-level `CompileUnit.body` statements.
 * @returns {{ stable: Set<string>; unstable: Set<string> }} Stable and unstable module allowlist names.
 */
function collectStableModuleAllowlists(body: AstNodeLike[]): { stable: Set<string>; unstable: Set<string> } {
  const assignCounts = new Map<string, number>()
  const unstable = new Set<string>()
  const aliasEdges = new Map<string, Set<string>>()
  scanModuleAllowlistStability(body, assignCounts, unstable, aliasEdges, true)
  for (const [name, count] of assignCounts) {
    if (count > 1) unstable.add(name)
  }
  propagateUnstableAliases(unstable, aliasEdges)
  const stable = new Set<string>()
  const shadowed = new Set<string>()
  for (const stmt of body) {
    if (
      stmt?.type !== 'AssignmentExpression' ||
      stmt.left?.type !== 'Identifier' ||
      typeof stmt.left.name !== 'string'
    ) {
      continue
    }
    const varName = stmt.left.name
    if (assignCounts.get(varName) !== 1 || unstable.has(varName)) continue
    if (isStaticStringCollection(stmt.right, shadowed)) stable.add(varName)
  }
  return { stable, unstable }
}

/**
 * Promote any URL variable whose denied IP flags cover both `is_private` and `is_loopback`
 * into the validated variable set.
 * Note: This combined deny-flag check is a checker-recognized heuristic and is not strictly
 * equivalent to `ip.is_global` across all Python versions and special address ranges;
 * `ip.is_global` is recommended for stricter validation.
 * @param base - Existing validated variable set.
 * @param deniedFlags - Map from URL variable name to denied IP flags.
 * @returns {Set<string>} Promoted validated variable set.
 */
function promoteIpFlags(base: Set<string>, deniedFlags: Map<string, Set<string>>): Set<string> {
  const out = new Set(base)
  for (const [urlVar, flags] of deniedFlags) {
    if (flags.has('is_private') && flags.has('is_loopback')) out.add(urlVar)
  }
  return out
}

/**
 * Check whether an AST node represents a hostname member access or tracked host alias.
 * @param left - Left-hand side AST expression.
 * @param facts - Active guard facts.
 * @returns {boolean} True when the expression represents a hostname.
 */
function isHostnameComparisonTarget(left: AstNodeLike | undefined, facts: GuardFacts): boolean {
  if (left?.type === 'MemberAccess' && left.property?.name === 'hostname') return true
  return left?.type === 'Identifier' && typeof left.name === 'string' && facts.hostAliases.has(left.name)
}

/**
 * Extract validated URL variables from a hostname comparison (`parsed.hostname in ALLOWED_HOSTS` / `== "host"`).
 * @param test - Comparison `BinaryExpression` AST node.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {GuardBranchResult} Positive and negative validated variable sets.
 */
function extractHostnameGuard(test: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): GuardBranchResult {
  const empty = createEmptyBranchResult()
  if (!isHostnameComparisonTarget(test.left, facts)) return empty
  const urlVar = resolveUrlVarFromHostOrUrl(test.left, facts, imports)
  if (!urlVar) return empty
  const op = test.operator
  const isStringLit = isNonEmptyStringLiteral(test.right)
  if ((op === 'in' && isAllowlistRhs(test.right, facts)) || ((op === '==' || op === '===') && isStringLit)) {
    return { ...empty, positive: new Set([urlVar]) }
  }
  if ((op === '!in' && isAllowlistRhs(test.right, facts)) || ((op === '!=' || op === '!==') && isStringLit)) {
    return { ...empty, negative: new Set([urlVar]) }
  }
  return empty
}

/**
 * Resolve the originating URL variable ONLY when an `ipaddress.ip_address(...)` argument
 * came from `urlparse(url).hostname` (direct or via a tracked host alias), never a raw full URL.
 * @param expr - Argument passed to `ipaddress.ip_address(...)`.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {string | undefined} Originating URL variable name when hostname-derived.
 */
function resolveIpOriginUrlVar(
  expr: AstNodeLike | undefined,
  facts: GuardFacts,
  imports: FileImportInfo
): string | undefined {
  if (!expr) return undefined
  if (expr.type === 'Identifier' && typeof expr.name === 'string') {
    return facts.hostAliases.get(expr.name)
  }
  if (expr.type === 'MemberAccess' && expr.property?.name === 'hostname') {
    return resolveUrlVarFromHostnameSource(expr.object, facts, imports)
  }
  return undefined
}

/**
 * Extract validated URL variables from an `ipaddress.ip_address(hostname)` property check.
 * Only `is_global` is sufficient on its own; `is_private` and `is_loopback` must both be rejected
 * (for example `if ip.is_private or ip.is_loopback: return`) before granting safety.
 * @param test - `MemberAccess` AST node.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {GuardBranchResult} Positive and negative validated variable sets and IP flag sets.
 */
function extractIpPropertyGuard(test: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): GuardBranchResult {
  const empty = createEmptyBranchResult()
  if (test.type !== 'MemberAccess' || typeof test.property?.name !== 'string') return empty
  const prop = test.property.name
  let urlVar: string | undefined
  if (test.object?.type === 'Identifier' && typeof test.object.name === 'string') {
    urlVar = facts.ipAliases.get(test.object.name)
  } else {
    urlVar = resolveIpOriginUrlVar(extractIpAddressArg(test.object, imports, facts.shadowedVars), facts, imports)
  }
  if (!urlVar) return empty
  if (prop === 'is_global') return { ...empty, positive: new Set([urlVar]) }
  if (prop === 'is_private' || prop === 'is_loopback') {
    return { ...empty, negIpDenied: new Map([[urlVar, new Set([prop])]]) }
  }
  return empty
}

/**
 * Compute variables guaranteed SSRF-validated on the true (`positive`) and false (`negative`)
 * branches of a conditional test expression.
 * @param test - Conditional test AST node.
 * @param facts - Active guard facts.
 * @param imports - File import metadata.
 * @returns {GuardBranchResult} Positive and negative validated variable sets and denied IP flags.
 */
function extractGuardFromTest(
  test: AstNodeLike | undefined,
  facts: GuardFacts,
  imports: FileImportInfo
): GuardBranchResult {
  if (!test) return createEmptyBranchResult()
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    const inner = extractGuardFromTest(test.argument, facts, imports)
    return {
      positive: inner.negative,
      negative: inner.positive,
      posIpDenied: inner.negIpDenied,
      negIpDenied: inner.posIpDenied,
    }
  }
  if (test.type === 'BinaryExpression' && test.operator === '&&') {
    const left = extractGuardFromTest(test.left, facts, imports)
    const right = extractGuardFromTest(test.right, facts, imports)
    return {
      positive: unionSets(left.positive, right.positive),
      negative: intersectSets(left.negative, right.negative),
      posIpDenied: unionFlagMaps(left.posIpDenied, right.posIpDenied),
      negIpDenied: intersectFlagMaps(left.negIpDenied, right.negIpDenied),
    }
  }
  if (test.type === 'BinaryExpression' && test.operator === '||') {
    const left = extractGuardFromTest(test.left, facts, imports)
    const right = extractGuardFromTest(test.right, facts, imports)
    return {
      positive: intersectSets(left.positive, right.positive),
      negative: unionSets(left.negative, right.negative),
      posIpDenied: intersectFlagMaps(left.posIpDenied, right.posIpDenied),
      negIpDenied: unionFlagMaps(left.negIpDenied, right.negIpDenied),
    }
  }
  if (test.type === 'BinaryExpression') return extractHostnameGuard(test, facts, imports)
  if (test.type === 'MemberAccess') return extractIpPropertyGuard(test, facts, imports)
  return createEmptyBranchResult()
}

/**
 * Determine whether a statement block unconditionally exits (`return`, `raise`, `break`, `continue`).
 * @param block - AST block node or statement array.
 * @returns {boolean} True when control cannot fall through.
 */
function blockAlwaysExits(block: AstNodeLike | AstNodeLike[] | undefined): boolean {
  const stmts = getBlockStatements(block)
  for (const stmt of stmts) {
    if (!stmt) continue
    if (
      stmt.type === 'ReturnStatement' ||
      stmt.type === 'ThrowStatement' ||
      stmt.type === 'BreakStatement' ||
      stmt.type === 'ContinueStatement'
    ) {
      return true
    }
    if (stmt.type === 'IfStatement') {
      const alt = stmt.alternative ?? stmt.alternate
      if (alt && blockAlwaysExits(stmt.consequent) && blockAlwaysExits(alt)) return true
    }
  }
  return false
}

/**
 * Remove a reassigned variable name and any aliases derived from it.
 * @param map - Alias map to prune.
 * @param targetName - Reassigned variable name.
 * @returns {void}
 */
function invalidateAliasMap(map: Map<string, string>, targetName: string): void {
  map.delete(targetName)
  for (const [key, val] of map) {
    if (val === targetName) map.delete(key)
  }
}

/**
 * Invalidate all derived guard/alias facts when a variable is assigned or mutated.
 * @param facts - Mutable guard facts.
 * @param varName - Reassigned variable name.
 * @returns {void}
 */
/**
 * Revoke allowlist trust for `targetName`, its root origin, and any aliases sharing that root.
 * @param facts - Mutable guard facts.
 * @param targetName - Mutated variable or alias name.
 * @returns {void}
 */
function revokeAllowlistGroup(facts: GuardFacts, targetName: string): void {
  const root = facts.allowlistAliases.get(targetName) ?? targetName
  facts.trustedAllowlists.delete(targetName)
  facts.trustedAllowlists.delete(root)
  for (const [alias, origin] of facts.allowlistAliases) {
    if (origin === root) facts.trustedAllowlists.delete(alias)
  }
}

/**
 * Invalidate all derived guard/alias facts when a variable is assigned or mutated.
 * @param facts - Mutable guard facts.
 * @param varName - Reassigned variable name.
 * @returns {void}
 */
function invalidateVarFacts(facts: GuardFacts, varName: string): void {
  facts.safeUrlVars.delete(varName)
  facts.safeSegmentVars.delete(varName)
  facts.trustedAllowlists.delete(varName)
  facts.allowlistAliases.delete(varName)
  facts.urlDefExprs.delete(varName)
  invalidateAliasMap(facts.parsedAliases, varName)
  invalidateAliasMap(facts.hostAliases, varName)
  invalidateAliasMap(facts.ipAliases, varName)
  invalidateAliasMap(facts.reqAliases, varName)
}

/**
 * Propagate non-stdlib alias or safety-status facts for a simple assignment RHS.
 * @param facts - Mutable guard facts.
 * @param lhsName - Assigned variable name.
 * @param rhs - Right-hand side AST expression.
 * @param imports - File import metadata.
 * @returns {void}
 */
function applyDirectValueFacts(facts: GuardFacts, lhsName: string, rhs: AstNodeLike, imports: FileImportInfo): void {
  if (isStaticStringCollection(rhs, facts.shadowedVars) && !facts.unstableModuleAllowlists.has(lhsName)) {
    facts.trustedAllowlists.add(lhsName)
  }
  if (rhs.type === 'Identifier' && typeof rhs.name === 'string') {
    const root = facts.allowlistAliases.get(rhs.name) ?? rhs.name
    if (facts.trustedAllowlists.has(rhs.name)) {
      facts.allowlistAliases.set(lhsName, root)
      facts.trustedAllowlists.add(lhsName)
    } else if (facts.allowlistAliases.has(rhs.name)) {
      facts.allowlistAliases.set(lhsName, root)
    }
    if (facts.safeUrlVars.has(rhs.name)) facts.safeUrlVars.add(lhsName)
  }
  if (isSafePathSegmentExpr(rhs, imports, facts.safeSegmentVars, facts.shadowedVars)) {
    facts.safeSegmentVars.add(lhsName)
  }
}

/**
 * Update flow-sensitive facts after evaluating an assignment `lhs = rhs`.
 * Marks `lhsName` shadowed at both module and local level so reassigned imports/builtins
 * cannot remain trusted.
 * @param facts - Mutable guard facts.
 * @param lhsName - Assigned variable name.
 * @param rhs - Right-hand side AST expression.
 * @param imports - File import metadata.
 * @returns {void}
 */
/**
 * Snapshot a variable's binding-time AST definition into `facts.urlDefExprs`.
 * @param facts - Mutable guard facts.
 * @param lhsName - Assigned variable name.
 * @param rhs - Right-hand side AST expression.
 * @returns {void}
 */
function recordBindingTimeDef(facts: GuardFacts, lhsName: string, rhs: AstNodeLike): void {
  if (rhs.type === 'Identifier' && typeof rhs.name === 'string') {
    const resolved = facts.urlDefExprs.get(rhs.name)
    if (resolved) facts.urlDefExprs.set(lhsName, resolved)
    return
  }
  facts.urlDefExprs.set(lhsName, rhs)
}

/**
 * Update guard facts for a direct variable assignment or rebinding.
 * @param facts - Mutable guard facts for the current control-flow path.
 * @param lhsName - Target variable name being assigned.
 * @param rhs - Assigned right-hand-side expression node.
 * @param imports - File-level import metadata.
 */
function applyAssignmentFacts(
  facts: GuardFacts,
  lhsName: string,
  rhs: AstNodeLike | undefined,
  imports: FileImportInfo
): void {
  invalidateVarFacts(facts, lhsName)
  facts.shadowedVars.add(lhsName)
  if (!rhs) return
  recordBindingTimeDef(facts, lhsName, rhs)

  const urlparseArg = extractUrlparseArg(rhs, imports, facts.shadowedVars)
  if (urlparseArg?.type === 'Identifier' && typeof urlparseArg.name === 'string') {
    facts.parsedAliases.set(lhsName, urlparseArg.name)
    return
  }
  if (rhs.type === 'MemberAccess' && rhs.property?.name === 'hostname') {
    const origin = resolveUrlVarFromHostnameSource(rhs.object, facts, imports)
    if (origin) facts.hostAliases.set(lhsName, origin)
    return
  }
  const ipArg = extractIpAddressArg(rhs, imports, facts.shadowedVars)
  if (ipArg) {
    const origin = resolveIpOriginUrlVar(ipArg, facts, imports)
    if (origin) facts.ipAliases.set(lhsName, origin)
    return
  }
  const reqUrlVar = extractUrllibRequestUrlVar(rhs, imports, facts.shadowedVars)
  if (reqUrlVar) {
    facts.reqAliases.set(lhsName, reqUrlVar)
    if (facts.safeUrlVars.has(reqUrlVar)) facts.safeUrlVars.add(lhsName)
    return
  }
  applyDirectValueFacts(facts, lhsName, rhs, imports)
}

/**
 * Determine whether a `VariableDeclaration` initializer is a verified stdlib import expression.
 * @param init - `ImportExpression` AST node.
 * @returns {boolean} True when importing from a trusted stdlib module.
 */
function isKnownStdlibImport(init: AstNodeLike): boolean {
  const fromVal = typeof init.from?.value === 'string' ? init.from.value : ''
  const modVal = extractImportedName(init) ?? ''
  return TRUSTED_STDLIB_IMPORT_MODULES.has(fromVal) || TRUSTED_STDLIB_IMPORT_MODULES.has(modVal)
}

/**
 * Determine whether a call expression is `urllib.request.Request(<static-string-literal>, ...)`.
 * @param expr - AST expression node.
 * @param imports - File import metadata.
 * @param shadowed - Locally shadowed names.
 * @returns {boolean} True when the wrapped target URL is a static string literal.
 */
function isStaticUrllibRequestCall(expr: AstNodeLike, imports: FileImportInfo, shadowed: Set<string>): boolean {
  if (expr.type !== 'CallExpression') return false
  const directReqs = new Set<string>()
  for (const [k, v] of imports.urllibRequestFuncs) {
    if (v === 'Request') directReqs.add(k)
  }
  if (!isVerifiedStdlibCall(expr.callee, directReqs, imports.urllibRequestAliases, 'Request', shadowed)) return false
  const arg0 = getAstArgExpr(expr, 0, 'url')
  return arg0?.type === 'Literal' && typeof arg0.value === 'string'
}

/**
 * Handle `VariableDeclaration` statements during forward guard indexing.
 * @param stmt - `VariableDeclaration` AST node.
 * @param facts - Mutable guard facts.
 * @param imports - File import metadata.
 * @returns {void}
 */
function applyVarDeclFacts(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
  const varName = stmt.id?.name
  if (typeof varName !== 'string') return
  if (stmt.init?.type === 'ImportExpression') {
    if (!isKnownStdlibImport(stmt.init)) {
      invalidateVarFacts(facts, varName)
      facts.shadowedVars.add(varName)
    }
    return
  }
  if (stmt.init) applyAssignmentFacts(facts, varName, stmt.init, imports)
}

/**
 * Flatten static `+` concatenation into leaf expression parts.
 * @param node - AST expression node.
 * @param out - Accumulator for leaf parts.
 * @returns {void}
 */
function flattenConcatParts(node: AstNodeLike | undefined, out: AstNodeLike[]): void {
  if (!node) return
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    flattenConcatParts(node.left, out)
    flattenConcatParts(node.right, out)
    return
  }
  out.push(node)
}

/**
 * Extract template base and args from a string `.format(...)` call expression.
 * @param expr - CallExpression AST node.
 * @returns {{ base: string; dynamicParts: AstNodeLike[] } | null} Extracted parts or null.
 */
function decomposeFormatCall(expr: AstNodeLike): { base: string; dynamicParts: AstNodeLike[] } | null {
  if (expr.type !== 'CallExpression' || expr.callee?.type !== 'MemberAccess') return null
  if (expr.callee.property?.name !== 'format' || expr.callee.object?.type !== 'Literal') return null
  if (typeof expr.callee.object.value !== 'string') return null
  const args = (expr.arguments ?? []).map((arg) => (arg?.type === 'VariableDeclaration' ? arg.init : arg))
  return { base: expr.callee.object.value, dynamicParts: args.filter((p): p is AstNodeLike => Boolean(p)) }
}

/**
 * Extract leading static base URL literal and dynamic parts from concatenation, `%`, or `.format()`.
 * @param expr - URL expression AST node.
 * @returns {{ base: string; dynamicParts: AstNodeLike[] } | null} Extracted parts or null if unparseable.
 */
function decomposeUrlConstruction(expr: AstNodeLike): { base: string; dynamicParts: AstNodeLike[] } | null {
  if (expr.type === 'BinaryExpression' && expr.operator === '+') {
    const parts: AstNodeLike[] = []
    flattenConcatParts(expr, parts)
    if (parts[0]?.type !== 'Literal' || typeof parts[0].value !== 'string') return null
    return { base: parts[0].value, dynamicParts: parts.slice(1) }
  }
  if (expr.type === 'BinaryExpression' && expr.operator === '%' && typeof expr.left?.value === 'string') {
    if (expr.left.type !== 'Literal') return null
    const rightParts = expr.right?.type === 'TupleExpression' ? (expr.right.elements ?? []) : [expr.right]
    return { base: expr.left.value, dynamicParts: rightParts.filter((p): p is AstNodeLike => Boolean(p)) }
  }
  return decomposeFormatCall(expr)
}

/**
 * Check whether a base URL template fixes both scheme and full host/authority before the first injection point.
 * @param rawBase - Static leading template string.
 * @returns {boolean} True when scheme and authority are locked down.
 */
function hasLockedSchemeAndHost(rawBase: string): boolean {
  const placeholderIdx = rawBase.search(/[%{}]/)
  const prefix = placeholderIdx >= 0 ? rawBase.slice(0, placeholderIdx) : rawBase
  if (!FIXED_BASE_URL_REGEX.test(prefix)) return false
  const schemeEnd = prefix.indexOf('://')
  if (schemeEnd < 0) return false
  const afterScheme = prefix.slice(schemeEnd + 3)
  return afterScheme.includes('/') || afterScheme.includes('?')
}

/**
 * Classify risk of a URL expression built by string concatenation or formatting.
 * @param expr - URL construction AST node.
 * @param snapshot - Call-site guard snapshot.
 * @param imports - File import metadata.
 * @param apiName - Sink API name.
 * @returns {UrlRiskClassification} Safety and category classification.
 */
function classifyConstructedUrlExpr(
  expr: AstNodeLike,
  snapshot: CallSiteSnapshot,
  imports: FileImportInfo,
  apiName: string
): UrlRiskClassification {
  const parts = decomposeUrlConstruction(expr)
  if (!parts) {
    return {
      safe: false,
      category: 'url-construction',
      reason: `[url-construction] ${apiName} receives a dynamically constructed URL with untrusted input, enabling Server-Side Request Forgery (CWE-918).`,
    }
  }
  if (!hasLockedSchemeAndHost(parts.base)) {
    return {
      safe: false,
      category: 'url-construction',
      reason: `[url-construction] ${apiName} constructs the URL scheme or host from untrusted input, allowing attacker-controlled destination requests (CWE-918).`,
    }
  }
  const allSafe = parts.dynamicParts.every((part) =>
    isSafePathSegmentExpr(part, imports, snapshot.safeSegmentVars, snapshot.shadowedVars)
  )
  if (allSafe) return { safe: true, category: 'partial-url-path', reason: '' }

  const quoteStatuses = parts.dynamicParts
    .filter((part) => part.type === 'CallExpression')
    .map((part) => classifyQuoteCall(part, imports, snapshot.shadowedVars))
  let quoteNote = ''
  if (quoteStatuses.includes('default_slash')) {
    quoteNote =
      ' Note: urllib.parse.quote() defaults to safe="/" and leaves slashes unescaped; pass safe="" for single path segments.'
  } else if (quoteStatuses.includes('unsafe_safe_arg')) {
    quoteNote =
      ' Note: urllib.parse.quote_plus() with a non-empty or dynamic safe argument may leave path or query delimiters unescaped.'
  }
  return {
    safe: false,
    category: 'partial-url-path',
    reason: `[partial-url-path] ${apiName} appends unescaped untrusted input to a fixed-scheme/host URL path or query; depending on the upstream service, this may allow ../ traversal or ?/# injection (component encoding protects a single component only, not a full URL) (CWE-918).${quoteNote}`,
  }
}

/**
 * Resolve whether an `allow_redirects=False` keyword argument is explicitly set on a request call.
 * @param kwargs - Resolved keyword arguments.
 * @returns {'true' | 'false' | 'absent' | 'dynamic'} Redirect setting.
 */
function readAllowRedirects(kwargs: ResolvedKwargs): 'true' | 'false' | 'absent' | 'dynamic' {
  if (!kwargs.entries.has('allow_redirects')) return 'absent'
  const val = kwargs.entries.get('allow_redirects')
  if (!val || val.taint?.isTaintedRec) return 'dynamic'
  if (val.vtype === 'primitive' && val.value === false) return 'false'
  if (val.vtype === 'primitive' && val.value === true) return 'true'
  return 'dynamic'
}

/**
 * Append an honest `allow_redirects` boundary caveat to an SSRF finding description.
 * @param baseDesc - Base finding description.
 * @param kwargs - Resolved keyword arguments.
 * @returns {string} Description with optional redirect note.
 */
function appendRedirectCaveat(baseDesc: string, kwargs: ResolvedKwargs): string {
  const redir = readAllowRedirects(kwargs)
  if (redir === 'false') {
    return `${baseDesc} Note: allow_redirects=False blocks redirect-chain SSRF only and does not prevent the initial request to an untrusted target.`
  }
  return baseDesc
}

/**
 * Merge a statically resolved `**dict` spread into a keyword-argument map.
 * @param spreadVal - Evaluated argument of a `kwspread` node.
 * @param target - Keyword map accumulator.
 * @returns {boolean | null} True if ambiguous, false if clean, or null if dynamic.
 */
function mergeStaticKwSpread(
  spreadVal: SymbolicValueLike | undefined,
  target: Map<string, SymbolicValueLike | undefined>
): boolean | null {
  if (!spreadVal || spreadVal.vtype !== 'object' || !spreadVal.value) return null
  if (typeof spreadVal.value !== 'object' || Array.isArray(spreadVal.value)) return null
  let ambiguous = false
  const record = spreadVal.value as Record<string, SymbolicValueLike | undefined>
  for (const [key, val] of Object.entries(record)) {
    if (target.has(key)) ambiguous = true
    else target.set(key, val)
  }
  return ambiguous
}

/**
 * Collect explicit keyword arguments and statically resolvable `**kwargs` dict spreads.
 * @param args - Structured call arguments.
 * @returns {ResolvedKwargs} Resolved keyword map and spread flags.
 */
function resolveKwargs(args: CallArgLike[]): ResolvedKwargs {
  const entries = new Map<string, SymbolicValueLike | undefined>()
  let hasPosSpread = false
  let hasUnknownKwSpread = false
  let ambiguous = false
  for (const arg of args) {
    if (arg.kind === 'spread') hasPosSpread = true
    else if (arg.kind === 'keyword' && typeof arg.name === 'string') {
      if (entries.has(arg.name)) ambiguous = true
      entries.set(arg.name, arg.value as SymbolicValueLike | undefined)
    } else if (arg.kind === 'kwspread') {
      const merged = mergeStaticKwSpread(arg.value as SymbolicValueLike | undefined, entries)
      if (merged === null) hasUnknownKwSpread = true
      else if (merged) ambiguous = true
    }
  }
  return { entries, hasPosSpread, hasUnknownKwSpread, ambiguous }
}

/**
 * Expand a static positional `*args` value into an ordered array of element symbolic values.
 * @param spreadVal - Evaluated spread argument value.
 * @returns {SymbolicValueLike[] | null} Expanded element array, or null when dynamic/unresolvable.
 */
function expandStaticPosSpread(spreadVal: SymbolicValueLike | undefined): SymbolicValueLike[] | null {
  if (!spreadVal) return null
  if (Array.isArray(spreadVal.value)) return spreadVal.value as SymbolicValueLike[]
  if (spreadVal.vtype === 'object' && spreadVal.value && typeof spreadVal.value === 'object') {
    const record = spreadVal.value as Record<string, SymbolicValueLike | undefined>
    const keys = Object.keys(record)
    if (keys.length > 0 && keys.every((k) => /^\d+$/.test(k))) {
      return keys
        .sort((a, b) => Number(a) - Number(b))
        .map((k) => record[k])
        .filter((v): v is SymbolicValueLike => Boolean(v))
    }
  }
  return null
}

/**
 * Consume one positional or spread call argument against the logical cursor.
 * @param arg - Call argument entry.
 * @param cursor - Current logical positional index.
 * @param urlPosIndex - Target URL positional index.
 * @returns {{ matched?: SymbolicValueLike[]; nextCursor: number }} Match result and updated cursor.
 */
function stepPositionalCursor(
  arg: CallArgLike,
  cursor: number,
  urlPosIndex: number
): { matched?: SymbolicValueLike[]; nextCursor: number } {
  if (arg.kind === 'positional') {
    if (cursor === urlPosIndex) {
      return { matched: arg.value ? [arg.value as SymbolicValueLike] : [], nextCursor: cursor + 1 }
    }
    return { nextCursor: cursor + 1 }
  }
  if (arg.kind === 'spread') {
    const expanded = expandStaticPosSpread(arg.value as SymbolicValueLike)
    if (!expanded) return { matched: arg.value ? [arg.value as SymbolicValueLike] : [], nextCursor: cursor }
    if (urlPosIndex >= cursor && urlPosIndex < cursor + expanded.length) {
      return { matched: [expanded[urlPosIndex - cursor]], nextCursor: cursor + expanded.length }
    }
    return { nextCursor: cursor + expanded.length }
  }
  return { nextCursor: cursor }
}

/**
 * Walk positional and spread arguments sequentially in logical argument order to resolve
 * the exact symbolic value at `urlPosIndex`.
 * @param args - Structured call arguments.
 * @param urlPosIndex - Target positional URL index (`0` for `get`, `1` for `request`).
 * @returns {SymbolicValueLike[]} Candidate symbolic values at `urlPosIndex`.
 */
function resolvePositionalUrlCandidate(args: CallArgLike[], urlPosIndex: number): SymbolicValueLike[] {
  let cursor = 0
  for (const arg of args) {
    const step = stepPositionalCursor(arg, cursor, urlPosIndex)
    if (step.matched !== undefined) return step.matched
    cursor = step.nextCursor
  }
  return []
}

/**
 * Extract elements of a static AST sequence (`TupleExpression`, `ArrayExpression`, or numeric-keyed
 * `ObjectExpression`), resolving simple `Identifier` references via `snapshot.urlDefExprs` with
 * explicit cycle protection (`visited` set).
 * @param expr - Unpacked argument expression inside a `DereferenceExpression` (`*expr`).
 * @param snapshot - Call-site guard snapshot.
 * @param visited - Variable names already visited during this expansion to prevent cycles.
 * @returns {AstNodeLike[] | null} Expanded element AST nodes, or null when dynamic or cyclic.
 */
/**
 * Extract elements from a concrete static sequence AST node (`Tuple`, `Array`, or numeric-keyed `Object`).
 * @param expr - Concrete AST sequence node.
 * @returns {AstNodeLike[] | null} Element nodes or null when non-static.
 */
function extractSequenceElements(expr: AstNodeLike): AstNodeLike[] | null {
  if (expr.type === 'TupleExpression' || expr.type === 'ArrayExpression') {
    return Array.isArray(expr.elements) ? expr.elements : null
  }
  if (expr.type === 'ObjectExpression') {
    const props = expr.properties ?? []
    if (props.every((p) => p?.key?.type === 'Literal' && typeof p.key.value === 'number')) {
      return props.map((p) => p.value).filter((v): v is AstNodeLike => Boolean(v))
    }
  }
  return null
}

/**
 * Expand a static AST sequence or identifier chain for positional `*args` unpacking with cycle protection.
 * @param expr - Candidate sequence or identifier AST node.
 * @param snapshot - Call-site snapshot containing binding-time variable definitions.
 * @param visited - Visited identifier names used to break indirect reference cycles.
 * @returns {AstNodeLike[] | null} Expanded element expressions, or null if dynamic or cyclic.
 */
function expandStaticAstSpread(
  expr: AstNodeLike | undefined,
  snapshot: CallSiteSnapshot | undefined,
  visited: Set<string> = new Set()
): AstNodeLike[] | null {
  if (!expr) return null
  if (expr.type === 'Identifier' && typeof expr.name === 'string' && snapshot) {
    if (visited.has(expr.name)) return null
    visited.add(expr.name)
    return expandStaticAstSpread(snapshot.urlDefExprs.get(expr.name), snapshot, visited)
  }
  return extractSequenceElements(expr)
}

/**
 * Extract an explicit `url` AST expression from keyword arguments or static `**dict` spreads.
 * @param astArgs - CallExpression AST argument nodes.
 * @returns {{ found: boolean; expr?: AstNodeLike; ambiguous: boolean }} Keyword resolution result.
 */
function extractAstUrlKeyword(astArgs: AstNodeLike[]): { found: boolean; expr?: AstNodeLike; ambiguous: boolean } {
  let hasUnknownKwSpread = false
  for (const arg of astArgs) {
    if (arg?.type === 'VariableDeclaration' && arg.id?.name === 'url') {
      return { found: true, expr: arg.init, ambiguous: false }
    }
    if (arg?.type === 'SpreadElement') {
      if (arg.argument?.type !== 'ObjectExpression') {
        hasUnknownKwSpread = true
        continue
      }
      const urlProp = (arg.argument.properties ?? []).find((p) => p?.key?.type === 'Literal' && p.key.value === 'url')
      if (urlProp) return { found: true, expr: urlProp.value, ambiguous: false }
    }
  }
  return { found: false, ambiguous: hasUnknownKwSpread }
}

/**
 * Advance the logical AST positional cursor for a single non-keyword argument node.
 * @param arg - AST argument node.
 * @param cursor - Current logical positional index.
 * @param urlPosIndex - Target URL positional index.
 * @param snapshot - Call-site guard snapshot.
 * @returns {{ done: boolean; expr?: AstNodeLike; nextCursor: number }} Step result.
 */
function stepAstUrlCursor(
  arg: AstNodeLike,
  cursor: number,
  urlPosIndex: number,
  snapshot: CallSiteSnapshot | undefined
): { done: boolean; expr?: AstNodeLike; nextCursor: number } {
  if (arg.type === 'DereferenceExpression') {
    const expanded = expandStaticAstSpread(arg.argument, snapshot)
    if (!expanded) return { done: true, expr: undefined, nextCursor: cursor }
    if (urlPosIndex >= cursor && urlPosIndex < cursor + expanded.length) {
      return { done: true, expr: expanded[urlPosIndex - cursor], nextCursor: cursor + expanded.length }
    }
    return { done: false, nextCursor: cursor + expanded.length }
  }
  if (cursor === urlPosIndex) return { done: true, expr: arg, nextCursor: cursor + 1 }
  return { done: false, nextCursor: cursor + 1 }
}

/**
 * Resolve the AST expression occupying the exact logical URL slot (`url=` keyword, static
 * `**dict` `url` entry, or sequential positional/`*args` cursor matching `extractUrlArgCandidates`).
 * Returns `undefined` when an unexpandable spread obscures the slot so callers fail closed.
 * @param callNode - `CallExpression` AST node.
 * @param urlPosIndex - Target positional URL index (`0` for `get`, `1` for `request`).
 * @param snapshot - Call-site guard snapshot.
 * @returns {AstNodeLike | undefined} Matched URL AST node, or undefined when ambiguous/dynamic.
 */
function resolveAstUrlExpr(
  callNode: AstNodeLike | undefined,
  urlPosIndex: number,
  snapshot: CallSiteSnapshot | undefined
): AstNodeLike | undefined {
  const astArgs = callNode?.arguments
  if (!Array.isArray(astArgs)) return undefined
  const kw = extractAstUrlKeyword(astArgs)
  if (kw.found) return kw.expr
  let cursor = 0
  for (const arg of astArgs) {
    if (!arg || arg.type === 'VariableDeclaration' || arg.type === 'SpreadElement') continue
    const step = stepAstUrlCursor(arg, cursor, urlPosIndex, snapshot)
    if (step.done) return step.expr
    cursor = step.nextCursor
  }
  return undefined
}

/**
 * Extract only the target URL candidate values from positional index `urlPosIndex` or keyword `url=`.
 * Expands static `*args` sequences sequentially to pick the exact URL slot across multi-segment
 * positional/spread combinations. Never inspects `params`, `data`, `json`, `headers`, `cookies`, or `method`.
 * @param args - Structured call arguments.
 * @param kwargs - Resolved keyword argument map.
 * @param urlPosIndex - Positional index for the URL argument (`0` for `get`, `1` for `request`).
 * @returns {SymbolicValueLike[]} Candidate symbolic values controlling the request URL.
 */
function extractUrlArgCandidates(
  args: CallArgLike[],
  kwargs: ResolvedKwargs,
  urlPosIndex: number
): SymbolicValueLike[] {
  if (kwargs.entries.has('url')) {
    const val = kwargs.entries.get('url')
    return val ? [val] : []
  }
  const positional = resolvePositionalUrlCandidate(args, urlPosIndex)
  if (positional.length > 0) return positional
  if (kwargs.hasUnknownKwSpread || kwargs.ambiguous) {
    return args.filter((arg) => arg.kind === 'kwspread' && arg.value).map((arg) => arg.value as SymbolicValueLike)
  }
  return []
}

/**
 * Append taint source entries to `checkerRuleConfigContent.sources.TaintSource`.
 * @param target - Checker rule configuration object.
 * @param entries - Source rule objects to append.
 * @returns {void}
 */
function appendTaintSources(target: Record<string, any>, entries: unknown[] | undefined): void {
  if (!Array.isArray(entries) || entries.length === 0) return
  const clonedEntries = entries.map((entry) => lodash.cloneDeep(entry))
  target.sources = target.sources || {}
  const existing = target.sources.TaintSource
  if (Array.isArray(existing)) existing.push(...clonedEntries)
  else if (existing) target.sources.TaintSource = [existing, ...clonedEntries]
  else target.sources.TaintSource = clonedEntries
}

/**
 * Build a canonical identity key for an entrypoint using nodehash or path/location/name.
 * @param ep - Entrypoint descriptor object.
 * @returns {string} Canonical identity key.
 */
function getEntryPointKey(ep: any): string {
  const rawFile = ep?.filePath || ep?.entryPointSymVal?.ast?.node?.loc?.sourcefile || ''
  const normFile = rawFile ? normalizePath(String(rawFile)) : ''
  const loc = ep?.entryPointSymVal?.ast?.node?.loc?.start
  const line = loc?.line ?? ''
  const col = loc?.column ?? ''
  const fnName = ep?.functionName ?? ''
  const attr = ep?.attribute ?? ''
  const type = ep?.type ?? ''
  const nodeHash = ep?.entryPointSymVal?.ast?.node?._meta?.nodehash ?? ''
  if (nodeHash) return `h:${nodeHash}|${type}|${attr}`
  if (!normFile && !fnName) return ''
  return `p:${normFile}|${line}|${col}|${fnName}|${type}|${attr}`
}

/**
 * Check whether an equivalent entrypoint already exists in the list.
 * @param entryPoints - Collected entrypoints.
 * @param candidate - Candidate entrypoint.
 * @returns {boolean} True if already present.
 */
function hasEntryPoint(entryPoints: any[], candidate: any): boolean {
  const candKey = getEntryPointKey(candidate)
  if (!candKey) return false
  return entryPoints.some((existing: any) => getEntryPointKey(existing) === candKey)
}

/**
 * Build a deduplication key combining canonical sink site and canonical entrypoint identity.
 * @param finding - Built finding object.
 * @param node - Sink CallExpression AST node.
 * @param sinkRule - Canonical sink rule ID.
 * @returns {string} Deduplication key.
 */
function buildReportedSiteKey(finding: any, node: any, sinkRule: string): string {
  const srcFile = toCanonicalRelativePath(String(finding.sourcefile || node?.loc?.sourcefile || ''))
  const startLine = node?.loc?.start?.line ?? finding.line ?? 0
  const startCol = node?.loc?.start?.column ?? 0
  const epFile = toCanonicalRelativePath(
    String(finding.entrypointLoc?.sourcefile || finding.entrypoint?.filePath || '')
  )
  const epLine = finding.entrypointLoc?.start?.line ?? 0
  const epCol = finding.entrypointLoc?.start?.column ?? 0
  const epName = finding.entrypoint?.functionName ?? '<module>'
  return `${srcFile}|${startLine}|${startCol}|${sinkRule}|${epFile}|${epLine}|${epCol}|${epName}`
}

/**
 * Match a direct `requests.*` or `httpx.*` top-level HTTP call sink.
 * @param cleanQid - Cleaned callee qid.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Same-directory shadowed module map.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchDirectHttpSink(
  cleanQid: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): SinkMatch | null {
  const match = DIRECT_HTTP_SINK_REGEX.exec(cleanQid)
  if (!match) return null
  const [, modName, funcName] = match
  if (!DIRECT_MODULES.has(modName) || !HTTP_METHODS.has(funcName)) return null
  if (isModuleShadowed(modName, sourceFile, shadowedModules)) return null
  return {
    sinkRule: `python.ssrf.${modName}.${funcName}`,
    apiName: `${modName}.${funcName}()`,
    urlPosIndex: funcName === 'request' ? 1 : 0,
    isUrllibOpen: false,
  }
}

/**
 * Map a client constructor receiver qid to its canonical sink descriptor.
 * @param recvQid - Cleaned receiver qid string.
 * @param method - Matched HTTP method name.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Same-directory shadowed module map.
 * @returns {SinkMatch | null} Matched sink spec or null.
 */
function resolveClientReceiverSink(
  recvQid: string,
  method: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): SinkMatch | null {
  const urlPosIndex = method === 'request' ? 1 : 0
  if (REQUESTS_CLIENT_CTOR_REGEX.test(recvQid) && !isModuleShadowed('requests', sourceFile, shadowedModules)) {
    return {
      sinkRule: `python.ssrf.requests.Session.${method}`,
      apiName: `requests.Session().${method}()`,
      urlPosIndex,
      isUrllibOpen: false,
    }
  }
  const httpxMatch = HTTPX_CLIENT_CTOR_REGEX.exec(recvQid)
  if (httpxMatch && !isModuleShadowed('httpx', sourceFile, shadowedModules)) {
    const cls = httpxMatch[1]
    return {
      sinkRule: `python.ssrf.httpx.${cls}.${method}`,
      apiName: `httpx.${cls}().${method}()`,
      urlPosIndex,
      isUrllibOpen: false,
    }
  }
  if (AIOHTTP_CLIENT_CTOR_REGEX.test(recvQid) && !isModuleShadowed('aiohttp', sourceFile, shadowedModules)) {
    return {
      sinkRule: `python.ssrf.aiohttp.ClientSession.${method}`,
      apiName: `aiohttp.ClientSession().${method}()`,
      urlPosIndex,
      isUrllibOpen: false,
    }
  }
  return null
}

/**
 * Match a `requests.Session().*`, `httpx.Client().*`, `httpx.AsyncClient().*`, or
 * `aiohttp.ClientSession().*` client method sink.
 * @param fclos - Callee symbolic value.
 * @param callInfo - Call metadata containing receiver.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Same-directory shadowed module map.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchClientInstanceSink(
  fclos: SymbolicValueLike,
  callInfo: CallInfoLike | undefined,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): SinkMatch | null {
  if (!fclos.sid || !HTTP_METHODS.has(fclos.sid)) return null
  if (fclos.vtype === 'fclos' || fclos.ast?.node?.type === 'FunctionDefinition') return null
  const receiver = fclos._this || callInfo?.callArgs?.receiver || fclos.getThisObj?.()
  if (isLocalClientReceiver(receiver) || typeof receiver?.qid !== 'string') return null
  return resolveClientReceiverSink(stripCopyCloneTags(receiver.qid), fclos.sid, sourceFile, shadowedModules)
}

/**
 * Match a `urllib.request.urlopen` or `urllib.request.urlretrieve` call sink, including
 * the `symuuid_...` qid shape emitted by YASA on repeated entrypoints.
 * @param fclos - Callee symbolic value.
 * @param cleanQid - Cleaned callee qid.
 * @param node - CallExpression AST node.
 * @param sourceFile - Source file path.
 * @param imports - Verified import info for the file.
 * @param shadowedModules - Same-directory shadowed module map.
 * @param snapshot - Call-site snapshot for local shadowing checks.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchUrllibSink(
  fclos: SymbolicValueLike,
  cleanQid: string,
  node: AstNodeLike,
  sourceFile: string | undefined,
  imports: FileImportInfo,
  shadowedModules: Map<string, Set<string>>,
  snapshot: CallSiteSnapshot | undefined
): SinkMatch | null {
  if (isModuleShadowed('urllib', sourceFile, shadowedModules)) return null
  for (const funcName of ['urlopen', 'urlretrieve']) {
    if (matchesExternalSymbol(cleanQid, `urllib.request.${funcName}`, sourceFile)) {
      return {
        sinkRule: `python.ssrf.urllib.request.${funcName}`,
        apiName: `urllib.request.${funcName}()`,
        urlPosIndex: 0,
        isUrllibOpen: funcName === 'urlopen',
      }
    }
  }
  const symMatch = SYMUUID_PREFIX_REGEX.exec(cleanQid)
  if (!symMatch) return null
  const fnName = symMatch[1]
  if (fnName !== 'urlopen' && fnName !== 'urlretrieve') return null
  const directSet = new Set<string>()
  for (const [local, orig] of imports.urllibRequestFuncs) {
    if (orig === fnName) directSet.add(local)
  }
  const shadowedVars = snapshot?.shadowedVars ?? new Set<string>()
  if (!isVerifiedStdlibCall(node.callee, directSet, imports.urllibRequestAliases, fnName, shadowedVars)) {
    return null
  }
  return {
    sinkRule: `python.ssrf.urllib.request.${fnName}`,
    apiName: `urllib.request.${fnName}()`,
    urlPosIndex: 0,
    isUrllibOpen: fnName === 'urlopen',
  }
}

/**
 * Standalone Python SSRF taint checker (CWE-918).
 *
 * Inspects only URL-controlling argument positions on verified HTTP client APIs
 * (`requests`, `urllib.request`, `httpx`, `aiohttp`), honors same-directory module shadowing,
 * suppresses dominating allowlist/IP-safety guards, differentiates fixed-base sanitized path
 * segments (`int()`, `quote(..., safe="")`, `quote_plus()`), and flags bypass attempts
 * (post-sink guards, wrong-variable guards, reassignments after validation, swallowed exceptions).
 */
class PythonSsrfChecker extends PythonTaintAbstractChecker {
  private readonly baseRuleConfigContent: Record<string, any>

  private localShadowedModules: Map<string, Set<string>> = new Map()

  private fileImports: Map<string, FileImportInfo> = new Map()

  private callGuardSnapshots: WeakMap<AstNodeLike, CallSiteSnapshot> = new WeakMap()

  private reportedSites: Set<string> = new Set()

  /**
   * Initialize the standalone CWE-918 SSRF checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'Server-Side Request Forgery (CWE-918).'
  }

  /**
   * Reset per-run state, index per-file imports and guard snapshots, and prepare entrypoints/sources.
   * @param analyzer - Python analyzer instance.
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    this.checkerRuleConfigContent = lodash.cloneDeep(this.baseRuleConfigContent)
    this.sourceScope.value = []
    this.entryPoints = []
    this.reportedSites.clear()
    this.fileImports.clear()
    this.callGuardSnapshots = new WeakMap()
    this.localShadowedModules = collectLocalShadowedModules(fileManager)
    this.indexFilesForGuardsAndImports(analyzer, fileManager)
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
  }

  /**
   * Index top-level imports and flow-sensitive guard snapshots for every Python file.
   * @param analyzer - Python analyzer instance.
   * @param fileManager - File manager map.
   * @returns {void}
   */
  private indexFilesForGuardsAndImports(analyzer: any, fileManager: Record<string, any>): void {
    if (!fileManager || !analyzer?.symbolTable) return
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = (unit?.astNode ?? unit?.ast?.node) as AstNodeLike | undefined
      const body = compileUnit?.body
      if (compileUnit?.type !== 'CompileUnit' || !Array.isArray(body)) continue
      const fileKey = toCanonicalRelativePath(filePath)
      const imports = collectFileImports(body)
      this.fileImports.set(fileKey, imports)
      const moduleFacts = createEmptyGuardFacts()
      const allowlistInfo = collectStableModuleAllowlists(body)
      moduleFacts.trustedAllowlists = allowlistInfo.stable
      moduleFacts.unstableModuleAllowlists = allowlistInfo.unstable
      this.walkStatementsForGuards(body, moduleFacts, imports)
    }
  }

  /**
   * Walk an AST expression node solely to snapshot nested `CallExpression` nodes.
   * @param expr - AST expression node.
   * @param facts - Active guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private snapshotCallsInExpr(expr: AstNodeLike | undefined, facts: GuardFacts, imports: FileImportInfo): void {
    if (!expr || typeof expr !== 'object') return
    if (expr.type === 'CallExpression') {
      this.callGuardSnapshots.set(expr, snapshotGuardFacts(facts))
      if (
        expr.callee?.type === 'MemberAccess' &&
        expr.callee.object?.type === 'Identifier' &&
        typeof expr.callee.object.name === 'string' &&
        typeof expr.callee.property?.name === 'string' &&
        MUTATING_COLLECTION_METHODS.has(expr.callee.property.name)
      ) {
        revokeAllowlistGroup(facts, expr.callee.object.name)
      }
      this.snapshotCallsInExpr(expr.callee, facts, imports)
      for (const arg of expr.arguments ?? []) {
        this.snapshotCallsInExpr(arg?.type === 'VariableDeclaration' ? arg.init : arg, facts, imports)
      }
      return
    }
    this.snapshotCallsInSubExprs(expr, facts, imports)
  }

  /**
   * Recurse into non-call expression children while recording call-site snapshots.
   * @param expr - Parent expression AST node.
   * @param facts - Active guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private snapshotCallsInSubExprs(expr: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    this.snapshotCallsInExpr(expr.left, facts, imports)
    this.snapshotCallsInExpr(expr.right, facts, imports)
    this.snapshotCallsInExpr(expr.object, facts, imports)
    this.snapshotCallsInExpr(expr.argument, facts, imports)
    this.snapshotCallsInExpr(expr.init, facts, imports)
    for (const el of expr.elements ?? []) this.snapshotCallsInExpr(el, facts, imports)
    for (const prop of expr.properties ?? []) this.snapshotCallsInExpr(prop?.value, facts, imports)
  }

  /**
   * Analyze a single `IfStatement` with dominating early-exit guard propagation.
   * @param stmt - `IfStatement` AST node.
   * @param facts - Active guard facts (updated in place when one branch always exits).
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkIfStatement(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    this.snapshotCallsInExpr(stmt.test, facts, imports)
    const branchGuards = extractGuardFromTest(stmt.test, facts, imports)

    const thenFacts = cloneGuardFacts(facts)
    for (const v of promoteIpFlags(branchGuards.positive, branchGuards.posIpDenied)) thenFacts.safeUrlVars.add(v)
    this.walkStatementsForGuards(getBlockStatements(stmt.consequent), thenFacts, imports)

    const altBlock = stmt.alternative ?? stmt.alternate
    const elseFacts = cloneGuardFacts(facts)
    for (const v of promoteIpFlags(branchGuards.negative, branchGuards.negIpDenied)) elseFacts.safeUrlVars.add(v)
    if (altBlock) this.walkStatementsForGuards(getBlockStatements(altBlock), elseFacts, imports)

    const thenExits = blockAlwaysExits(stmt.consequent)
    const elseExits = Boolean(altBlock && blockAlwaysExits(altBlock))
    let nextFacts = intersectGuardFacts(thenFacts, elseFacts)
    if (thenExits && !elseExits) nextFacts = elseFacts
    else if (elseExits && !thenExits) nextFacts = thenFacts
    assignGuardFacts(facts, nextFacts)
  }

  /**
   * Analyze a `TryStatement`, retaining `try` guards only when every `except` handler exits
   * and intersecting facts across all non-exiting `try`/`except` paths.
   * @param stmt - `TryStatement` AST node.
   * @param facts - Active guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkTryStatement(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    const tryFacts = cloneGuardFacts(facts)
    this.walkStatementsForGuards(getBlockStatements(stmt.body), tryFacts, imports)
    const continuing: GuardFacts[] = []
    if (!blockAlwaysExits(stmt.body)) continuing.push(tryFacts)
    for (const handler of stmt.handlers ?? []) {
      const hFacts = cloneGuardFacts(facts)
      this.walkStatementsForGuards(getBlockStatements(handler.body), hFacts, imports)
      if (!blockAlwaysExits(handler.body)) continuing.push(hFacts)
    }
    if (continuing.length > 0) {
      let merged = continuing[0]
      for (let i = 1; i < continuing.length; i++) merged = intersectGuardFacts(merged, continuing[i])
      assignGuardFacts(facts, merged)
    }
    if (stmt.finalizer) this.walkStatementsForGuards(getBlockStatements(stmt.finalizer), facts, imports)
  }

  /**
   * Build initial lexical facts for a nested function/class scope, inheriting module-level
   * trusted allowlists and shadowed bindings while adding parameters and local defs.
   * @param stmt - `FunctionDefinition` or `ClassDefinition` AST node.
   * @param enclosingFacts - Enclosing scope facts.
   * @returns {GuardFacts} Fresh scoped guard facts.
   */
  private buildNestedScopeFacts(stmt: AstNodeLike, enclosingFacts: GuardFacts): GuardFacts {
    const scoped = createEmptyGuardFacts()
    for (const name of enclosingFacts.trustedAllowlists) scoped.trustedAllowlists.add(name)
    for (const name of enclosingFacts.unstableModuleAllowlists) scoped.unstableModuleAllowlists.add(name)
    for (const [k, v] of enclosingFacts.allowlistAliases) scoped.allowlistAliases.set(k, v)
    for (const name of enclosingFacts.shadowedVars) scoped.shadowedVars.add(name)
    for (const param of stmt.parameters ?? []) {
      if (typeof param?.id?.name === 'string') {
        scoped.shadowedVars.add(param.id.name)
        scoped.trustedAllowlists.delete(param.id.name)
      }
    }
    for (const child of getBlockStatements(stmt.body)) {
      if (
        (child?.type === 'FunctionDefinition' || child?.type === 'ClassDefinition') &&
        typeof child.id?.name === 'string'
      ) {
        scoped.shadowedVars.add(child.id.name)
        scoped.trustedAllowlists.delete(child.id.name)
      }
    }
    return scoped
  }

  /**
   * Walk a statement list in program order, computing exact guard/alias snapshots at each call site.
   * @param stmts - Statement AST nodes.
   * @param facts - Mutable guard facts for the current path.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkStatementsForGuards(stmts: AstNodeLike[], facts: GuardFacts, imports: FileImportInfo): void {
    for (const stmt of stmts) {
      if (!stmt) continue
      this.walkSingleStatement(stmt, facts, imports)
    }
  }

  /**
   * Process an `AssignmentExpression` statement (identifier rebind or member/subscript mutation).
   * @param stmt - `AssignmentExpression` AST node.
   * @param facts - Mutable guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkAssignmentStatement(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    this.snapshotCallsInExpr(stmt.right, facts, imports)
    if (stmt.left?.type === 'Identifier' && typeof stmt.left.name === 'string') {
      applyAssignmentFacts(facts, stmt.left.name, stmt.right, imports)
    } else if (
      stmt.left?.type === 'MemberAccess' &&
      stmt.left.object?.type === 'Identifier' &&
      typeof stmt.left.object.name === 'string'
    ) {
      revokeAllowlistGroup(facts, stmt.left.object.name)
    }
  }

  /**
   * Process a single AST statement node for guard and alias propagation.
   * @param stmt - Statement AST node.
   * @param facts - Mutable guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkSingleStatement(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
      if (typeof stmt.id?.name === 'string') {
        invalidateVarFacts(facts, stmt.id.name)
        facts.shadowedVars.add(stmt.id.name)
      }
      this.walkStatementsForGuards(getBlockStatements(stmt.body), this.buildNestedScopeFacts(stmt, facts), imports)
      return
    }
    if (stmt.type === 'Sequence' || stmt.type === 'ScopedStatement') {
      this.walkStatementsForGuards(getBlockStatements(stmt), facts, imports)
      return
    }
    if (stmt.type === 'AssignmentExpression') {
      this.walkAssignmentStatement(stmt, facts, imports)
      return
    }
    if (stmt.type === 'VariableDeclaration' && typeof stmt.id?.name === 'string') {
      this.snapshotCallsInExpr(stmt.init, facts, imports)
      applyVarDeclFacts(stmt, facts, imports)
      return
    }
    if (stmt.type === 'IfStatement') {
      this.walkIfStatement(stmt, facts, imports)
      return
    }
    if (stmt.type === 'TryStatement') {
      this.walkTryStatement(stmt, facts, imports)
      return
    }
    this.walkFallbackStatement(stmt, facts, imports)
  }

  /**
   * Handle remaining expression/loop/return statements conservatively.
   * Intersects loop-body facts with entry facts so reassignments inside loops invalidate outer guards.
   * @param stmt - Statement AST node.
   * @param facts - Mutable guard facts.
   * @param imports - File import metadata.
   * @returns {void}
   */
  private walkFallbackStatement(stmt: AstNodeLike, facts: GuardFacts, imports: FileImportInfo): void {
    if (stmt.type === 'ExpressionStatement') {
      this.snapshotCallsInExpr(stmt.expression, facts, imports)
      return
    }
    if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') {
      this.snapshotCallsInExpr(stmt.argument, facts, imports)
      return
    }
    if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
      this.snapshotCallsInExpr(stmt.right ?? stmt.test, facts, imports)
      const loopFacts = cloneGuardFacts(facts)
      this.walkStatementsForGuards(getBlockStatements(stmt.body), loopFacts, imports)
      assignGuardFacts(facts, intersectGuardFacts(facts, loopFacts))
    }
  }

  /**
   * Prepare entrypoints and taint sources matching the standalone Python taint model.
   * @param analyzer - Python analyzer instance.
   * @param dir - Project root directory.
   * @param moduleManager - Module manager from topScope.
   * @param fileManager - File manager from topScope.
   * @returns {void}
   */
  prepareEntryPoints(analyzer: any, dir: any, moduleManager: any, fileManager: any): void {
    const funCallEntryPoints: any[] = []
    const fileEntryPoints: any[] = []
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const pythonDefaultRule = loadPythonDefaultRule()
      if (Array.isArray(pythonDefaultRule) && pythonDefaultRule[0]?.sources?.TaintSource) {
        appendTaintSources(this.checkerRuleConfigContent, pythonDefaultRule[0].sources.TaintSource)
      }
      const { pyFcEntryPointArray, pyFcEntryPointSourceArray } = findPythonFcEntryPointAndSource(
        dir,
        fileManager,
        analyzer
      )
      if (pyFcEntryPointArray) funCallEntryPoints.push(...pyFcEntryPointArray)
      appendTaintSources(this.checkerRuleConfigContent, pyFcEntryPointSourceArray)
    }

    if (Config.entryPointMode !== 'SELF_COLLECT' && !lodash.isEmpty(ruleConfigEntryPoints)) {
      this.collectRuleConfigEntryPoints(ruleConfigEntryPoints, funCallEntryPoints, fileEntryPoints)
    }

    this.resolveFunCallEntryPoints(funCallEntryPoints, moduleManager, dir)
    this.resolveFileEntryPoints(fileEntryPoints, analyzer, fileManager)

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      fullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      const cgEntryPoints = fullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
        analyzer.ainfo?.callgraph,
        analyzer
      )
      const fullFileEntryPoints = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      for (const ep of [...cgEntryPoints, ...fullFileEntryPoints]) {
        if (!hasEntryPoint(this.entryPoints, ep)) this.entryPoints.push(ep)
      }
    }

    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  /**
   * Partition rule-configured entrypoints into function-call and file-level entries.
   * @param ruleConfigEntryPoints - Entrypoints loaded from rule_config.
   * @param funCallEntryPoints - Target list for function-call entrypoints.
   * @param fileEntryPoints - Target list for file-level entrypoints.
   * @returns {void}
   */
  private collectRuleConfigEntryPoints(
    ruleConfigEntryPoints: any[],
    funCallEntryPoints: any[],
    fileEntryPoints: any[]
  ): void {
    for (const entrypoint of ruleConfigEntryPoints) {
      if (entrypoint.functionName) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = entrypoint.filePath
        entryPoint.functionName = entrypoint.functionName
        entryPoint.attribute = entrypoint.attribute
        funCallEntryPoints.push(entryPoint)
      } else {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entryPoint.filePath = entrypoint.filePath
        entryPoint.attribute = entrypoint.attribute
        fileEntryPoints.push(entryPoint)
      }
    }
  }

  /**
   * Resolve function-call entrypoint descriptors to analyzer function closures.
   * @param funCallEntryPoints - Collected function-call entrypoints.
   * @param moduleManager - Module manager from topScope.
   * @param dir - Project root directory.
   * @returns {void}
   */
  private resolveFunCallEntryPoints(funCallEntryPoints: any[], moduleManager: any, dir: any): void {
    const fclosIndex = buildFclosIndex(moduleManager, dir, extractRelativePath)
    let unmatchedCount = 0
    for (const funCallEntryPoint of funCallEntryPoints) {
      let valFuncs = lookupFclos(fclosIndex, funCallEntryPoint.filePath, funCallEntryPoint.functionName)
      if (lodash.isEmpty(valFuncs)) {
        unmatchedCount++
        continue
      }
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast?.fdef)
      valFuncs = valFuncs.filter((value: any) => value?.ast?.node != null)
      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = funCallEntryPoint.filePath
        entryPoint.functionName = funCallEntryPoint.functionName
        entryPoint.attribute = funCallEntryPoint.attribute
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        if (!hasEntryPoint(this.entryPoints, entryPoint)) this.entryPoints.push(entryPoint)
      }
    }
    if (unmatchedCount > 0) logger.info(`${unmatchedCount} entrypoints unmatched`)
  }

  /**
   * Resolve file-level entrypoint descriptors to analyzer compile-unit scopes.
   * @param fileEntryPoints - Collected file-level entrypoints.
   * @param analyzer - Python analyzer instance.
   * @param fileManager - File manager from topScope.
   * @returns {void}
   */
  private resolveFileEntryPoints(fileEntryPoints: any[], analyzer: any, fileManager: any): void {
    for (const fileEntryPoint of fileEntryPoints) {
      const fullFilePath = `${Config.maindir}${fileEntryPoint.filePath}`.replace('//', '/')
      const fileUuid = fileManager[fullFilePath]
      const file = analyzer.symbolTable.get(fileUuid)
      if (file?.ast?.node?.type === 'CompileUnit') {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entryPoint.scopeVal = file
        entryPoint.argValues = undefined
        entryPoint.functionName = undefined
        entryPoint.filePath = file?.ast?.node?.sourcefile || file?.ast?.node?.loc?.sourcefile
        entryPoint.attribute = fileEntryPoint.attribute
        entryPoint.packageName = undefined
        entryPoint.entryPointSymVal = file
        if (!hasEntryPoint(this.entryPoints, entryPoint)) this.entryPoints.push(entryPoint)
      }
    }
  }

  /**
   * Track rule-configured argument taint sources and evaluate CWE-918 SSRF sinks.
   * Intentionally bypasses generic rule_config sink matching so safe fixed-URL or guarded calls
   * cannot be flagged by overly broad rules.
   * @param analyzer - Python analyzer instance.
   * @param scope - Current scope.
   * @param node - CallExpression AST node.
   * @param state - Current symbolic state.
   * @param info - Call hook payload containing `fclos` and `callInfo`.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkSsrfSink(node, fclos, callInfo, state)
  }

  /**
   * Evaluate a call expression against supported Python HTTP client SSRF sinks.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call metadata.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkSsrfSink(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    if (!fclos || typeof fclos.qid !== 'string') return
    const sourceFile = node?.loc?.sourcefile
    const fileKey = sourceFile ? toCanonicalRelativePath(sourceFile) : ''
    const imports = this.fileImports.get(fileKey) ?? createEmptyImportInfo()
    const snapshot = this.callGuardSnapshots.get(node)
    const cleanQid = stripCopyCloneTags(fclos.qid)
    const sinkMatch =
      (!isLocalProjectSymbol(fclos) ? matchDirectHttpSink(cleanQid, sourceFile, this.localShadowedModules) : null) ??
      matchClientInstanceSink(fclos, callInfo, sourceFile, this.localShadowedModules) ??
      (!isLocalProjectSymbol(fclos)
        ? matchUrllibSink(fclos, cleanQid, node, sourceFile, imports, this.localShadowedModules, snapshot)
        : null)
    if (!sinkMatch) return

    const args = callInfo?.callArgs?.args ?? []
    const kwargs = resolveKwargs(args)
    const candidates = extractUrlArgCandidates(args, kwargs, sinkMatch.urlPosIndex)
    if (candidates.length === 0) return

    const urlExpr = resolveAstUrlExpr(node, sinkMatch.urlPosIndex, snapshot)
    const urlVal = candidates[0]
    const classification = this.classifyUrlContext(urlExpr, urlVal, sinkMatch, snapshot, imports)
    if (classification.safe) return

    const description = appendRedirectCaveat(classification.reason, kwargs)
    this.reportTaintedCandidates(node, fclos, candidates, sinkMatch.sinkRule, description, state)
  }

  /**
   * Classify URL safety and risk level from AST expression, guard snapshot, and symbolic value.
   * @param urlExpr - AST node for the target URL argument.
   * @param urlVal - Symbolic value of the target URL argument.
   * @param sinkMatch - Matched HTTP sink specification.
   * @param snapshot - Flow-sensitive guard snapshot at this call site.
   * @param imports - File import metadata.
   * @returns {UrlRiskClassification} Safety and categorized risk description.
   */
  private classifyUrlContext(
    urlExpr: AstNodeLike | undefined,
    urlVal: SymbolicValueLike | undefined,
    sinkMatch: SinkMatch,
    snapshot: CallSiteSnapshot | undefined,
    imports: FileImportInfo
  ): UrlRiskClassification {
    if (urlExpr?.type === 'Literal' && typeof urlExpr.value === 'string') return SAFE_URL_RESULT
    if (snapshot && urlExpr?.type === 'Identifier' && typeof urlExpr.name === 'string') {
      return this.classifyUrlIdentifier(urlExpr, sinkMatch, snapshot, imports)
    }
    if (snapshot && urlExpr) return this.classifyResolvedUrlExpr(urlExpr, snapshot, imports, sinkMatch.apiName)
    return this.classifyFallbackUrl(urlVal, sinkMatch)
  }

  /**
   * Classify a target URL passed as an identifier using guard facts and its defining expression.
   * @param urlExpr - Identifier AST node for the URL variable.
   * @param sinkMatch - Matched HTTP sink specification.
   * @param snapshot - Call-site guard snapshot.
   * @param imports - File import metadata.
   * @returns {UrlRiskClassification} Safety and risk category.
   */
  private classifyUrlIdentifier(
    urlExpr: AstNodeLike,
    sinkMatch: SinkMatch,
    snapshot: CallSiteSnapshot,
    imports: FileImportInfo
  ): UrlRiskClassification {
    const varName = urlExpr.name as string
    if (snapshot.safeUrlVars.has(varName)) return SAFE_URL_RESULT
    const reqOrigin = sinkMatch.isUrllibOpen ? snapshot.reqAliases.get(varName) : undefined
    if (reqOrigin && snapshot.safeUrlVars.has(reqOrigin)) return SAFE_URL_RESULT
    const defExpr = snapshot.urlDefExprs.get(varName)
    if (defExpr && defExpr !== urlExpr) {
      return this.classifyResolvedUrlExpr(defExpr, snapshot, imports, sinkMatch.apiName)
    }
    return this.classifyResolvedUrlExpr(urlExpr, snapshot, imports, sinkMatch.apiName)
  }

  /**
   * Classify a URL call site when no AST snapshot is available.
   * @param urlVal - Symbolic value of the URL argument.
   * @param sinkMatch - Matched HTTP sink specification.
   * @returns {UrlRiskClassification} Conservative `[direct-url]` classification.
   */
  private classifyFallbackUrl(urlVal: SymbolicValueLike | undefined, sinkMatch: SinkMatch): UrlRiskClassification {
    const isReqWrapper =
      sinkMatch.isUrllibOpen &&
      typeof urlVal?.qid === 'string' &&
      REQUEST_WRAPPER_QID_REGEX.test(stripCopyCloneTags(urlVal.qid))
    const reason = isReqWrapper
      ? `[direct-url] ${sinkMatch.apiName} sends a urllib.request.Request built from an unvalidated untrusted URL (CWE-918).`
      : `[direct-url] ${sinkMatch.apiName} sends a request to an unvalidated untrusted URL, enabling Server-Side Request Forgery (CWE-918).`
    return { safe: false, category: DIRECT_URL_CATEGORY, reason }
  }

  /**
   * Classify a resolved URL AST expression (direct, literal, inline `Request(...)`, or constructed).
   * @param expr - Resolved URL AST expression.
   * @param snapshot - Guard snapshot at call site.
   * @param imports - File import metadata.
   * @param apiName - Sink API name.
   * @returns {UrlRiskClassification} Safety and category classification.
   */
  private classifyResolvedUrlExpr(
    expr: AstNodeLike,
    snapshot: CallSiteSnapshot,
    imports: FileImportInfo,
    apiName: string
  ): UrlRiskClassification {
    if (expr.type === 'Literal' && typeof expr.value === 'string') return SAFE_URL_RESULT
    if (isStaticUrllibRequestCall(expr, imports, snapshot.shadowedVars)) return SAFE_URL_RESULT
    const reqUrlVar = extractUrllibRequestUrlVar(expr, imports, snapshot.shadowedVars)
    if (reqUrlVar && snapshot.safeUrlVars.has(reqUrlVar)) return SAFE_URL_RESULT
    if (
      expr.type === 'BinaryExpression' ||
      (expr.type === 'CallExpression' && expr.callee?.property?.name === 'format')
    ) {
      return classifyConstructedUrlExpr(expr, snapshot, imports, apiName)
    }
    return {
      safe: false,
      category: DIRECT_URL_CATEGORY,
      reason: `[direct-url] ${apiName} sends a request to an unvalidated untrusted URL, enabling Server-Side Request Forgery (CWE-918).`,
    }
  }

  /**
   * Emit CWE-918 findings for tainted URL candidate values using YASA's standard taint pipeline.
   * @param node - Sink CallExpression AST node.
   * @param fclos - Callee closure symbolic value.
   * @param candidates - Symbolic values representing the URL argument.
   * @param sinkRule - Canonical sink rule identifier.
   * @param description - Categorized human-readable finding description.
   * @param state - Symbolic state with callstack and callsites.
   * @returns {void}
   */
  private reportTaintedCandidates(
    node: any,
    fclos: SymbolicValueLike | undefined,
    candidates: SymbolicValueLike[],
    sinkRule: string,
    description: string,
    state: any
  ): void {
    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      candidates,
      null,
      TAINT_TAG_NAME_PYTHON,
      true,
      []
    ) as TaintMatchResult[] | undefined
    if (!Array.isArray(matched) || matched.length === 0) return

    const ruleName = `${sinkRule}\nSINK Attribute: ${CWE_918}`
    for (const item of matched) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        description,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME_PYTHON,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!finding) continue
      finding.ruleId = sinkRule
      finding.cwe = CWE_918
      const siteKey = buildReportedSiteKey(finding, node, sinkRule)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = PythonSsrfChecker

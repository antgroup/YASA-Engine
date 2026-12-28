import { SymbolValue } from '../../../common/value/symbolic'

const AstUtil = require('../../../../../util/ast-util')
const completeEntryPoint = require('../../../../../checker/taint/common-kit/entry-points-util')

/** Server methods on *rest.Server that register routes or global middlewares */
export const GOZERO_SERVER_ROUTE_METHODS = new Set<string>(['AddRoute', 'AddRoutes', 'Use'])

/** Out-parameter request parsers in github.com/zeromicro/go-zero/rest/httpx: args[1] receives user input */
export const GOZERO_HTTPX_PARSE_FUNCS = new Set<string>([
  'Parse',
  'ParseJsonBody',
  'ParseForm',
  'ParsePath',
  'ParseHeaders',
])

/** Pattern matching any go-zero rest package import path (modern zeromicro + legacy tal-tech) */
const GOZERO_REST_PKG_RE = /(?:^|[./"'])github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest(?:$|[./"'])/

/** Pattern matching the exact go-zero root rest package import path (where rest.Server is defined) */
const GOZERO_REST_ROOT_PKG_RE = /(?:^|[./"'])github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest(?:$|["'])/

/** Pattern matching go-zero rest package QID */
const GOZERO_REST_PKG_EXACT_RE = /(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest$/

/** Pattern matching any non-go-zero package whose final segment is `/rest` */
const ANY_REST_IMPORT_RE = /(?:^|\/)rest(?:$|["'])/

/** Pattern matching go-zero rest server factory / type QIDs */
const GOZERO_SERVER_QID_RE =
  /github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\.(?:MustNewServer\(|NewServer\(|Server\b)/

/** Pattern matching *rest.Server / rest.Server rtype strings */
const GOZERO_SERVER_RTYPE_RE = /(?:^|[.*/])rest\.Server\b|github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\.Server\b/

/** Pattern matching fully-qualified go-zero rest.Server rtype strings */
const GOZERO_SERVER_FULL_RTYPE_RE = /github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\.Server\b/

/** Pattern matching a QID that explicitly points to a non-go-zero `<pkg>/rest.*` package */
const QUALIFIED_REST_QID_RE = /(?:^|[./])[^./]+\/rest\./

/** Pattern matching go-zero rest/httpx function QIDs: captures function name */
const GOZERO_HTTPX_CALL_QID_RE = /(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\/httpx\.(\w+)$/

/** Pattern matching go-zero rest/pathvar.Vars QID */
const GOZERO_PATHVAR_VARS_QID_RE = /(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\/pathvar\.Vars$/

/** Pattern matching go-zero rest package call QID: captures function name */
const GOZERO_REST_CALL_QID_RE = /(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\.(\w+)$/

/** Pattern matching net/http.ResponseWriter type */
const HTTP_RESPONSE_WRITER_RE = /(?:^|[.*/])(?:net\/)?http\.ResponseWriter\b/

/** Pattern matching *http.Request / http.Request type */
const HTTP_REQUEST_RE = /(?:^|[.*/])\*?(?:net\/)?http\.Request\b/

/** Pattern matching http.HandlerFunc / http.Handler type */
const HTTP_HANDLER_TYPE_RE = /(?:^|[.*/])(?:net\/)?http\.Handler(?:Func)?\b/

/** Pattern matching *rest.Server parameter in pretty-printed parameter lists */
const GOZERO_SERVER_PARAM_RE = /(?:^|[\s,(:])\*?(?:github\.com\/(?:zeromicro|tal-tech)\/go-zero\/)?rest\.Server\b/

/**
 * Standard *http.Request fields carrying untrusted HTTP input.
 * Note: r.Context() is intentionally excluded to avoid false positives on QueryContext / CommandContext / WithContext.
 */
export const DEFAULT_GOZERO_HTTP_REQ_FIELDS: readonly string[] = [
  'URL',
  'Body',
  'Header',
  'Host',
  'RequestURI',
  'RemoteAddr',
  'Form',
  'PostForm',
  'MultipartForm',
  'Trailer',
]

/**
 * Standard *http.Request return-value methods carrying untrusted HTTP input.
 * Note: 'Context' is strictly excluded!
 */
export const DEFAULT_GOZERO_HTTP_REQ_METHODS: readonly string[] = [
  'FormValue',
  'PostFormValue',
  'FormFile',
  'Cookie',
  'Cookies',
  'Referer',
  'UserAgent',
  'PathValue',
  'MultipartReader',
  'BasicAuth',
]

export const DEFAULT_GOZERO_URL_METHODS: readonly string[] = ['Query', 'String', 'EscapedPath', 'EscapedFragment']
export const DEFAULT_GOZERO_URL_VALUES_METHODS: readonly string[] = ['Get']
export const DEFAULT_GOZERO_HTTP_HEADER_METHODS: readonly string[] = ['Get', 'Values']

interface GoZeroSinkSpec {
  args: string[]
  attribute: string
  calleeType: string
  fsig: string
}

interface GoZeroProjectInfo {
  goZeroFiles: Set<string>
  hasGoZeroPkg: boolean
  goZeroRestServerFiles: Set<string>
  hasGoZeroRestServerPkg: boolean
  nonGoZeroRestFiles: Set<string>
}

export interface DiscoveredGoZeroRoute {
  method: string
  path?: string
  handlerName: string
  file?: string
  line?: number
  kind: 'route' | 'middleware'
}

export interface CollectedGoZeroEntry {
  fclos: any
  handlerName: string
  method: string
  path?: string
  kind: 'route' | 'middleware'
}

export interface GoZeroRouteCollectionResult {
  entries: CollectedGoZeroEntry[]
}

const processedRouteRegistry = new Set<string>()
const processedMiddlewareRegistry = new Set<string>()
const discoveredRoutes: DiscoveredGoZeroRoute[] = []
let projectInfoCache = new WeakMap<object, GoZeroProjectInfo>()

/**
 * Safely render an rtype value (string, AST node, or wrapper `{ definiteType }`) to string.
 * @param rtype Runtime type representation to render.
 * @returns {string} Rendered type string or empty string.
 */
export function extractRtypeString(rtype: unknown): string {
  if (!rtype) return ''
  if (typeof rtype === 'string') return rtype
  if (typeof rtype !== 'object') return ''
  const obj = rtype as { definiteType?: unknown; name?: unknown }
  if (obj.definiteType) {
    const printed = AstUtil.prettyPrint(obj.definiteType)
    if (printed) return String(printed)
  }
  const direct = AstUtil.prettyPrint(obj)
  if (direct && direct !== 'undefined') return String(direct)
  if (typeof obj.name === 'string') return obj.name
  try {
    return JSON.stringify(obj)
  } catch {
    return ''
  }
}

/**
 * Normalize a value's QID by stripping `<instance_*>` suffixes.
 * @param val Runtime value carrying a `qid` or `logicalQid`.
 * @returns {string} Normalized QID string or empty string.
 */
export function getNormalizedQid(val: unknown): string {
  if (!val || typeof val !== 'object') return ''
  const obj = val as { qid?: unknown; logicalQid?: unknown }
  let raw = ''
  if (typeof obj.qid === 'string') {
    raw = obj.qid
  } else if (typeof obj.logicalQid === 'string') {
    raw = obj.logicalQid
  }
  return raw.replace(/<instance_[^>]*>/g, '')
}

/**
 * Check whether a runtime value represents the go-zero `rest` package.
 * @param val Runtime value to check.
 * @returns {boolean} True when the value represents `github.com/(zeromicro|tal-tech)/go-zero/rest`.
 */
export function isGoZeroRestPackage(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const qid = getNormalizedQid(val)
  if (qid && GOZERO_REST_PKG_EXACT_RE.test(qid)) return true
  const obj = val as { misc_?: { isGoZeroRestPkg?: boolean } }
  return Boolean(obj.misc_?.isGoZeroRestPkg)
}

/**
 * Strictly identify a go-zero `rest.<Fn>` call via resolved import QID (supports import aliases).
 * @param fclos Callee function closure value.
 * @returns {string | null} Function name in `go-zero/rest` or null.
 */
export function getGoZeroRestCallName(fclos: unknown): string | null {
  const qid = getNormalizedQid(fclos)
  if (qid) {
    const match = GOZERO_REST_CALL_QID_RE.exec(qid)
    if (match?.[1]) return match[1]
  }
  const obj = fclos as { object?: unknown; property?: { name?: unknown } } | null | undefined
  if (obj?.object && isGoZeroRestPackage(obj.object) && typeof obj.property?.name === 'string') {
    return obj.property.name
  }
  return null
}

/**
 * Strictly identify a go-zero `httpx.<Fn>` call via resolved import QID (supports import aliases).
 * Rejects any unrelated `myutil.Parse(...)` or local `Parse(...)` function.
 * @param fclos Callee function closure value.
 * @returns {string | null} Function name in `go-zero/rest/httpx` or null.
 */
export function getGoZeroHttpxCallName(fclos: unknown): string | null {
  const qid = getNormalizedQid(fclos)
  if (qid) {
    const match = GOZERO_HTTPX_CALL_QID_RE.exec(qid)
    if (match?.[1]) return match[1]
  }
  const obj = fclos as { object?: unknown; property?: { name?: unknown } } | null | undefined
  if (obj?.object && typeof obj.property?.name === 'string') {
    const objQid = getNormalizedQid(obj.object)
    if (/(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\/httpx$/.test(objQid)) {
      return obj.property.name
    }
  }
  return null
}

/**
 * Strictly check whether a call is one of go-zero `httpx.Parse*` out-parameter parsers.
 * @param fclos Callee function closure value.
 * @returns {boolean} True when callee is a go-zero `httpx.Parse*` function.
 */
export function isGoZeroHttpxParseCall(fclos: unknown): boolean {
  const fnName = getGoZeroHttpxCallName(fclos)
  return Boolean(fnName && GOZERO_HTTPX_PARSE_FUNCS.has(fnName))
}

/**
 * Strictly check whether a call is go-zero `pathvar.Vars(r)`.
 * @param fclos Callee function closure value.
 * @returns {boolean} True when callee is `go-zero/rest/pathvar.Vars`.
 */
export function isGoZeroPathvarVarsCall(fclos: unknown): boolean {
  const qid = getNormalizedQid(fclos)
  if (qid && GOZERO_PATHVAR_VARS_QID_RE.test(qid)) return true
  const obj = fclos as { object?: unknown; property?: { name?: unknown } } | null | undefined
  if (obj?.object && obj.property?.name === 'Vars') {
    const objQid = getNormalizedQid(obj.object)
    return /(?:^|\.)github\.com\/(?:zeromicro|tal-tech)\/go-zero\/rest\/pathvar$/.test(objQid)
  }
  return false
}

/**
 * Check whether a runtime value is an `http.ResponseWriter`.
 * @param val Runtime value to inspect.
 * @returns {boolean} True when the value represents an `http.ResponseWriter`.
 */
export function isHttpResponseWriterValue(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const obj = val as { rtype?: unknown; misc_?: { isHttpResponseWriter?: boolean } }
  if (obj.misc_?.isHttpResponseWriter) return true
  const rtypeStr = extractRtypeString(obj.rtype).replace(/"/g, '').trim()
  return HTTP_RESPONSE_WRITER_RE.test(rtypeStr)
}

/**
 * Check whether a runtime value is a tracked `http.Header` from `w.Header()`.
 * @param val Runtime value to inspect.
 * @returns {boolean} True when the value is a tracked `http.Header`.
 */
export function isTrackedHttpHeaderValue(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const obj = val as { misc_?: { isHttpHeader?: boolean; httpResponseWriter?: unknown } }
  return Boolean(obj.misc_?.isHttpHeader && obj.misc_?.httpResponseWriter)
}

/**
 * Check whether a runtime value is an `*http.Request` / `http.Request`.
 * @param val Runtime value to inspect.
 * @returns {boolean} True when the value represents an `*http.Request`.
 */
export function isHttpRequestValue(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false
  const obj = val as { rtype?: unknown }
  const rtypeStr = extractRtypeString(obj.rtype).replace(/"/g, '').trim()
  return HTTP_REQUEST_RE.test(rtypeStr)
}

/**
 * Inspect top-level ImportExpression declarations inside a CompileUnit AST node.
 * @param astNode CompileUnit AST node.
 * @param info Mutable GoZeroProjectInfo accumulator.
 */
function inspectCompileUnitImports(astNode: any, info: GoZeroProjectInfo): void {
  if (astNode?.type !== 'CompileUnit' || !Array.isArray(astNode.body)) return
  const srcFile = astNode.loc?.sourcefile
  for (const stmt of astNode.body) {
    const importPath = stmt?.init?.type === 'ImportExpression' ? stmt.init.from?.value : undefined
    if (typeof importPath !== 'string') continue
    if (GOZERO_REST_PKG_RE.test(importPath)) {
      info.hasGoZeroPkg = true
      if (srcFile) info.goZeroFiles.add(srcFile)
      if (GOZERO_REST_ROOT_PKG_RE.test(importPath)) {
        info.hasGoZeroRestServerPkg = true
        if (srcFile) info.goZeroRestServerFiles.add(srcFile)
      }
    } else if (ANY_REST_IMPORT_RE.test(importPath) && srcFile) {
      info.nonGoZeroRestFiles.add(srcFile)
    }
  }
}

/**
 * Record package-level go-zero references discovered on a package object's child fields.
 * @param obj Package object containing `_field`.
 * @param info Mutable GoZeroProjectInfo accumulator.
 * @param recurse Callback to inspect nested child objects.
 */
function inspectPackageFields(obj: any, info: GoZeroProjectInfo, recurse: (child: any) => void): void {
  if (!obj._field || typeof obj._field !== 'object') return
  let pkgImportsGoZero = false
  let pkgImportsGoZeroRootRest = false

  for (const key of Object.keys(obj._field)) {
    const child = obj._field[key]
    if (!child || typeof child !== 'object') continue
    if (typeof child.qid === 'string' && GOZERO_REST_PKG_RE.test(child.qid)) {
      pkgImportsGoZero = true
      info.hasGoZeroPkg = true
      if (GOZERO_REST_PKG_EXACT_RE.test(child.qid)) {
        pkgImportsGoZeroRootRest = true
        info.hasGoZeroRestServerPkg = true
      }
      const parentFile = obj.ast?.node?.loc?.sourcefile
      if (parentFile) {
        info.goZeroFiles.add(parentFile)
        if (pkgImportsGoZeroRootRest) info.goZeroRestServerFiles.add(parentFile)
      }
    }
    recurse(child)
  }

  if (!pkgImportsGoZero) return
  for (const key of Object.keys(obj._field)) {
    const siblingFile = obj._field[key]?.ast?.node?.loc?.sourcefile
    if (siblingFile) {
      info.goZeroFiles.add(siblingFile)
      if (pkgImportsGoZeroRootRest) info.goZeroRestServerFiles.add(siblingFile)
    }
  }
}

/**
 * Collect confirmed go-zero/rest import provenance across the analyzed packageManager.
 * Strictly requires actual `github.com/(zeromicro|tal-tech)/go-zero/rest*` imports or package QIDs.
 * @param packageManager Analyzer package manager tree (`topScope.context.packages`).
 * @returns {GoZeroProjectInfo} Confirmed go-zero file sets and import flags.
 */
function collectGoZeroProjectInfo(packageManager: any): GoZeroProjectInfo {
  const info: GoZeroProjectInfo = {
    goZeroFiles: new Set<string>(),
    hasGoZeroPkg: false,
    goZeroRestServerFiles: new Set<string>(),
    hasGoZeroRestServerPkg: false,
    nonGoZeroRestFiles: new Set<string>(),
  }
  if (!packageManager || typeof packageManager !== 'object') return info

  const cached = projectInfoCache.get(packageManager)
  if (cached) return cached

  const visited = new Set<any>()
  const inspectPackageObj = (obj: any, depth: number) => {
    if (!obj || typeof obj !== 'object' || visited.has(obj) || depth > 14) return
    visited.add(obj)

    inspectCompileUnitImports(obj.ast?.node || obj.ast?.fdef, info)
    if (obj.vtype === 'package' && typeof obj.qid === 'string' && GOZERO_REST_PKG_RE.test(obj.qid)) {
      info.hasGoZeroPkg = true
      if (GOZERO_REST_PKG_EXACT_RE.test(obj.qid)) {
        info.hasGoZeroRestServerPkg = true
      }
    }
    inspectPackageFields(obj, info, (child) => inspectPackageObj(child, depth + 1))
  }

  inspectPackageObj(packageManager, 0)
  projectInfoCache.set(packageManager, info)
  return info
}

/**
 * Check whether a QID explicitly points to a non-go-zero `<pkg>/rest.*` package.
 * @param qid Candidate QID string.
 * @returns {boolean} True when the QID belongs to a non-go-zero `rest` package.
 */
function hasNonGoZeroRestQid(qid: unknown): boolean {
  return typeof qid === 'string' && QUALIFIED_REST_QID_RE.test(qid) && !GOZERO_REST_PKG_RE.test(qid)
}

/**
 * Verify that an unqualified `*rest.Server` type comes from a confirmed go-zero/rest import context.
 * @param packageManager Analyzer package manager tree.
 * @param sourceFile Current call-site source file path.
 * @returns {boolean} True when the project/file has confirmed `go-zero/rest` import without conflicting local `rest`.
 */
function isConfirmedGoZeroServerContext(packageManager?: unknown, sourceFile?: string): boolean {
  if (!packageManager || typeof packageManager !== 'object') return false
  const info = collectGoZeroProjectInfo(packageManager)
  if (!info.hasGoZeroRestServerPkg) return false
  return !(sourceFile && info.nonGoZeroRestFiles.has(sourceFile) && !info.goZeroRestServerFiles.has(sourceFile))
}

/**
 * Determine whether calleeObject is a confirmed go-zero `*rest.Server`.
 * When matching by unqualified `rtype = *rest.Server`, requires confirmed `go-zero/rest` import provenance
 * so local custom `myapp/rest.Server` types are never misidentified.
 * @param calleeObject Receiver object of `AddRoute` / `AddRoutes` / `Use`.
 * @param packageManager Optional analyzer package manager for import verification.
 * @param sourceFile Optional source file path of the call site.
 * @returns {boolean} True when calleeObject is a confirmed go-zero `*rest.Server`.
 */
export function isGoZeroServer(calleeObject: unknown, packageManager?: unknown, sourceFile?: string): boolean {
  if (!calleeObject || typeof calleeObject !== 'object') return false
  const obj = calleeObject as { qid?: unknown; rtype?: unknown }
  if (typeof obj.qid === 'string' && GOZERO_SERVER_QID_RE.test(obj.qid)) return true

  const rtypeStr = extractRtypeString(obj.rtype)
  if (!rtypeStr || !GOZERO_SERVER_RTYPE_RE.test(rtypeStr)) return false
  if (GOZERO_SERVER_FULL_RTYPE_RE.test(rtypeStr)) return true
  if (hasNonGoZeroRestQid(obj.qid)) return false

  return isConfirmedGoZeroServerContext(packageManager, sourceFile)
}

/**
 * Build default go-zero / net/http taint sources (all tagged GO_INPUT; r.Context() strictly excluded).
 * @returns {{ TaintSource: any[]; FuncCallArgTaintSource: any[]; FuncCallReturnValueTaintSource: any[] }} Default source rules.
 */
export function getGoZeroEntryPointAndSource(): {
  TaintSource: any[]
  FuncCallArgTaintSource: any[]
  FuncCallReturnValueTaintSource: any[]
} {
  const TaintSource: any[] = []
  const FuncCallArgTaintSource: any[] = []
  const FuncCallReturnValueTaintSource: any[] = []

  const reqTypes = ['*http.Request', '*net/http.Request']
  for (const reqType of reqTypes) {
    for (const fieldName of DEFAULT_GOZERO_HTTP_REQ_FIELDS) {
      TaintSource.push({
        className: reqType,
        introPoint: 4,
        kind: 'GO_INPUT',
        path: fieldName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
    for (const methodName of DEFAULT_GOZERO_HTTP_REQ_METHODS) {
      FuncCallReturnValueTaintSource.push({
        values: [0],
        calleeType: reqType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: methodName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  for (const methodName of DEFAULT_GOZERO_URL_METHODS) {
    FuncCallReturnValueTaintSource.push({
      values: [0],
      calleeType: '*url.URL',
      introPoint: 4,
      kind: 'GO_INPUT',
      fsig: methodName,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }

  for (const methodName of DEFAULT_GOZERO_URL_VALUES_METHODS) {
    FuncCallReturnValueTaintSource.push({
      values: [0],
      calleeType: 'url.Values',
      introPoint: 4,
      kind: 'GO_INPUT',
      fsig: methodName,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }

  for (const headerType of ['http.Header', 'net/http.Header']) {
    for (const methodName of DEFAULT_GOZERO_HTTP_HEADER_METHODS) {
      FuncCallReturnValueTaintSource.push({
        values: [0],
        calleeType: headerType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: methodName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  return {
    TaintSource,
    FuncCallArgTaintSource,
    FuncCallReturnValueTaintSource,
  }
}

/**
 * Build default go-zero framework sinks:
 * - net/http.Redirect (arg 2 -> GoOpenRedirect)
 * - go-zero core/stores/sqlx.SqlConn / sqlx.Session & sqlc.CachedConn SQLi sinks (exact query argument index only,
 *   never matching bound query args or ctx, preventing false positives on parameterized queries)
 * Note: HTML XSS on w.Write / io.WriteString / fmt.Fprintf is handled context-sensitively in GoZeroTaintChecker.
 * @returns {GoZeroSinkSpec[]} Built-in go-zero sink specifications.
 */
export function getGoZeroDefaultSinks(): GoZeroSinkSpec[] {
  const sinks: GoZeroSinkSpec[] = [
    { args: ['2'], attribute: 'GoOpenRedirect', calleeType: 'net/http', fsig: 'Redirect' },
  ]

  const sqlConnTypes = ['sqlx.SqlConn', '*sqlx.SqlConn', 'sqlx.Session']
  for (const connType of sqlConnTypes) {
    sinks.push(
      { args: ['0'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'Exec' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'ExecCtx' },
      { args: ['0'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'Prepare' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'PrepareCtx' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRow' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowCtx' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowPartial' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowPartialCtx' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRows' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowsCtx' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowsPartial' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: connType, fsig: 'QueryRowsPartialCtx' }
    )
  }

  for (const cachedType of ['sqlc.CachedConn', '*sqlc.CachedConn']) {
    sinks.push(
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: cachedType, fsig: 'QueryRowNoCache' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: cachedType, fsig: 'QueryRowNoCacheCtx' },
      { args: ['1'], attribute: 'GoSqlInjection', calleeType: cachedType, fsig: 'QueryRowsNoCache' },
      { args: ['2'], attribute: 'GoSqlInjection', calleeType: cachedType, fsig: 'QueryRowsNoCacheCtx' }
    )
  }

  return sinks
}

/**
 * Retrieve a named field from a symbolic/object runtime value.
 * @param val Runtime value container.
 * @param key Field name to retrieve.
 * @returns {any} Field value if present, otherwise undefined.
 */
function getFieldOnValue(val: any, key: string): any {
  if (!val || typeof val !== 'object') return undefined
  if (val._field && key in val._field) return val._field[key]
  if (val.value && typeof val.value === 'object' && key in val.value) return val.value[key]
  if (val.members && typeof val.members.get === 'function' && val.members.has(key)) return val.members.get(key)
  return undefined
}

/**
 * Collect numeric-indexed entries from a record object into an index map.
 * @param record Source record object.
 * @param indexed Target map keyed by numeric index.
 */
function collectNumericRecordEntries(record: Record<string, any> | undefined, indexed: Map<number, any>): void {
  if (!record || typeof record !== 'object') return
  for (const key of Object.keys(record)) {
    if (/^\d+$/.test(key)) {
      const idx = Number(key)
      if (!indexed.has(idx) && record[key] !== undefined) {
        indexed.set(idx, record[key])
      }
    }
  }
}

/**
 * Extract ordered numeric-indexed elements from a Go slice/array runtime value.
 * @param val Runtime slice or composite value.
 * @returns {any[]} Ordered slice elements.
 */
function getNumericElements(val: any): any[] {
  if (!val || typeof val !== 'object') return []
  const indexed = new Map<number, any>()
  collectNumericRecordEntries(val._field, indexed)
  if (val.value && typeof val.value === 'object' && !Array.isArray(val.value)) {
    collectNumericRecordEntries(val.value, indexed)
  }
  if (val.members && typeof val.members.keys === 'function') {
    for (const k of val.members.keys()) {
      const ks = String(k)
      if (/^\d+$/.test(ks)) {
        const idx = Number(ks)
        if (!indexed.has(idx)) indexed.set(idx, val.members.get(k))
      }
    }
  }
  if (Array.isArray(val.value) && val.vtype !== 'union') {
    val.value.forEach((item: any, idx: number) => {
      if (!indexed.has(idx) && item !== undefined) indexed.set(idx, item)
    })
  }
  return Array.from(indexed.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => v)
}

/**
 * Extract a string literal from a runtime value or corresponding AST node.
 * @param val Runtime argument value.
 * @param astNode Optional AST literal node.
 * @returns {string | undefined} Unquoted string literal or undefined.
 */
export function extractStringLiteral(val: any, astNode?: any): string | undefined {
  if (val?.vtype === 'primitive' && typeof val.value === 'string') {
    return val.value.replace(/^["'`]|["'`]$/g, '')
  }
  if (typeof val?.sid === 'string' && /^["'`].*["'`]$/.test(val.sid)) {
    return val.sid.replace(/^["'`]|["'`]$/g, '')
  }
  if (astNode?.type === 'Literal' && typeof astNode.value === 'string') {
    return astNode.value.replace(/^["'`]|["'`]$/g, '')
  }
  return undefined
}

/**
 * Resolve an HTTP method name from a string literal or `http.Method*` symbol.
 * @param val Runtime value for `rest.Route.Method`.
 * @returns {string} Uppercase HTTP method name or fallback label.
 */
function extractHttpMethodName(val: any): string {
  const lit = extractStringLiteral(val)
  if (lit) return lit.toUpperCase()
  const sid = typeof val?.sid === 'string' ? val.sid : ''
  const match = /^Method(Get|Post|Put|Delete|Patch|Head|Options|Connect|Trace)$/i.exec(sid)
  if (match?.[1]) return match[1].toUpperCase()
  return sid || 'ROUTE'
}

/**
 * Check whether a parameter list matches `func(w http.ResponseWriter, r *http.Request)`.
 * @param params Function parameter AST nodes.
 * @returns {boolean} True when parameters match `http.HandlerFunc`.
 */
function isHttpHandlerFuncSignature(params: any[]): boolean {
  if (!Array.isArray(params) || params.length !== 2) return false
  const p0Type = params[0]?.varType ? String(AstUtil.prettyPrint(params[0].varType) || '') : ''
  const p1Type = params[1]?.varType ? String(AstUtil.prettyPrint(params[1].varType) || '') : ''
  return HTTP_RESPONSE_WRITER_RE.test(p0Type) && HTTP_REQUEST_RE.test(p1Type)
}

/**
 * Check whether an fclos is a direct `func(w http.ResponseWriter, r *http.Request)`.
 * @param fclos Function closure value.
 * @returns {boolean} True when fclos has `http.HandlerFunc` signature.
 */
export function isHttpHandlerFuncFclos(fclos: any): boolean {
  const params = fclos?.ast?.node?.parameters || fclos?.ast?.fdef?.parameters
  return isHttpHandlerFuncSignature(params)
}

/**
 * Check whether a function AST node returns `http.HandlerFunc` or `http.Handler`.
 * @param fnNode Function definition AST node.
 * @returns {boolean} True when return type is an HTTP handler type.
 */
function returnsHttpHandlerType(fnNode: any): boolean {
  if (!fnNode?.returnType) return false
  const retPrinted = String(AstUtil.prettyPrint(fnNode.returnType) || '')
  return HTTP_HANDLER_TYPE_RE.test(retPrinted)
}

/**
 * Check whether a function closure is a go-zero middleware `func(next http.HandlerFunc) http.HandlerFunc`.
 * @param fclos Function closure value.
 * @returns {boolean} True when fclos matches a go-zero middleware signature.
 */
export function isGoZeroMiddlewareFclos(fclos: any): boolean {
  const fnNode = fclos?.ast?.node || fclos?.ast?.fdef
  const params = fnNode?.parameters
  if (!Array.isArray(params) || params.length !== 1) return false
  const p0Type = params[0]?.varType ? String(AstUtil.prettyPrint(params[0].varType) || '') : ''
  if (HTTP_HANDLER_TYPE_RE.test(p0Type)) return true
  return returnsHttpHandlerType(fnNode) && /ResponseWriter/.test(p0Type) && /Request/.test(p0Type)
}

/**
 * Check whether a function closure is a go-zero handler factory `func(svcCtx *svc.ServiceContext) http.HandlerFunc`.
 * @param fclos Function closure value.
 * @returns {boolean} True when fclos is a handler factory returning an HTTP handler.
 */
export function isGoZeroHandlerFactoryFclos(fclos: any): boolean {
  const fnNode = fclos?.ast?.node || fclos?.ast?.fdef
  if (!fnNode || isHttpHandlerFuncFclos(fclos) || isGoZeroMiddlewareFclos(fclos)) return false
  return returnsHttpHandlerType(fnNode)
}

/**
 * Check whether a function closure takes a `*rest.Server` parameter (e.g., `RegisterHandlers`).
 * @param fclos Function closure value.
 * @returns {boolean} True when any parameter has `*rest.Server` type.
 */
export function isGoZeroRegisterHandlersFclos(fclos: any): boolean {
  const params = fclos?.ast?.node?.parameters || fclos?.ast?.fdef?.parameters
  if (!Array.isArray(params) || params.length === 0) return false
  for (const param of params) {
    const typeStr = param?.varType ? String(AstUtil.prettyPrint(param.varType) || '') : ''
    if (GOZERO_SERVER_RTYPE_RE.test(typeStr)) return true
  }
  const printed = AstUtil.prettyPrintAST(params)
  return GOZERO_SERVER_PARAM_RE.test(printed)
}

/**
 * Extract an inner `http.HandlerFunc` AST node from a `ReturnStatement` node if present.
 * @param node Candidate ReturnStatement AST node.
 * @returns {any | null} Inner FunctionDefinition AST node or null.
 */
function extractReturnedHandlerFromReturnStmt(node: any): any | null {
  if (node?.type !== 'ReturnStatement' || !node.argument) return null
  const arg = node.argument
  if (arg.type === 'FunctionDefinition' && isHttpHandlerFuncSignature(arg.parameters)) {
    return arg
  }
  if (
    arg.type === 'CallExpression' &&
    Array.isArray(arg.arguments) &&
    arg.arguments.length === 1 &&
    arg.arguments[0]?.type === 'FunctionDefinition' &&
    isHttpHandlerFuncSignature(arg.arguments[0].parameters)
  ) {
    return arg.arguments[0]
  }
  return null
}

/**
 * Find an inner `FunctionDefinition` returned from a factory or middleware body AST.
 * @param fnNode Enclosing factory or middleware FunctionDefinition AST node.
 * @returns {any | null} Returned inner handler AST node or null.
 */
function findReturnedInnerHandlerAst(fnNode: any): any | null {
  if (!fnNode?.body) return null
  const found: any[] = []
  const childKeys = ['body', 'consequent', 'alternate', 'cases', 'expressions', 'expression']

  const visit = (node: any, depth: number) => {
    if (!node || typeof node !== 'object' || depth > 8 || found.length > 0) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth)
      return
    }
    const returnedHandler = extractReturnedHandlerFromReturnStmt(node)
    if (returnedHandler) {
      found.push(returnedHandler)
      return
    }
    if (node.type === 'FunctionDefinition' && node !== fnNode) return
    for (const key of childKeys) {
      if (node[key]) visit(node[key], depth + 1)
    }
  }
  visit(fnNode.body, 0)
  return found[0] || null
}

/**
 * Build synthetic parameter values for invoking a go-zero middleware or handler factory.
 * @param params Function parameter AST nodes.
 * @param scope Enclosing scope for QID generation.
 * @returns {any[]} Synthetic symbolic argument values.
 */
function buildSyntheticFactoryArgs(params: any[], scope: any): any[] {
  const scopeQid = scope.qid || ''
  return params.map((param: any, idx: number) => {
    const paramName = param?.id?.name
    const argSid = paramName || `<gozero_arg_${idx}>`
    const argSuffix = paramName || `arg_${idx}`
    const argVal = new SymbolValue(scopeQid, {
      sid: argSid,
      qid: `${scopeQid}.${argSuffix}`,
      ast: param,
    })
    if (param?.varType) argVal.rtype = param.varType
    return argVal
  })
}

/**
 * Extract an `http.HandlerFunc` closure from a direct or union return value of a factory/middleware call.
 * @param ret Symbolic return value from executing the factory or middleware.
 * @returns {any | null} Matched handler closure or null.
 */
function extractHandlerFromCallReturn(ret: any): any | null {
  if (ret?.vtype === 'fclos' && isHttpHandlerFuncFclos(ret)) return ret
  if (ret?.vtype === 'union' && Array.isArray(ret.value)) {
    return ret.value.find((v: any) => v?.vtype === 'fclos' && isHttpHandlerFuncFclos(v)) || null
  }
  return null
}

/**
 * Execute a middleware or factory closure with synthetic parameters to capture its returned handler closure.
 * @param candidate Middleware or factory closure value.
 * @param callExpNode Call expression or declaration AST node.
 * @param scope Enclosing scope.
 * @param state Execution state.
 * @param analyzer Active Go analyzer instance.
 * @returns {any | null} Returned `http.HandlerFunc` closure or null.
 */
function executeFactoryOrMiddlewareCandidate(
  candidate: any,
  callExpNode: any,
  scope: any,
  state: any,
  analyzer: any
): any | null {
  if (!analyzer || typeof analyzer.executeCall !== 'function' || !state || !scope) return null
  try {
    const params = candidate.ast?.node?.parameters || candidate.ast?.fdef?.parameters || []
    const synthArgs = buildSyntheticFactoryArgs(params, scope)
    const targetNode = callExpNode || candidate.ast?.node
    const callInfo =
      typeof analyzer.buildCallArgs === 'function'
        ? { callArgs: analyzer.buildCallArgs(targetNode, synthArgs, candidate) }
        : undefined
    const ret = analyzer.executeCall(targetNode, candidate, state, candidate.parent || scope, callInfo)
    return extractHandlerFromCallReturn(ret)
  } catch {
    return null
  }
}

/**
 * Unwrap a middleware (`func(next http.HandlerFunc) http.HandlerFunc`) or factory (`func(...) http.HandlerFunc`)
 * into its inner `func(w http.ResponseWriter, r *http.Request)` closure while preserving receiver/closure context.
 * @param candidate Candidate middleware or factory closure.
 * @param callExpNode Call expression or declaration AST node.
 * @param scope Enclosing scope.
 * @param state Execution state.
 * @param analyzer Active Go analyzer instance.
 * @returns {any | null} Inner `http.HandlerFunc` closure or null.
 */
export function unwrapFactoryOrMiddlewareToHandlerFclos(
  candidate: any,
  callExpNode: any,
  scope: any,
  state: any,
  analyzer: any
): any | null {
  if (!candidate || candidate.vtype !== 'fclos') return null
  if (isHttpHandlerFuncFclos(candidate)) return candidate

  const executed = executeFactoryOrMiddlewareCandidate(candidate, callExpNode, scope, state, analyzer)
  if (executed) return executed

  const fnNode = candidate.ast?.node || candidate.ast?.fdef
  const innerAst = findReturnedInnerHandlerAst(fnNode)
  if (innerAst && analyzer && typeof analyzer.processFunctionDefinition === 'function' && state) {
    try {
      const innerFclos = analyzer.processFunctionDefinition(candidate.parent || scope, innerAst, state)
      if (innerFclos?.vtype === 'fclos') return innerFclos
    } catch {
      return null
    }
  }
  return null
}

/**
 * Check if a runtime value represents a single `rest.Route` struct.
 * @param val Candidate runtime value.
 * @returns {boolean} True when the value has a `Handler` field.
 */
function isRouteStructValue(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return getFieldOnValue(val, 'Handler') !== undefined
}

/**
 * Recursively extract middleware `fclos` values from a middleware argument (single `fclos`, `[]rest.Middleware`, or `rest.ToMiddleware(...)`).
 * @param val Candidate middleware runtime value.
 * @param outMiddlewares Output list receiving discovered middleware closures.
 * @param visited Cycle-prevention visited set.
 */
export function extractMiddlewaresFromValue(val: any, outMiddlewares: any[], visited: Set<any> = new Set()): void {
  if (!val || typeof val !== 'object' || visited.has(val)) return
  visited.add(val)

  if (val.misc_?.goZeroAdaptedMiddleware) {
    extractMiddlewaresFromValue(val.misc_.goZeroAdaptedMiddleware, outMiddlewares, visited)
    return
  }

  if (val.misc_?.isGoZeroWrappedRoutes && Array.isArray(val.misc_.goZeroMiddlewares)) {
    for (const mw of val.misc_.goZeroMiddlewares) {
      extractMiddlewaresFromValue(mw, outMiddlewares, visited)
    }
    return
  }

  if (val.vtype === 'fclos') {
    outMiddlewares.push(val)
    return
  }

  if (val.vtype === 'union' && Array.isArray(val.value)) {
    for (const item of val.value) {
      extractMiddlewaresFromValue(item, outMiddlewares, visited)
    }
    return
  }

  for (const elem of getNumericElements(val)) {
    extractMiddlewaresFromValue(elem, outMiddlewares, visited)
  }
}

/**
 * Extract routes and middlewares from a wrapped `rest.WithMiddlewares(...)` container.
 * @param val Wrapped route container value.
 * @param outMiddlewares Output list receiving middleware closures.
 * @param visited Cycle-prevention visited set.
 * @param visitRoute Callback invoked for each wrapped route entry.
 */
function extractWrappedRoutesAndMiddlewares(
  val: any,
  outMiddlewares: any[],
  visited: Set<any>,
  visitRoute: (route: any) => void
): void {
  if (Array.isArray(val.misc_.goZeroMiddlewares)) {
    for (const mw of val.misc_.goZeroMiddlewares) {
      extractMiddlewaresFromValue(mw, outMiddlewares, visited)
    }
  }
  if (Array.isArray(val.misc_.goZeroRoutes)) {
    for (const rt of val.misc_.goZeroRoutes) {
      visitRoute(rt)
    }
  }
}

/**
 * Recursively extract `rest.Route` objects and `rest.Middleware` values from a runtime argument
 * (raw `[]rest.Route` slice, single `rest.Route`, `rest.WithMiddlewares(...)` wrapper, or union).
 * @param val Candidate route or wrapper runtime value.
 * @param outRoutes Output list receiving route struct values.
 * @param outMiddlewares Output list receiving middleware closures.
 * @param visited Cycle-prevention visited set.
 */
export function extractRoutesAndMiddlewares(
  val: any,
  outRoutes: any[],
  outMiddlewares: any[],
  visited: Set<any> = new Set()
): void {
  if (!val || typeof val !== 'object' || visited.has(val)) return
  visited.add(val)

  if (val.misc_?.goZeroAdaptedMiddleware) {
    outMiddlewares.push(val.misc_.goZeroAdaptedMiddleware)
    return
  }
  if (val.misc_?.isGoZeroWrappedRoutes) {
    extractWrappedRoutesAndMiddlewares(val, outMiddlewares, visited, (rt) =>
      extractRoutesAndMiddlewares(rt, outRoutes, outMiddlewares, visited)
    )
    return
  }
  if (val.vtype === 'union' && Array.isArray(val.value)) {
    for (const item of val.value) {
      extractRoutesAndMiddlewares(item, outRoutes, outMiddlewares, visited)
    }
    return
  }
  if (isRouteStructValue(val)) {
    outRoutes.push(val)
    return
  }
  for (const elem of getNumericElements(val)) {
    extractRoutesAndMiddlewares(elem, outRoutes, outMiddlewares, visited)
  }
}

/**
 * Extract `rest.WithPrefix("/api")` prefix from route option arguments (runtime value or AST).
 * @param argValues Evaluated call argument values.
 * @param astArgs Raw call argument AST nodes.
 * @returns {string} Route path prefix or empty string.
 */
function extractRoutePrefix(argValues: any[], astArgs: any[] | undefined): string {
  for (let i = 1; i < argValues.length; i++) {
    const optVal = argValues[i]
    if (typeof optVal?.misc_?.goZeroPrefix === 'string') {
      return optVal.misc_.goZeroPrefix
    }
  }
  if (!Array.isArray(astArgs)) return ''
  for (let i = 1; i < astArgs.length; i++) {
    const astArg = astArgs[i]
    if (
      astArg?.type === 'CallExpression' &&
      astArg.callee?.type === 'MemberAccess' &&
      astArg.callee.property?.name === 'WithPrefix' &&
      Array.isArray(astArg.arguments) &&
      astArg.arguments.length >= 1
    ) {
      const prefix = extractStringLiteral(undefined, astArg.arguments[0])
      if (prefix) return prefix
    }
  }
  return ''
}

/**
 * Join a go-zero route prefix and relative route path without duplicate slashes.
 * @param prefix Route group prefix.
 * @param routePath Individual route path.
 * @returns {string | undefined} Combined path string or undefined.
 */
function joinRoutePath(prefix: string, routePath: string | undefined): string | undefined {
  if (!prefix) return routePath
  if (!routePath) return prefix
  const cleanPrefix = prefix.replace(/\/+$/, '')
  const cleanPath = routePath.startsWith('/') ? routePath : `/${routePath}`
  return `${cleanPrefix}${cleanPath}`
}

/**
 * Derive a human-readable handler name from an inner closure's parent factory scope or AST.
 * @param fclos Inner handler closure value.
 * @param fallbackPrefix Fallback label when no name can be inferred.
 * @returns {string} Derived handler name.
 */
function deriveHandlerName(fclos: any, fallbackPrefix: string): string {
  const directName = fclos?.ast?.node?.id?.name
  if (directName && directName !== 'main') return String(directName)
  let cur = fclos?.parent
  for (let depth = 0; cur && depth < 5; depth++) {
    const parentFnName = cur?.ast?.node?.id?.name || cur?.ast?.fdef?.id?.name
    if (parentFnName && parentFnName !== 'main' && parentFnName !== 'RegisterHandlers') {
      return String(parentFnName)
    }
    if (typeof cur?.sid === 'string' && cur.sid.endsWith('_scope')) {
      const stripped = cur.sid.slice(0, -'_scope'.length)
      if (stripped && stripped !== 'main' && stripped !== 'RegisterHandlers') {
        return stripped
      }
    }
    cur = cur.parent
  }
  return fallbackPrefix
}

/**
 * Deduplicate and record middleware entries unwrapped from `server.Use` or `rest.WithMiddlewares`.
 * @param middlewares Candidate middleware closures.
 * @param methodKind Label such as `'USE'` or `'MIDDLEWARE'`.
 * @param routePath Optional prefix path associated with the middleware.
 * @param callExpNode Route registration CallExpression AST node.
 * @param scope Enclosing scope.
 * @param state Execution state.
 * @param analyzer Active Go analyzer instance.
 * @param entries Output entry accumulator.
 */
function registerMiddlewareEntries(
  middlewares: any[],
  methodKind: string,
  routePath: string | undefined,
  callExpNode: any,
  scope: any,
  state: any,
  analyzer: any,
  entries: CollectedGoZeroEntry[]
): void {
  for (const mw of middlewares) {
    const inner = unwrapFactoryOrMiddlewareToHandlerFclos(mw, callExpNode, scope, state, analyzer) || mw
    if (!inner || inner.vtype !== 'fclos' || !inner.ast?.node?.loc) continue
    const mwKey = JSON.stringify(inner.ast.node.loc)
    if (processedMiddlewareRegistry.has(mwKey)) continue
    processedMiddlewareRegistry.add(mwKey)

    const handlerName = deriveHandlerName(inner, mw?.ast?.node?.id?.name || '<gozero_middleware>')
    const loc = inner.ast.node.loc || callExpNode.loc
    discoveredRoutes.push({
      method: methodKind,
      path: routePath,
      handlerName,
      file: loc?.sourcefile,
      line: loc?.start?.line,
      kind: 'middleware',
    })
    entries.push({
      fclos: inner,
      handlerName,
      method: methodKind,
      path: routePath,
      kind: 'middleware',
    })
  }
}

/**
 * Resolve the runnable handler closure for a single `rest.Route` struct's `Handler` field.
 * @param handlerVal Runtime value of `rest.Route.Handler`.
 * @param callExpNode Route registration CallExpression AST node.
 * @param scope Enclosing scope.
 * @param state Execution state.
 * @param analyzer Active Go analyzer instance.
 * @returns {any | null} Resolved handler closure or null.
 */
function resolveRouteHandlerFclos(
  handlerVal: any,
  callExpNode: any,
  scope: any,
  state: any,
  analyzer: any
): any | null {
  if (handlerVal?.vtype !== 'fclos') return null
  if (isHttpHandlerFuncFclos(handlerVal)) return handlerVal
  return unwrapFactoryOrMiddlewareToHandlerFclos(handlerVal, callExpNode, scope, state, analyzer) || handlerVal
}

/**
 * Deduplicate and record route entries extracted from `server.AddRoute` / `server.AddRoutes`.
 * @param routeObjs Extracted `rest.Route` struct values.
 * @param prefix Route group prefix.
 * @param callLocKey Serialized location key for the registration call site.
 * @param callExpNode Route registration CallExpression AST node.
 * @param scope Enclosing scope.
 * @param state Execution state.
 * @param analyzer Active Go analyzer instance.
 * @param entries Output entry accumulator.
 */
function registerRouteEntries(
  routeObjs: any[],
  prefix: string,
  callLocKey: string,
  callExpNode: any,
  scope: any,
  state: any,
  analyzer: any,
  entries: CollectedGoZeroEntry[]
): void {
  for (let idx = 0; idx < routeObjs.length; idx++) {
    const routeObj = routeObjs[idx]
    const method = extractHttpMethodName(getFieldOnValue(routeObj, 'Method'))
    const fullPath = joinRoutePath(prefix, extractStringLiteral(getFieldOnValue(routeObj, 'Path')))
    const handlerFclos = resolveRouteHandlerFclos(
      getFieldOnValue(routeObj, 'Handler'),
      callExpNode,
      scope,
      state,
      analyzer
    )
    if (!handlerFclos || handlerFclos.vtype !== 'fclos' || !handlerFclos.ast?.node?.loc) continue

    const handlerLocKey = JSON.stringify(handlerFclos.ast.node.loc)
    const dedupKey = `${callLocKey}#route#${idx}#${handlerLocKey}`
    if (processedRouteRegistry.has(dedupKey)) continue
    processedRouteRegistry.add(dedupKey)

    const handlerName = deriveHandlerName(handlerFclos, `${method} ${fullPath || '<route>'}`)
    const loc = handlerFclos.ast.node.loc || callExpNode.loc
    discoveredRoutes.push({
      method,
      path: fullPath,
      handlerName,
      file: loc?.sourcefile,
      line: loc?.start?.line,
      kind: 'route',
    })
    entries.push({
      fclos: handlerFclos,
      handlerName,
      method,
      path: fullPath,
      kind: 'route',
    })
  }
}

/**
 * Dynamically collect go-zero route handlers and middlewares from:
 * - `server.AddRoute(rest.Route{...}, opts...)`
 * - `server.AddRoutes([]rest.Route{...}, opts...)`
 * - `server.AddRoutes(rest.WithMiddlewares([]rest.Middleware{...}, []rest.Route{...}...), opts...)`
 * - `server.Use(middleware)`
 * @param callExpNode CallExpression AST node.
 * @param calleeObject Receiver object of the method call.
 * @param argValues Evaluated call argument values.
 * @param scope Enclosing scope.
 * @param state Optional execution state.
 * @param analyzer Optional active Go analyzer instance.
 * @returns {GoZeroRouteCollectionResult | null} Collected entries or null if not a go-zero registration call.
 */
export function collectRouteRegistry(
  callExpNode: any,
  calleeObject: any,
  argValues: any[],
  scope: any,
  state?: any,
  analyzer?: any
): GoZeroRouteCollectionResult | null {
  const propertyName: string | undefined = callExpNode?.callee?.property?.name
  if (!propertyName || !GOZERO_SERVER_ROUTE_METHODS.has(propertyName)) return null

  const packageManager = analyzer?.topScope?.context?.packages
  const sourceFile = callExpNode?.loc?.sourcefile
  if (!isGoZeroServer(calleeObject, packageManager, sourceFile)) return null

  const entries: CollectedGoZeroEntry[] = []
  if (propertyName === 'Use') {
    const middlewares: any[] = []
    for (const arg of argValues) {
      extractMiddlewaresFromValue(arg, middlewares)
    }
    registerMiddlewareEntries(middlewares, 'USE', undefined, callExpNode, scope, state, analyzer, entries)
    return { entries }
  }

  const callLocKey = JSON.stringify(callExpNode.loc || {})
  const prefix = extractRoutePrefix(argValues, callExpNode.arguments)
  const routeObjs: any[] = []
  const middlewares: any[] = []

  if (argValues.length > 0) {
    extractRoutesAndMiddlewares(argValues[0], routeObjs, middlewares)
  }
  for (let i = 1; i < argValues.length; i++) {
    const opt = argValues[i]
    if (opt?.misc_?.isGoZeroWrappedRoutes || opt?.misc_?.goZeroAdaptedMiddleware) {
      extractMiddlewaresFromValue(opt, middlewares)
    }
  }

  registerRouteEntries(routeObjs, prefix, callLocKey, callExpNode, scope, state, analyzer, entries)
  registerMiddlewareEntries(
    middlewares,
    'MIDDLEWARE',
    prefix || undefined,
    callExpNode,
    scope,
    state,
    analyzer,
    entries
  )
  return { entries }
}

/**
 * Check whether the analyzed project actually uses `zeromicro/go-zero/rest` (or `tal-tech/go-zero/rest`).
 * Prevents static fallback from ever activating on non-go-zero Go projects (e.g., plain net/http, gin, fiber, local myapp/rest).
 * @param packageManager Analyzer package manager tree.
 * @returns {boolean} True when the project imports go-zero/rest*.
 */
export function isGoZeroProject(packageManager: any): boolean {
  const info = collectGoZeroProjectInfo(packageManager)
  return info.hasGoZeroPkg || info.goZeroFiles.size > 0
}

/**
 * Static fallback Priority 1: collect all `RegisterHandlers(server *rest.Server, ...)` functions as
 * `isPreProcess = true` entrypoints so they run on the persistent symbol table and dynamically
 * register all routes and middlewares with preserved closure scopes.
 * @param packageManager Analyzer package manager tree.
 * @returns {any[]} Pre-process entrypoints for `RegisterHandlers` functions.
 */
export function getGoZeroRegisterHandlerEntrypoints(packageManager: any): any[] {
  const info = collectGoZeroProjectInfo(packageManager)
  if (!info.hasGoZeroRestServerPkg) return []

  const regSymvals = AstUtil.satisfy(
    packageManager,
    (n: any) => n.vtype === 'fclos' && isGoZeroRegisterHandlersFclos(n),
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  if (!regSymvals || regSymvals.length === 0) return []

  const seen = new Set<unknown>()
  const result: any[] = []
  for (const sym of regSymvals) {
    const srcFile = sym?.ast?.node?.loc?.sourcefile
    if (srcFile && info.nonGoZeroRestFiles.has(srcFile) && !info.goZeroRestServerFiles.has(srcFile)) continue
    const key = sym?.ast?.fdef || sym?.ast?.node || sym
    if (seen.has(key)) continue
    seen.add(key)
    result.push(completeEntryPoint(sym, true))
  }
  return result
}

/**
 * Determine whether a source file belongs to a confirmed go-zero handler/middleware module.
 * @param srcFile Candidate Go source file path.
 * @param goZeroFiles Confirmed files importing go-zero/rest*.
 * @returns {boolean} True when the file is eligible for static factory/middleware fallback.
 */
function isEligibleGoZeroFile(srcFile: string | undefined, goZeroFiles: Set<string>): boolean {
  if (!srcFile) return false
  if (goZeroFiles.has(srcFile)) return true
  const normalized = srcFile.replace(/\\/g, '/')
  return /(?:^|\/)(?:handler|handlers|middleware|middlewares)\/[^/]+\.go$/i.test(normalized)
}

/**
 * Pass 1 of static fallback: collect go-zero handler factories and middlewares.
 * @param allFclos All function closures found in the package manager.
 * @param goZeroFiles Confirmed go-zero files.
 * @param seenLocs Deduplication set of serialized AST locations.
 * @param result Output entrypoint array.
 * @param analyzer Optional active Go analyzer instance.
 * @param scope Optional enclosing scope.
 * @param state Optional execution state.
 */
function collectFactoryAndMiddlewareFallbacks(
  allFclos: any[],
  goZeroFiles: Set<string>,
  seenLocs: Set<string>,
  result: any[],
  analyzer?: any,
  scope?: any,
  state?: any
): void {
  for (const sym of allFclos) {
    const srcFile = sym.ast?.node?.loc?.sourcefile
    if (!isEligibleGoZeroFile(srcFile, goZeroFiles)) continue
    if (!isGoZeroHandlerFactoryFclos(sym) && !isGoZeroMiddlewareFclos(sym)) continue

    const unwrapped = unwrapFactoryOrMiddlewareToHandlerFclos(sym, sym.ast?.node, scope || sym.parent, state, analyzer)
    const target = unwrapped || sym
    const locKey = JSON.stringify(target.ast?.node?.loc || sym.ast?.node?.loc)
    if (seenLocs.has(locKey)) continue
    seenLocs.add(locKey)

    const ep = completeEntryPoint(target)
    if (!ep.functionName) {
      ep.functionName = sym.ast?.node?.id?.name || deriveHandlerName(target, '<gozero_handler>')
    }
    result.push(ep)
  }
}

/**
 * Pass 2 of static fallback: collect named direct `http.HandlerFunc` functions only in explicit go-zero files.
 * @param allFclos All function closures found in the package manager.
 * @param goZeroFiles Confirmed go-zero files.
 * @param seenLocs Deduplication set of serialized AST locations.
 * @param result Output entrypoint array.
 */
function collectDirectHandlerFallbacks(
  allFclos: any[],
  goZeroFiles: Set<string>,
  seenLocs: Set<string>,
  result: any[]
): void {
  for (const sym of allFclos) {
    const srcFile = sym.ast?.node?.loc?.sourcefile
    if (!srcFile || !goZeroFiles.has(srcFile)) continue
    if (!isHttpHandlerFuncFclos(sym) || !sym.ast?.node?.id?.name) continue

    const locKey = JSON.stringify(sym.ast.node.loc)
    if (seenLocs.has(locKey)) continue
    seenLocs.add(locKey)

    result.push(completeEntryPoint(sym))
  }
}

/**
 * Static fallback Priority 2: when a go-zero project has neither `main()` nor `RegisterHandlers`
 * (or dynamic collection still found 0 routes), collect go-zero handler factories, middlewares,
 * and direct `http.HandlerFunc` handlers strictly from go-zero files without colliding with plain net/http.
 * @param packageManager Analyzer package manager tree.
 * @param analyzer Optional active Go analyzer instance.
 * @param scope Optional enclosing scope.
 * @param state Optional execution state.
 * @returns {any[]} Fallback entrypoint objects.
 */
export function getGoZeroStaticFallbackHandlers(packageManager: any, analyzer?: any, scope?: any, state?: any): any[] {
  const info = collectGoZeroProjectInfo(packageManager)
  if (!info.hasGoZeroPkg && info.goZeroFiles.size === 0) return []

  const allFclos = AstUtil.satisfy(
    packageManager,
    (n: any) => n.vtype === 'fclos' && Boolean(n.ast?.node?.loc),
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  if (!allFclos || allFclos.length === 0) return []

  const seenLocs = new Set<string>()
  const result: any[] = []
  collectFactoryAndMiddlewareFallbacks(allFclos, info.goZeroFiles, seenLocs, result, analyzer, scope, state)
  collectDirectHandlerFallbacks(allFclos, info.goZeroFiles, seenLocs, result)
  return result
}

/**
 * Reset per-analysis route/middleware deduplication sets and cached project import info.
 */
export function clearProcessedRouteRegistry(): void {
  processedRouteRegistry.clear()
  processedMiddlewareRegistry.clear()
  projectInfoCache = new WeakMap<object, GoZeroProjectInfo>()
}

/**
 * Return a shallow copy of all go-zero routes and middlewares discovered during analysis.
 * @returns {DiscoveredGoZeroRoute[]} Snapshot list of discovered routes and middlewares.
 */
export function getDiscoveredRoutes(): DiscoveredGoZeroRoute[] {
  return discoveredRoutes.slice()
}

/**
 * Clear the discovered go-zero routes list.
 */
export function clearDiscoveredRoutes(): void {
  discoveredRoutes.length = 0
}

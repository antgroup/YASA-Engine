const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const Config = require('../../../config')

const CHECKER_ID = 'taint_flow_python_insecure_tls'
const CWE_295 = 'CWE-295'
const CWE_327 = 'CWE-327'
const MAX_AST_DEPTH = 32

const SINK_REQUESTS_VERIFY = 'python.tls.requests.verify_disabled'
const SINK_HTTPX_VERIFY = 'python.tls.httpx.verify_disabled'
const SINK_AIOHTTP_SSL = 'python.tls.aiohttp.ssl_disabled'
const SINK_URLLIB3_CERT_REQS = 'python.tls.urllib3.cert_reqs_none'
const SINK_URLLIB_CONTEXT = 'python.tls.urllib.unverified_context'
const SINK_SSL_UNVERIFIED = 'python.tls.ssl.unverified_context'
const SINK_SSL_WEAK_PROTO = 'python.tls.ssl.weak_protocol'

const CALLEE_REQUESTS_REQUEST = 'requests.request'
const CALLEE_REQUESTS_SESSION = 'requests.Session'
const CALLEE_HTTPX_REQUEST = 'httpx.request'
const CALLEE_HTTPX_CLIENT = 'httpx.Client'
const CALLEE_AIOHTTP_CONNECTOR = 'aiohttp.TCPConnector'
const CALLEE_AIOHTTP_SESSION = 'aiohttp.ClientSession'
const CALLEE_URLLIB3_FACTORY = 'urllib3.factory'
const CALLEE_URLLIB3_HTTPS_POOL = 'urllib3.HTTPSConnectionPool'
const CALLEE_URLLIB_URLOPEN = 'urllib.urlopen'
const CALLEE_SSL_DEFAULT_CTX = 'ssl.create_default_context'
const CALLEE_SSL_UNVERIFIED_CTX = 'ssl._create_unverified_context'
const CALLEE_SSL_CONTEXT = 'ssl.SSLContext'
const CALLEE_SSL_WRAP_SOCKET = 'ssl.wrap_socket'

const CONST_CERT_NONE = 'CERT_NONE'
const CONST_CERT_REQUIRED = 'CERT_REQUIRED'
const CONST_PROTO_TLS_CLIENT = 'PROTOCOL_TLS_CLIENT'
const CONST_PROTO_TLS = 'PROTOCOL_TLS'
const CONST_PROTO_SSLV23 = 'PROTOCOL_SSLv23'
const CONST_REQUESTS_PKG = 'requests'
const CONST_HTTPX_PKG = 'httpx'
const CONST_AIOHTTP_PKG = 'aiohttp'
const CONST_URLLIB3_PKG = 'urllib3'
const CONST_URLLIB_PKG = 'urllib'
const CONST_URLLIB_REQUEST_PKG = 'urllib.request'
const CONST_SSL_PKG = 'ssl'
const CONST_VERIFY_KW = 'verify'
const CONST_VERIFY_SSL_KW = 'verify_ssl'
const CONST_SSL_CONTEXT_KW = 'ssl_context'
const CONST_FINGERPRINT_KW = 'fingerprint'
const CONST_CERT_REQS_KW = 'cert_reqs'
const CONST_SSL_VERSION_KW = 'ssl_version'
const CONST_CHECK_HOSTNAME_KW = 'check_hostname'

const REQUESTS_SESSION_REQUEST_VERIFY_SLOT = 13
const URLLIB3_HTTPS_POOL_CERT_REQS_SLOT = 11
const SSL_WRAP_SOCKET_VERSION_SLOT = 5

const SHADOWABLE_TOP_MODULES = new Set([
  CONST_REQUESTS_PKG,
  CONST_HTTPX_PKG,
  CONST_AIOHTTP_PKG,
  CONST_URLLIB3_PKG,
  CONST_URLLIB_PKG,
  CONST_SSL_PKG,
])

const REQUESTS_HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request'])

const HTTPX_HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request', 'stream'])

const HTTPX_CLIENT_CTORS = new Set(['Client', 'AsyncClient'])

const AIOHTTP_HTTP_METHODS = new Set([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'head',
  'options',
  'request',
  'ws_connect',
])

const URLLIB3_FACTORIES = new Set(['PoolManager', 'ProxyManager', 'HTTPSConnectionPool', 'connection_from_url'])

const WEAK_SSL_PROTOCOLS = new Set(['PROTOCOL_SSLv2', 'PROTOCOL_SSLv3', 'PROTOCOL_TLSv1', 'PROTOCOL_TLSv1_1'])

const WEAK_TLS_VERSIONS = new Set(['TLSVersion.SSLv3', 'TLSVersion.TLSv1', 'TLSVersion.TLSv1_1'])

const SAFE_TLS_VERSIONS = new Set(['TLSVersion.TLSv1_2', 'TLSVersion.TLSv1_3'])

const SSL_CONST_NAMES = new Set([
  CONST_CERT_NONE,
  CONST_CERT_REQUIRED,
  'CERT_OPTIONAL',
  'PROTOCOL_SSLv2',
  'PROTOCOL_SSLv3',
  CONST_PROTO_SSLV23,
  'PROTOCOL_TLSv1',
  'PROTOCOL_TLSv1_1',
  CONST_PROTO_TLS_CLIENT,
  'PROTOCOL_TLS_SERVER',
  CONST_PROTO_TLS,
])

const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_IDENT = 'Identifier'
const NODE_CALL = 'CallExpression'
const NODE_MEMBER = 'MemberAccess'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IMPORT = 'ImportExpression'
const NODE_SPREAD = 'SpreadElement'
const NODE_DEREF = 'DereferenceExpression'
const NODE_OBJ = 'ObjectExpression'
const NODE_TUPLE = 'TupleExpression'
const NODE_LITERAL = 'Literal'
const NODE_FUNC_DEF = 'FunctionDefinition'
const NODE_CLASS_DEF = 'ClassDefinition'
const NODE_CONDITIONAL = 'ConditionalExpression'
const NODE_RETURN = 'ReturnStatement'
const NODE_THROW = 'ThrowStatement'
const NODE_BREAK = 'BreakStatement'
const NODE_CONTINUE = 'ContinueStatement'

type ObjId = number

interface CatchHandlerLike {
  parameter?: Array<AstNodeLike | null | undefined>
  body?: AstNodeLike | AstNodeLike[]
}
interface AstLocLike {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface AstPropLike {
  type?: string
  key?: AstNodeLike
  value?: AstNodeLike
  argument?: AstNodeLike
}

interface AstNodeLike {
  type?: string
  name?: string
  value?: unknown
  literalType?: string | null
  id?: { name?: string } | string
  left?: AstNodeLike
  right?: AstNodeLike
  init?: AstNodeLike | null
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
  properties?: AstPropLike[]
  parameters?: Array<{ id?: { name?: string } }>
  body?: AstNodeLike | AstNodeLike[]
  handlers?: CatchHandlerLike[]
  finalizer?: AstNodeLike | AstNodeLike[]
  expression?: AstNodeLike
  from?: { value?: string } | null
  imported?: { name?: string; value?: string } | null
  loc?: AstLocLike
  _meta?: { nodehash?: string }
}

interface ImportState {
  requestsAliases: Set<string>
  requestsFuncs: Set<string>
  requestsSessionCtors: Set<string>
  httpxAliases: Set<string>
  httpxFuncs: Set<string>
  httpxClientCtors: Set<string>
  aiohttpAliases: Set<string>
  aiohttpTCPConnectorCtors: Set<string>
  aiohttpClientSessionCtors: Set<string>
  urllib3Aliases: Set<string>
  urllib3Factories: Set<string>
  urllibRootAliases: Set<string>
  urllibRequestAliases: Set<string>
  urllibUrlopenFuncs: Set<string>
  sslAliases: Set<string>
  sslCreateDefaultFuncs: Set<string>
  sslUnverifiedFuncs: Set<string>
  sslContextCtors: Set<string>
  sslWrapSocketFuncs: Set<string>
  sslConstImports: Map<string, string>
  sslTlsVersionAliases: Set<string>
  sslPurposeAliases: Set<string>
}

type ConfigValue =
  | { kind: 'bool'; value: boolean }
  | { kind: 'str'; value: string }
  | { kind: 'none' }
  | { kind: 'sslConst'; name: string }
  | { kind: 'ref'; ids: ObjId[] }
  | { kind: 'dict'; entries: Map<string, ConfigValue> }
  | { kind: 'unknown' }

interface DictObj {
  kind: 'dict'
  entries: Map<string, ConfigValue>
}

interface SslCtxObj {
  kind: 'sslCtx'
  role: 'client' | 'server' | 'generic'
  unverifiedOrigin: boolean
  checkHostnameEnabled: boolean
  checkHostnameDisabled: boolean
  verifyModeNone: boolean
  weakProtocol?: string
  originNode?: AstNodeLike
  checkHostnameDisabledNode?: AstNodeLike
  verifyModeNoneNode?: AstNodeLike
  unsafeVerifyNode?: AstNodeLike
  weakProtoNode?: AstNodeLike
}

interface SessionObj {
  kind: 'session'
  library: 'requests' | 'httpx' | 'aiohttp'
  verifyFalse: boolean
  unsafeCtxIds: Set<ObjId>
  verifyNode?: AstNodeLike
  connectorUnsafe: boolean
  connectorNode?: AstNodeLike
  used: boolean
}

interface ConnectorObj {
  kind: 'connector'
  sslFalse: boolean
  unsafeCtxIds: Set<ObjId>
  originNode?: AstNodeLike
  reported: boolean
}

type HeapObj = DictObj | SslCtxObj | SessionObj | ConnectorObj

interface TlsFacts {
  imports: ImportState
  shadowedVars: Set<string>
  boolBindings: Map<string, boolean>
  strBindings: Map<string, string>
  noneBindings: Set<string>
  sslConstBindings: Map<string, string>
  definiteBound: Set<string>
  varObjIds: Map<string, Set<ObjId>>
  objects: Map<ObjId, HeapObj>
  fnGlobals: Set<string>
}

interface DeferredTopDef {
  stmt: AstNodeLike
  enclosingClass: boolean
}

interface FindingRecord {
  node: AstNodeLike
  originNode?: AstNodeLike
  sinkRule: string
  cwe: string
  desc: string
  entrypointName: string
  filePath: string
}

interface IndexContext {
  filePath: string
  nextObjId: number
  shadowedTop: Set<string>
  deferredTopDefs: DeferredTopDef[]
  emitEnabled: boolean
  enclosingFnName: string
  exitCollectors: TlsFacts[][]
  throwCollectors: TlsFacts[][]
  reportedVerifyCtxIds: Set<ObjId>
  reportedProtoCtxIds: Set<ObjId>
  reportedSessionIds: Set<ObjId>
  reportedConnectorIds: Set<ObjId>
  reportedSites: Set<string>
  findings: FindingRecord[]
}

interface ResolvedCallArgs {
  positional: AstNodeLike[]
  positionalExact: boolean
  kwargs: Map<string, ConfigValue>
  kwNodes: Map<string, AstNodeLike>
  conflictKeys: Set<string>
}

type DictKeyResult = { kind: 'static'; key: string } | { kind: 'dynamic' }

const IMPORT_SET_KEYS: ReadonlyArray<Exclude<keyof ImportState, 'sslConstImports'>> = [
  'requestsAliases',
  'requestsFuncs',
  'requestsSessionCtors',
  'httpxAliases',
  'httpxFuncs',
  'httpxClientCtors',
  'aiohttpAliases',
  'aiohttpTCPConnectorCtors',
  'aiohttpClientSessionCtors',
  'urllib3Aliases',
  'urllib3Factories',
  'urllibRootAliases',
  'urllibRequestAliases',
  'urllibUrlopenFuncs',
  'sslAliases',
  'sslCreateDefaultFuncs',
  'sslUnverifiedFuncs',
  'sslContextCtors',
  'sslWrapSocketFuncs',
  'sslTlsVersionAliases',
  'sslPurposeAliases',
]

/**
 * Create an empty lexical import state for Python TLS libraries.
 * @returns {ImportState} Empty import bindings.
 */
function createEmptyImportState(): ImportState {
  return {
    requestsAliases: new Set(),
    requestsFuncs: new Set(),
    requestsSessionCtors: new Set(),
    httpxAliases: new Set(),
    httpxFuncs: new Set(),
    httpxClientCtors: new Set(),
    aiohttpAliases: new Set(),
    aiohttpTCPConnectorCtors: new Set(),
    aiohttpClientSessionCtors: new Set(),
    urllib3Aliases: new Set(),
    urllib3Factories: new Set(),
    urllibRootAliases: new Set(),
    urllibRequestAliases: new Set(),
    urllibUrlopenFuncs: new Set(),
    sslAliases: new Set(),
    sslCreateDefaultFuncs: new Set(),
    sslUnverifiedFuncs: new Set(),
    sslContextCtors: new Set(),
    sslWrapSocketFuncs: new Set(),
    sslConstImports: new Map(),
    sslTlsVersionAliases: new Set(),
    sslPurposeAliases: new Set(),
  }
}

/**
 * Clone an `ImportState` container for isolated branches and nested scopes.
 * @param src - Source import state.
 * @returns {ImportState} Cloned import state.
 */
function cloneImportState(src: ImportState): ImportState {
  const out = createEmptyImportState()
  for (const key of IMPORT_SET_KEYS) out[key] = new Set(src[key])
  out.sslConstImports = new Map(src.sslConstImports)
  return out
}

/**
 * Merge two string sets into a new union set.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Union set.
 */
function unionStrings(a: Set<string>, b: Set<string>): Set<string> {
  return new Set<string>([...a, ...b])
}

/**
 * Merge two `ObjId` sets into a new union set.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<ObjId>} Union set.
 */
function unionIds(a: Set<ObjId>, b: Set<ObjId>): Set<ObjId> {
  return new Set<ObjId>([...a, ...b])
}

/**
 * Merge import states across branches, retaining only non-shadowed bindings present on both paths.
 * @param a - First branch import state.
 * @param b - Second branch import state.
 * @param shadowedUnion - Shadowed names from either branch.
 * @returns {ImportState} Merged import state.
 */
function mergeImportStates(a: ImportState, b: ImportState, shadowedUnion: Set<string>): ImportState {
  const out = createEmptyImportState()
  for (const key of IMPORT_SET_KEYS) {
    const merged = new Set<string>()
    for (const name of a[key]) {
      if (!shadowedUnion.has(name) && b[key].has(name)) merged.add(name)
    }
    out[key] = merged
  }
  for (const [k, v] of a.sslConstImports.entries()) {
    if (!shadowedUnion.has(k) && b.sslConstImports.get(k) === v) out.sslConstImports.set(k, v)
  }
  return out
}

/**
 * Remove every tracked import binding associated with `localName`.
 * @param state - Import state mutated in place.
 * @param localName - Local identifier being overwritten.
 * @returns {void}
 */
function revokeImportBinding(state: ImportState, localName: string): void {
  for (const key of IMPORT_SET_KEYS) state[key].delete(localName)
  state.sslConstImports.delete(localName)
}

/**
 * Deep-clone a `ConfigValue` with recursion depth guard.
 * @param val - Config value to clone.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Cloned config value.
 */
function cloneConfigValue(val: ConfigValue, depth: number = 0): ConfigValue {
  if (depth > MAX_AST_DEPTH) return { kind: 'unknown' }
  if (val.kind === 'dict') {
    const entries = new Map<string, ConfigValue>()
    for (const [k, v] of val.entries.entries()) entries.set(k, cloneConfigValue(v, depth + 1))
    return { kind: 'dict', entries }
  }
  if (val.kind === 'ref') return { kind: 'ref', ids: [...val.ids] }
  if (val.kind === 'bool') return { kind: 'bool', value: val.value }
  if (val.kind === 'str') return { kind: 'str', value: val.value }
  if (val.kind === 'none') return { kind: 'none' }
  if (val.kind === 'sslConst') return { kind: 'sslConst', name: val.name }
  return { kind: 'unknown' }
}

/**
 * Deep-clone a dict entry map.
 * @param src - Source entry map.
 * @param depth - Current recursion depth.
 * @returns {Map<string, ConfigValue>} Cloned entry map.
 */
function cloneConfigMap(src: Map<string, ConfigValue>, depth: number = 0): Map<string, ConfigValue> {
  const out = new Map<string, ConfigValue>()
  if (depth > MAX_AST_DEPTH) return out
  for (const [k, v] of src.entries()) out.set(k, cloneConfigValue(v, depth + 1))
  return out
}

/**
 * Deep-clone a single heap object.
 * @param obj - Source heap object.
 * @returns {HeapObj} Cloned heap object.
 */
function cloneHeapObj(obj: HeapObj): HeapObj {
  if (obj.kind === 'dict') return { kind: 'dict', entries: cloneConfigMap(obj.entries, 0) }
  if (obj.kind === 'sslCtx') return { ...obj }
  return { ...obj, unsafeCtxIds: new Set(obj.unsafeCtxIds) }
}

/**
 * Clone a heap object map.
 * @param src - Source heap map.
 * @returns {Map<ObjId, HeapObj>} Cloned heap map.
 */
function cloneObjects(src: Map<ObjId, HeapObj>): Map<ObjId, HeapObj> {
  const out = new Map<ObjId, HeapObj>()
  for (const [id, obj] of src.entries()) out.set(id, cloneHeapObj(obj))
  return out
}

/**
 * Clone a variable-to-object-ID alias map.
 * @param src - Source alias map.
 * @returns {Map<string, Set<ObjId>>} Cloned alias map.
 */
function cloneVarObjIds(src: Map<string, Set<ObjId>>): Map<string, Set<ObjId>> {
  const out = new Map<string, Set<ObjId>>()
  for (const [name, ids] of src.entries()) out.set(name, new Set(ids))
  return out
}

/**
 * Create an empty `TlsFacts` state container.
 * @returns {TlsFacts} Empty facts state.
 */
function createEmptyTlsFacts(): TlsFacts {
  return {
    imports: createEmptyImportState(),
    shadowedVars: new Set(),
    boolBindings: new Map(),
    strBindings: new Map(),
    noneBindings: new Set(),
    sslConstBindings: new Map(),
    definiteBound: new Set(),
    varObjIds: new Map(),
    objects: new Map(),
    fnGlobals: new Set(),
  }
}

/**
 * Clone a `TlsFacts` state container for isolated branch traversal.
 * @param facts - Source facts.
 * @returns {TlsFacts} Cloned facts.
 */
function cloneTlsFacts(facts: TlsFacts): TlsFacts {
  return {
    imports: cloneImportState(facts.imports),
    shadowedVars: new Set(facts.shadowedVars),
    boolBindings: new Map(facts.boolBindings),
    strBindings: new Map(facts.strBindings),
    noneBindings: new Set(facts.noneBindings),
    sslConstBindings: new Map(facts.sslConstBindings),
    definiteBound: new Set(facts.definiteBound),
    varObjIds: cloneVarObjIds(facts.varObjIds),
    objects: cloneObjects(facts.objects),
    fnGlobals: new Set(facts.fnGlobals),
  }
}

/**
 * Replace fields of `target` in place from `source`.
 * @param target - Destination facts object.
 * @param source - Source facts object.
 * @returns {void}
 */
function assignTlsFacts(target: TlsFacts, source: TlsFacts): void {
  target.imports = source.imports
  target.shadowedVars = source.shadowedVars
  target.boolBindings = source.boolBindings
  target.strBindings = source.strBindings
  target.noneBindings = source.noneBindings
  target.sslConstBindings = source.sslConstBindings
  target.definiteBound = source.definiteBound
  target.varObjIds = source.varObjIds
  target.objects = source.objects
  target.fnGlobals = source.fnGlobals
}

/**
 * Return true if an SSL constant name represents a deprecated weak TLS/SSL protocol or version.
 * `PROTOCOL_SSLv23` is an alias for `PROTOCOL_TLS` in CPython and is excluded here.
 * @param name - Canonical constant name.
 * @returns {boolean} True when weak protocol or version.
 */
function isWeakProtocolName(name: string | undefined): boolean {
  return Boolean(name && (WEAK_SSL_PROTOCOLS.has(name) || WEAK_TLS_VERSIONS.has(name)))
}

/**
 * Return true when a `ConfigValue` represents an insecure scalar (`False`, `CERT_NONE`, or weak proto).
 * @param v - Config value to test.
 * @returns {boolean} True when insecure.
 */
function isInsecureConfigScalar(v: ConfigValue): boolean {
  if (v.kind === 'bool') return !v.value
  if (v.kind === 'str') return v.value === CONST_CERT_NONE
  if (v.kind === 'sslConst') return v.name === CONST_CERT_NONE || isWeakProtocolName(v.name)
  return false
}

/**
 * Merge two mismatched `ConfigValue` entries conservatively (insecure value wins).
 * @param a - First value.
 * @param b - Second value.
 * @returns {ConfigValue} Merged value.
 */
function mergeMismatchedConfigValues(a: ConfigValue, b: ConfigValue): ConfigValue {
  if (isInsecureConfigScalar(a)) return cloneConfigValue(a, 0)
  if (isInsecureConfigScalar(b)) return cloneConfigValue(b, 0)
  if (a.kind === 'ref' && b.kind === 'ref') {
    return { kind: 'ref', ids: Array.from(new Set([...a.ids, ...b.ids])) }
  }
  return { kind: 'unknown' }
}

/**
 * Merge two SSL constant values conservatively.
 * @param a - First constant name.
 * @param b - Second constant name.
 * @returns {ConfigValue} Merged SSL constant or unknown.
 */
function mergeSslConstValues(a: string, b: string): ConfigValue {
  if (a === b) return { kind: 'sslConst', name: a }
  if (a === CONST_CERT_NONE || b === CONST_CERT_NONE) return { kind: 'sslConst', name: CONST_CERT_NONE }
  if (isWeakProtocolName(a)) return { kind: 'sslConst', name: a }
  if (isWeakProtocolName(b)) return { kind: 'sslConst', name: b }
  return { kind: 'unknown' }
}

/**
 * Merge two string config values conservatively (`CERT_NONE` wins).
 * @param a - First string value.
 * @param b - Second string value.
 * @returns {ConfigValue} Merged string or unknown.
 */
function mergeStrConfigValues(a: string, b: string): ConfigValue {
  if (a === b) return { kind: 'str', value: a }
  if (a === CONST_CERT_NONE || b === CONST_CERT_NONE) return { kind: 'str', value: CONST_CERT_NONE }
  return { kind: 'unknown' }
}

/**
 * Merge two scalar `ConfigValue` entries of identical kind.
 * @param va - First value.
 * @param vb - Second value.
 * @returns {ConfigValue | undefined} Merged scalar or undefined if non-scalar or mismatched.
 */
function mergeSameScalarConfig(va: ConfigValue, vb: ConfigValue): ConfigValue | undefined {
  if (va.kind === 'bool' && vb.kind === 'bool') return { kind: 'bool', value: va.value && vb.value }
  if (va.kind === 'none' && vb.kind === 'none') return { kind: 'none' }
  if (va.kind === 'str' && vb.kind === 'str') return mergeStrConfigValues(va.value, vb.value)
  if (va.kind === 'sslConst' && vb.kind === 'sslConst') return mergeSslConstValues(va.name, vb.name)
  if (va.kind === 'ref' && vb.kind === 'ref') {
    return { kind: 'ref', ids: Array.from(new Set([...va.ids, ...vb.ids])) }
  }
  return undefined
}

/**
 * Merge two optional `ConfigValue` entries conservatively with recursive dict callback.
 * @param va - First value.
 * @param vb - Second value.
 * @param depth - Current recursion depth.
 * @param mergeMaps - Recursive dict map merger callback.
 * @returns {ConfigValue} Merged value.
 */
function mergeConfigEntryWith(
  va: ConfigValue | undefined,
  vb: ConfigValue | undefined,
  depth: number,
  mergeMaps: (ma: Map<string, ConfigValue>, mb: Map<string, ConfigValue>, d: number) => Map<string, ConfigValue>
): ConfigValue {
  if (depth > MAX_AST_DEPTH || (!va && !vb)) return { kind: 'unknown' }
  if (!va || !vb) return cloneConfigValue((va ?? vb) as ConfigValue, depth + 1)
  const scalar = mergeSameScalarConfig(va, vb)
  if (scalar) return scalar
  if (va.kind === 'dict' && vb.kind === 'dict') {
    return { kind: 'dict', entries: mergeMaps(va.entries, vb.entries, depth + 1) }
  }
  return mergeMismatchedConfigValues(va, vb)
}

/**
 * Merge two dict entry maps conservatively (always returns a fresh map).
 * @param a - First map.
 * @param b - Second map.
 * @param depth - Current recursion depth.
 * @returns {Map<string, ConfigValue>} Fresh merged map.
 */
function mergeConfigMaps(
  a: Map<string, ConfigValue>,
  b: Map<string, ConfigValue>,
  depth: number = 0
): Map<string, ConfigValue> {
  const out = new Map<string, ConfigValue>()
  if (depth > MAX_AST_DEPTH) return out
  for (const key of new Set<string>([...a.keys(), ...b.keys()])) {
    out.set(key, mergeConfigEntryWith(a.get(key), b.get(key), depth + 1, mergeConfigMaps))
  }
  return out
}

/**
 * Merge two optional `ConfigValue` entries conservatively.
 * @param va - First value.
 * @param vb - Second value.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Merged value.
 */
function mergeConfigEntry(va: ConfigValue | undefined, vb: ConfigValue | undefined, depth: number): ConfigValue {
  return mergeConfigEntryWith(va, vb, depth, mergeConfigMaps)
}

/**
 * Merge two `SslCtxObj` states conservatively (any insecure flag on either path wins).
 * @param a - First context state.
 * @param b - Second context state.
 * @returns {SslCtxObj} Merged context state.
 */
function mergeSslCtx(a: SslCtxObj, b: SslCtxObj): SslCtxObj {
  let role: SslCtxObj['role'] = 'server'
  if (a.role === 'client' || b.role === 'client') role = 'client'
  else if (a.role === 'generic' || b.role === 'generic') role = 'generic'
  return {
    kind: 'sslCtx',
    role,
    unverifiedOrigin: a.unverifiedOrigin || b.unverifiedOrigin,
    checkHostnameEnabled: a.checkHostnameEnabled || b.checkHostnameEnabled,
    checkHostnameDisabled: a.checkHostnameDisabled || b.checkHostnameDisabled,
    verifyModeNone: a.verifyModeNone || b.verifyModeNone,
    weakProtocol: a.weakProtocol ?? b.weakProtocol,
    originNode: a.originNode ?? b.originNode,
    checkHostnameDisabledNode: a.checkHostnameDisabledNode ?? b.checkHostnameDisabledNode,
    verifyModeNoneNode: a.verifyModeNoneNode ?? b.verifyModeNoneNode,
    unsafeVerifyNode: a.unsafeVerifyNode ?? b.unsafeVerifyNode,
    weakProtoNode: a.weakProtocol ? a.weakProtoNode : b.weakProtoNode,
  }
}

/**
 * Merge two `SessionObj` states conservatively.
 * @param a - First session state.
 * @param b - Second session state.
 * @returns {SessionObj} Merged session state.
 */
function mergeSession(a: SessionObj, b: SessionObj): SessionObj {
  return {
    kind: 'session',
    library: a.library,
    verifyFalse: a.verifyFalse || b.verifyFalse,
    unsafeCtxIds: unionIds(a.unsafeCtxIds, b.unsafeCtxIds),
    verifyNode: a.verifyFalse ? (a.verifyNode ?? b.verifyNode) : b.verifyNode,
    connectorUnsafe: a.connectorUnsafe || b.connectorUnsafe,
    connectorNode: a.connectorUnsafe ? (a.connectorNode ?? b.connectorNode) : b.connectorNode,
    used: a.used && b.used,
  }
}

/**
 * Merge two `ConnectorObj` states conservatively.
 * @param a - First connector state.
 * @param b - Second connector state.
 * @returns {ConnectorObj} Merged connector state.
 */
function mergeConnector(a: ConnectorObj, b: ConnectorObj): ConnectorObj {
  return {
    kind: 'connector',
    sslFalse: a.sslFalse || b.sslFalse,
    unsafeCtxIds: unionIds(a.unsafeCtxIds, b.unsafeCtxIds),
    originNode: a.originNode ?? b.originNode,
    reported: a.reported || b.reported,
  }
}

/**
 * Merge two heap objects of matching kind, or clone the first on mismatch.
 * @param oa - First object.
 * @param ob - Second object.
 * @returns {HeapObj} Fresh merged object.
 */
function mergeHeapObjPair(oa: HeapObj, ob: HeapObj): HeapObj {
  if (oa.kind === 'dict' && ob.kind === 'dict') {
    return { kind: 'dict', entries: mergeConfigMaps(oa.entries, ob.entries, 0) }
  }
  if (oa.kind === 'sslCtx' && ob.kind === 'sslCtx') return mergeSslCtx(oa, ob)
  if (oa.kind === 'session' && ob.kind === 'session') return mergeSession(oa, ob)
  if (oa.kind === 'connector' && ob.kind === 'connector') return mergeConnector(oa, ob)
  return cloneHeapObj(oa)
}

/**
 * Merge two heaps conservatively into a fresh map.
 * @param a - First branch heap.
 * @param b - Second branch heap.
 * @returns {Map<ObjId, HeapObj>} Fresh merged heap.
 */
function mergeObjects(a: Map<ObjId, HeapObj>, b: Map<ObjId, HeapObj>): Map<ObjId, HeapObj> {
  const out = new Map<ObjId, HeapObj>()
  for (const id of new Set<ObjId>([...a.keys(), ...b.keys()])) {
    const oa = a.get(id)
    const ob = b.get(id)
    if (oa && !ob) out.set(id, cloneHeapObj(oa))
    else if (!oa && ob) out.set(id, cloneHeapObj(ob))
    else if (oa && ob) out.set(id, mergeHeapObjPair(oa, ob))
  }
  return out
}

/**
 * Merge variable alias maps via union.
 * @param a - First alias map.
 * @param b - Second alias map.
 * @returns {Map<string, Set<ObjId>>} Fresh merged alias map.
 */
function mergeVarObjIds(a: Map<string, Set<ObjId>>, b: Map<string, Set<ObjId>>): Map<string, Set<ObjId>> {
  const out = new Map<string, Set<ObjId>>()
  for (const name of new Set<string>([...a.keys(), ...b.keys()])) {
    const merged = unionIds(a.get(name) ?? new Set<ObjId>(), b.get(name) ?? new Set<ObjId>())
    if (merged.size > 0) out.set(name, merged)
  }
  return out
}

/**
 * Merge boolean bindings conservatively (false wins across paths).
 * @param a - First branch booleans.
 * @param b - Second branch booleans.
 * @returns {Map<string, boolean>} Fresh merged map.
 */
function mergeBoolBindings(a: Map<string, boolean>, b: Map<string, boolean>): Map<string, boolean> {
  const out = new Map<string, boolean>()
  for (const [k, v] of a.entries()) {
    const other = b.get(k)
    if (other !== undefined) out.set(k, v && other)
    else if (!v) out.set(k, false)
  }
  for (const [k, v] of b.entries()) {
    if (!a.has(k) && !v) out.set(k, false)
  }
  return out
}

/**
 * Merge string bindings conservatively (`CERT_NONE` wins; otherwise identical values retained).
 * @param a - First branch strings.
 * @param b - Second branch strings.
 * @returns {Map<string, string>} Fresh merged map.
 */
function mergeStrBindings(a: Map<string, string>, b: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>()
  for (const k of new Set<string>([...a.keys(), ...b.keys()])) {
    const va = a.get(k)
    const vb = b.get(k)
    if (va === vb && va !== undefined) out.set(k, va)
    else if (va === CONST_CERT_NONE || vb === CONST_CERT_NONE) out.set(k, CONST_CERT_NONE)
  }
  return out
}

/**
 * Merge SSL constant bindings conservatively (weak or `CERT_NONE` wins; else identical kept).
 * @param a - First branch SSL constants.
 * @param b - Second branch SSL constants.
 * @returns {Map<string, string>} Fresh merged map.
 */
function mergeSslConstBindings(a: Map<string, string>, b: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>()
  for (const k of new Set<string>([...a.keys(), ...b.keys()])) {
    const va = a.get(k)
    const vb = b.get(k)
    if (va === vb && va !== undefined) out.set(k, va)
    else if (va === CONST_CERT_NONE || vb === CONST_CERT_NONE) out.set(k, CONST_CERT_NONE)
    else if (isWeakProtocolName(va)) out.set(k, va as string)
    else if (isWeakProtocolName(vb)) out.set(k, vb as string)
  }
  return out
}

/**
 * Intersect two string sets so only bindings guaranteed on both branches remain.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Intersection set.
 */
function intersectStrings(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>()
  for (const k of a) {
    if (b.has(k)) out.add(k)
  }
  return out
}

/**
 * Merge two `TlsFacts` states into a fresh facts object.
 * @param a - First branch facts.
 * @param b - Second branch facts.
 * @returns {TlsFacts} Fresh merged facts.
 */
function mergeTlsFacts(a: TlsFacts, b: TlsFacts): TlsFacts {
  const shadowedVars = unionStrings(a.shadowedVars, b.shadowedVars)
  return {
    imports: mergeImportStates(a.imports, b.imports, shadowedVars),
    shadowedVars,
    boolBindings: mergeBoolBindings(a.boolBindings, b.boolBindings),
    strBindings: mergeStrBindings(a.strBindings, b.strBindings),
    noneBindings: intersectStrings(a.noneBindings, b.noneBindings),
    sslConstBindings: mergeSslConstBindings(a.sslConstBindings, b.sslConstBindings),
    definiteBound: intersectStrings(a.definiteBound, b.definiteBound),
    varObjIds: mergeVarObjIds(a.varObjIds, b.varObjIds),
    objects: mergeObjects(a.objects, b.objects),
    fnGlobals: unionStrings(a.fnGlobals, b.fnGlobals),
  }
}

/**
 * Merge an optional accumulated facts state with a new state.
 * @param acc - Existing accumulator or undefined.
 * @param next - Incoming state.
 * @returns {TlsFacts} Fresh merged facts.
 */
function mergeOptionalFacts(acc: TlsFacts | undefined, next: TlsFacts): TlsFacts {
  return acc ? mergeTlsFacts(acc, next) : cloneTlsFacts(next)
}

/**
 * Normalize slashes in a file path.
 * @param filePath - Raw file path.
 * @returns {string} Normalized path.
 */
function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/\/+/g, '/')
}

/**
 * Return the normalized parent directory of a file path.
 * @param sourceFile - File path string.
 * @returns {string} Parent directory.
 */
function getNormalizedDir(sourceFile: string): string {
  const norm = normalizePath(sourceFile)
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(0, idx) : ''
}

/**
 * Convert a file path to a canonical project-relative path.
 * @param rawPath - Raw path string.
 * @returns {string} Canonical relative path.
 */
function toCanonicalRelativePath(rawPath: string): string {
  const norm = normalizePath(rawPath)
  const mainDir = Config.maindir ? normalizePath(String(Config.maindir)).replace(/\/$/, '') : ''
  if (mainDir && norm.startsWith(`${mainDir}/`)) return norm.slice(mainDir.length + 1)
  return norm.replace(/^\/+/, '')
}

/**
 * Extract identifier text from `{ name }` or plain string `id`.
 * @param id - AST id field.
 * @returns {string | undefined} Identifier name.
 */
function getAstIdName(id: AstNodeLike['id']): string | undefined {
  if (typeof id === 'string') return id
  return typeof id?.name === 'string' ? id.name : undefined
}

/**
 * Extract the root module name from a dotted path.
 * @param modPath - Dotted module path.
 * @returns {string} First segment.
 */
function getRootModule(modPath: string): string {
  const dot = modPath.indexOf('.')
  return dot >= 0 ? modPath.slice(0, dot) : modPath
}

/**
 * Flatten a `MemberAccess` chain into a dotted name with depth and cycle guards.
 * @param node - AST node.
 * @param visited - Path cycle guard set.
 * @param depth - Current recursion depth.
 * @returns {string} Dotted name or empty string.
 */
function getDottedAstName(
  node: AstNodeLike | undefined,
  visited: Set<AstNodeLike> = new Set(),
  depth: number = 0
): string {
  if (!node || depth > MAX_AST_DEPTH || visited.has(node)) return ''
  if (node.type === NODE_IDENT && typeof node.name === 'string') return node.name
  if (node.type === NODE_MEMBER && !node.property?.literalType && typeof node.property?.name === 'string') {
    visited.add(node)
    const prefix = getDottedAstName(node.object, visited, depth + 1)
    visited.delete(node)
    return prefix ? `${prefix}.${node.property.name}` : ''
  }
  return ''
}

/**
 * Verify an AST location has valid finite integer 1-based line, non-negative column,
 * and non-inverted start/end coordinates.
 * @param loc - AST location metadata.
 * @returns {boolean} True when strictly valid.
 */
function hasValidLoc(loc: AstLocLike | undefined): boolean {
  if (!loc || typeof loc.sourcefile !== 'string' || loc.sourcefile.trim().length === 0) return false
  const sl = loc.start?.line
  const sc = loc.start?.column
  const el = loc.end?.line
  const ec = loc.end?.column
  if (!Number.isInteger(sl) || !Number.isInteger(sc)) return false
  if (!Number.isInteger(el) || !Number.isInteger(ec)) return false
  if ((sl as number) < 1 || (el as number) < 1 || (sc as number) < 0 || (ec as number) < 0) return false
  return (el as number) > (sl as number) || ((el as number) === (sl as number) && (ec as number) >= (sc as number))
}

/**
 * Record package-level local shadowing when `<pkg>/__init__.py` exists.
 * @param dir - Directory path.
 * @param base - File basename.
 * @param addShadow - Callback registering shadowed module name in parent directory.
 * @returns {void}
 */
function recordPackageShadow(dir: string, base: string, addShadow: (modName: string, targetDir: string) => void): void {
  if (base !== '__init__.py') return
  const slash = dir.lastIndexOf('/')
  const pkg = slash >= 0 ? dir.slice(slash + 1) : dir
  const parentDir = slash >= 0 ? dir.slice(0, slash) : ''
  if (SHADOWABLE_TOP_MODULES.has(pkg)) addShadow(pkg, parentDir)
}

/**
 * Collect sibling Python modules or packages shadowing tracked TLS/HTTP libraries.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map of module name to shadowed directories.
 */
function collectLocalShadowedModules(fileManager: Record<string, unknown>): Map<string, Set<string>> {
  const shadowed = new Map<string, Set<string>>()
  const addShadow = (modName: string, dir: string): void => {
    const dirs = shadowed.get(modName) ?? new Set<string>()
    dirs.add(dir)
    shadowed.set(modName, dirs)
  }
  for (const filename of Object.keys(fileManager || {})) {
    const norm = normalizePath(filename)
    const slash = norm.lastIndexOf('/')
    const dir = slash >= 0 ? norm.slice(0, slash) : ''
    const base = slash >= 0 ? norm.slice(slash + 1) : norm
    if (!base.endsWith('.py')) continue
    const modName = base.slice(0, -3)
    if (SHADOWABLE_TOP_MODULES.has(modName)) addShadow(modName, dir)
    recordPackageShadow(dir, base, addShadow)
  }
  return shadowed
}

/**
 * Check whether a top-level module is shadowed in the directory of `sourceFile`.
 * @param modName - Module name.
 * @param sourceFile - File path.
 * @param shadowed - Collected shadow map.
 * @returns {boolean} True when shadowed.
 */
function isModuleShadowed(modName: string, sourceFile: string, shadowed: Map<string, Set<string>>): boolean {
  const dirs = shadowed.get(modName)
  return Boolean(dirs && dirs.has(getNormalizedDir(sourceFile)))
}

/**
 * Extract the imported symbol name from an `ImportExpression`.
 * @param init - Import AST node.
 * @returns {string | undefined} Imported name or module path.
 */
function extractImportedName(init: AstNodeLike): string | undefined {
  if (typeof init.imported?.name === 'string') return init.imported.name
  if (typeof init.imported?.value === 'string') return init.imported.value
  return undefined
}

/**
 * Register a `from ssl import ...` binding.
 * @param info - Import state updated in place.
 * @param fromVal - Module path.
 * @param imported - Symbol name.
 * @param local - Local binding name.
 * @returns {boolean} True when matched.
 */
function recordSslFromImport(info: ImportState, fromVal: string, imported: string, local: string): boolean {
  if (fromVal !== CONST_SSL_PKG) return false
  if (imported === 'create_default_context') info.sslCreateDefaultFuncs.add(local)
  else if (imported === '_create_unverified_context') info.sslUnverifiedFuncs.add(local)
  else if (imported === 'SSLContext') info.sslContextCtors.add(local)
  else if (imported === 'wrap_socket') info.sslWrapSocketFuncs.add(local)
  else if (imported === 'TLSVersion') info.sslTlsVersionAliases.add(local)
  else if (imported === 'Purpose') info.sslPurposeAliases.add(local)
  else if (SSL_CONST_NAMES.has(imported)) info.sslConstImports.set(local, imported)
  else return false
  return true
}

/**
 * Register a `from requests|httpx|aiohttp import ...` binding.
 * @param info - Import state updated in place.
 * @param fromVal - Module path.
 * @param imported - Symbol name.
 * @param local - Local binding name.
 * @returns {boolean} True when matched.
 */
function recordHttpFromImport(info: ImportState, fromVal: string, imported: string, local: string): boolean {
  if (fromVal === CONST_REQUESTS_PKG && REQUESTS_HTTP_METHODS.has(imported)) {
    info.requestsFuncs.add(local)
    return true
  }
  if ((fromVal === CONST_REQUESTS_PKG || fromVal === 'requests.sessions') && imported === 'Session') {
    info.requestsSessionCtors.add(local)
    return true
  }
  if (fromVal === CONST_HTTPX_PKG && HTTPX_HTTP_METHODS.has(imported)) {
    info.httpxFuncs.add(local)
    return true
  }
  if (fromVal === CONST_HTTPX_PKG && HTTPX_CLIENT_CTORS.has(imported)) {
    info.httpxClientCtors.add(local)
    return true
  }
  if (fromVal === CONST_AIOHTTP_PKG && imported === 'TCPConnector') {
    info.aiohttpTCPConnectorCtors.add(local)
    return true
  }
  if (fromVal === CONST_AIOHTTP_PKG && imported === 'ClientSession') {
    info.aiohttpClientSessionCtors.add(local)
    return true
  }
  return false
}

/**
 * Register a `from urllib|urllib3|ssl import ...` binding.
 * @param info - Import state updated in place.
 * @param fromVal - Module path.
 * @param imported - Symbol name.
 * @param local - Local binding name.
 * @returns {boolean} True when matched.
 */
function recordStdAndUrllibFromImport(info: ImportState, fromVal: string, imported: string, local: string): boolean {
  if (fromVal === CONST_URLLIB3_PKG && URLLIB3_FACTORIES.has(imported)) {
    info.urllib3Factories.add(local)
    return true
  }
  if (fromVal === CONST_URLLIB_PKG && imported === 'request') {
    info.urllibRequestAliases.add(local)
    return true
  }
  if (fromVal === CONST_URLLIB_REQUEST_PKG && imported === 'urlopen') {
    info.urllibUrlopenFuncs.add(local)
    return true
  }
  return recordSslFromImport(info, fromVal, imported, local)
}

/**
 * Register a bare `import <modName> [as <localName>]` binding.
 * @param info - Import state updated in place.
 * @param modName - Imported module path.
 * @param local - Local binding name.
 * @returns {boolean} True when matched.
 */
function recordDirectImport(info: ImportState, modName: string, local: string): boolean {
  const map: Record<string, Set<string>> = {
    requests: info.requestsAliases,
    httpx: info.httpxAliases,
    aiohttp: info.aiohttpAliases,
    urllib3: info.urllib3Aliases,
    urllib: info.urllibRootAliases,
    'urllib.request': info.urllibRequestAliases,
    ssl: info.sslAliases,
  }
  const bucket = map[modName]
  if (!bucket) return false
  bucket.add(local)
  if (modName === CONST_URLLIB_REQUEST_PKG && local === CONST_URLLIB_REQUEST_PKG) {
    info.urllibRootAliases.add(CONST_URLLIB_PKG)
  }
  return true
}

/**
 * Invalidate all tracked bindings for a local variable without mutating shared heap objects.
 * @param facts - Active facts.
 * @param localName - Variable name being reassigned.
 * @returns {void}
 */
function invalidateVarFacts(facts: TlsFacts, localName: string): void {
  revokeImportBinding(facts.imports, localName)
  facts.boolBindings.delete(localName)
  facts.strBindings.delete(localName)
  facts.noneBindings.delete(localName)
  facts.sslConstBindings.delete(localName)
  facts.varObjIds.delete(localName)
}

/**
 * Apply an `ImportExpression` binding in exact statement order.
 * @param facts - Active facts updated in place.
 * @param localName - Bound identifier name.
 * @param init - `ImportExpression` node.
 * @param shadowedTop - Shadowed top-level modules for this file.
 * @returns {void}
 */
function applyImportBinding(facts: TlsFacts, localName: string, init: AstNodeLike, shadowedTop: Set<string>): void {
  invalidateVarFacts(facts, localName)
  const imported = extractImportedName(init)
  if (!imported) {
    facts.shadowedVars.add(localName)
    return
  }
  const fromVal = typeof init.from?.value === 'string' ? init.from.value : undefined
  const targetMod = fromVal || imported
  if (shadowedTop.has(getRootModule(targetMod))) {
    facts.shadowedVars.add(localName)
    return
  }
  const recorded = fromVal
    ? recordHttpFromImport(facts.imports, fromVal, imported, localName) ||
      recordStdAndUrllibFromImport(facts.imports, fromVal, imported, localName)
    : recordDirectImport(facts.imports, imported, localName)
  if (recorded) facts.shadowedVars.delete(localName)
  else facts.shadowedVars.add(localName)
  facts.definiteBound.add(localName)
}

/**
 * Allocate a fresh heap object ID and insert it into `facts.objects`.
 * @param ctx - Active index context.
 * @param facts - Active facts heap.
 * @param obj - Heap object to store.
 * @returns {ObjId} Allocated ID.
 */
function allocObj(ctx: IndexContext, facts: TlsFacts, obj: HeapObj): ObjId {
  const id = ctx.nextObjId++
  facts.objects.set(id, obj)
  return id
}

/**
 * Return true when an `ObjectExpression` represents a list/set (all numeric keys).
 * @param node - Object AST node.
 * @returns {boolean} True when sequence-like.
 */
function isNumericKeyObject(node: AstNodeLike): boolean {
  const props = node.properties ?? []
  if (props.length === 0) return false
  return props.every((p) => p.type !== NODE_SPREAD && p.key?.type === NODE_LITERAL && typeof p.key.value === 'number')
}

/**
 * Extract a static dict key from a string literal or constant string identifier.
 * @param key - Key AST node.
 * @param strBindings - Tracked string constants.
 * @returns {DictKeyResult} Static key or dynamic marker.
 */
function extractDictKey(key: AstNodeLike | undefined, strBindings: Map<string, string>): DictKeyResult {
  if (!key) return { kind: 'dynamic' }
  if (key.type === NODE_LITERAL && typeof key.value === 'string') return { kind: 'static', key: key.value }
  if (key.type === NODE_IDENT && typeof key.name === 'string') {
    const val = strBindings.get(key.name)
    if (val !== undefined) return { kind: 'static', key: val }
  }
  return { kind: 'dynamic' }
}

/**
 * Extract child statement array from a block node (`ScopedStatement`, `Sequence`, or array).
 * @param block - Block AST node.
 * @returns {AstNodeLike[]} Child statements.
 */
function getBlockStatements(block: AstNodeLike | AstNodeLike[] | undefined): AstNodeLike[] {
  if (!block) return []
  if (Array.isArray(block)) return block
  if (block.type === 'ScopedStatement' && Array.isArray(block.body)) return block.body
  if (block.type === 'Sequence') {
    if (Array.isArray(block.body)) return block.body
    if (Array.isArray(block.expressions)) return block.expressions
  }
  return [block]
}

const PYTHON_BUILTIN_NAMES = new Set([
  'True',
  'False',
  'None',
  'int',
  'str',
  'bool',
  'float',
  'list',
  'dict',
  'set',
  'tuple',
  'len',
  'print',
  'range',
  'object',
  'Exception',
  'BaseException',
  'ValueError',
  'TypeError',
  'KeyError',
  'RuntimeError',
  'UnboundLocalError',
])

/**
 * Check whether an expression is strictly side-effect-free and non-throwing.
 * Identifiers are only considered non-throwing when definitely bound on all paths.
 * @param expr - Expression AST node.
 * @param facts - Optional active facts used to check `definiteBound` for identifiers.
 * @param depth - Current recursion depth.
 * @param visited - Cycle guard set.
 * @returns {boolean} True when non-throwing.
 */
function isNonThrowingExpr(
  expr: AstNodeLike | undefined,
  facts?: TlsFacts,
  depth: number = 0,
  visited: Set<AstNodeLike> = new Set()
): boolean {
  if (!expr || depth > MAX_AST_DEPTH || visited.has(expr)) return false
  if (expr.type === NODE_LITERAL) return true
  if (expr.type === NODE_IDENT) {
    return Boolean(
      facts &&
      typeof expr.name === 'string' &&
      (facts.definiteBound.has(expr.name) || facts.fnGlobals.has(expr.name) || PYTHON_BUILTIN_NAMES.has(expr.name))
    )
  }
  visited.add(expr)
  let safe = false
  if (expr.type === NODE_TUPLE) {
    safe = (expr.elements ?? []).every((el) => isNonThrowingExpr(el, facts, depth + 1, visited))
  } else if (expr.type === NODE_OBJ) {
    safe = (expr.properties ?? []).every(
      (p) =>
        p.type !== NODE_SPREAD &&
        isNonThrowingExpr(p.key, facts, depth + 1, visited) &&
        isNonThrowingExpr(p.value, facts, depth + 1, visited)
    )
  }
  visited.delete(expr)
  return safe
}

/**
 * Return true when an assignment writes a non-throwing value to a static key of a single-alias dict.
 * @param stmt - Assignment AST node.
 * @param facts - Active facts.
 * @returns {boolean} True when deterministic and non-throwing.
 */
function isDeterministicLocalWrite(stmt: AstNodeLike, facts: TlsFacts): boolean {
  const { left, right } = stmt
  if (left?.type !== NODE_MEMBER || left.object?.type !== NODE_IDENT) return false
  const objName = left.object.name
  if (typeof objName !== 'string') return false
  const ids = facts.varObjIds.get(objName)
  if (!ids || ids.size !== 1) return false
  const [onlyId] = ids
  if (facts.objects.get(onlyId)?.kind !== 'dict') return false
  return extractDictKey(left.property, facts.strBindings).kind === 'static' && isNonThrowingExpr(right, facts)
}

/**
 * Conservatively determine whether `stmt` inside a `try` body may raise an exception.
 * @param stmt - Statement AST node.
 * @param facts - Active facts.
 * @returns {boolean} True when `stmt` may throw.
 */
function stmtMayThrow(stmt: AstNodeLike, facts: TlsFacts): boolean {
  if (stmt.type === NODE_RETURN) return Boolean(stmt.argument && !isNonThrowingExpr(stmt.argument, facts))
  if (stmt.type === NODE_BREAK || stmt.type === NODE_CONTINUE) return false
  if (stmt.type === NODE_VAR_DECL && stmt.init && stmt.init.type !== NODE_IMPORT) {
    return !isNonThrowingExpr(stmt.init, facts)
  }
  if (stmt.type === NODE_ASSIGN) {
    if (stmt.left?.type === NODE_IDENT) return !isNonThrowingExpr(stmt.right, facts)
    return !isDeterministicLocalWrite(stmt, facts)
  }
  return true
}

/**
 * Return true when a `TryStatement` unconditionally exits on all paths.
 * @param stmt - `TryStatement` AST node.
 * @param depth - Current recursion depth.
 * @param visited - Cycle guard set.
 * @param checkBlock - Recursive block exit checker callback.
 * @returns {boolean} True when unconditionally exiting.
 */
function tryAlwaysExitsWith(
  stmt: AstNodeLike,
  depth: number,
  visited: Set<AstNodeLike>,
  checkBlock: (b: AstNodeLike | AstNodeLike[] | undefined, d: number, v: Set<AstNodeLike>) => boolean
): boolean {
  if (stmt.finalizer && checkBlock(stmt.finalizer, depth + 1, visited)) return true
  if (!checkBlock(stmt.body, depth + 1, visited)) return false
  return (stmt.handlers ?? []).every((h) => checkBlock(h?.body, depth + 1, visited))
}

/**
 * Return true when a single statement unconditionally exits the current block.
 * @param stmt - Statement AST node.
 * @param depth - Current recursion depth.
 * @param visited - Cycle guard set.
 * @param checkBlock - Recursive block checker callback.
 * @returns {boolean} True when unconditionally exiting.
 */
function stmtAlwaysExitsWith(
  stmt: AstNodeLike,
  depth: number,
  visited: Set<AstNodeLike>,
  checkBlock: (b: AstNodeLike | AstNodeLike[] | undefined, d: number, v: Set<AstNodeLike>) => boolean
): boolean {
  if (
    stmt.type === NODE_RETURN ||
    stmt.type === NODE_THROW ||
    stmt.type === NODE_BREAK ||
    stmt.type === NODE_CONTINUE
  ) {
    return true
  }
  if (stmt.type === 'IfStatement') {
    const alt = stmt.alternative ?? stmt.alternate
    return Boolean(alt && checkBlock(stmt.consequent, depth + 1, visited) && checkBlock(alt, depth + 1, visited))
  }
  if (stmt.type === 'TryStatement') return tryAlwaysExitsWith(stmt, depth, visited, checkBlock)
  if (stmt.type === 'ScopedStatement' || stmt.type === 'Sequence') {
    return checkBlock(stmt, depth + 1, visited)
  }
  return false
}

/**
 * Return true when a block unconditionally exits on every path.
 * @param block - Block AST node.
 * @param depth - Current recursion depth.
 * @param visited - Cycle guard set.
 * @returns {boolean} True when always exiting.
 */
function blockAlwaysExits(
  block: AstNodeLike | AstNodeLike[] | undefined,
  depth: number = 0,
  visited: Set<AstNodeLike> = new Set()
): boolean {
  if (!block || depth > MAX_AST_DEPTH) return false
  if (!Array.isArray(block) && visited.has(block)) return false
  if (!Array.isArray(block)) visited.add(block)
  const exits = getBlockStatements(block).some(
    (stmt) => stmt && !visited.has(stmt) && stmtAlwaysExitsWith(stmt, depth, visited, blockAlwaysExits)
  )
  if (!Array.isArray(block)) visited.delete(block)
  return exits
}

/**
 * Collect child blocks of a statement for function local-name scanning.
 * @param node - Statement AST node.
 * @returns {AstNodeLike[]} Child statements.
 */
function getChildStatements(node: AstNodeLike): AstNodeLike[] {
  const children: AstNodeLike[] = []
  children.push(...getBlockStatements(node.body))
  children.push(...getBlockStatements(node.consequent))
  children.push(...getBlockStatements(node.alternative ?? node.alternate))
  for (const h of node.handlers ?? []) children.push(...getBlockStatements(h?.body))
  children.push(...getBlockStatements(node.finalizer))
  return children
}

/**
 * Record local or global identifier declarations from a single statement.
 * @param stmt - Statement AST node.
 * @param locals - Local names accumulator.
 * @param globals - Global names accumulator.
 * @returns {void}
 */
function recordScopeNameFromStmt(stmt: AstNodeLike, locals: Set<string>, globals: Set<string>): void {
  if (stmt.type === NODE_VAR_DECL) {
    const name = getAstIdName(stmt.id)
    if (!name) return
    if (stmt.init === null) globals.add(name)
    else locals.add(name)
  } else if (stmt.type === NODE_ASSIGN && stmt.left?.type === NODE_IDENT && stmt.left.name) {
    locals.add(stmt.left.name)
  } else if (stmt.type === 'RangeStatement' && stmt.left?.type === NODE_IDENT && stmt.left.name) {
    locals.add(stmt.left.name)
  }
}

/**
 * Collect locally assigned and `global`-declared names inside a function body.
 * Stops at nested `def`/`class` boundaries so inner locals do not leak outward.
 * @param fnNode - `FunctionDefinition` node.
 * @returns {{ locals: Set<string>; globals: Set<string> }} Collected names.
 */
function collectFunctionScopeNames(fnNode: AstNodeLike): { locals: Set<string>; globals: Set<string> } {
  const locals = new Set<string>()
  const globals = new Set<string>()
  const visited = new Set<AstNodeLike>()
  const walk = (stmts: AstNodeLike[], depth: number): void => {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (!stmt || visited.has(stmt)) continue
      visited.add(stmt)
      if (stmt.type === NODE_FUNC_DEF || stmt.type === NODE_CLASS_DEF) {
        const name = getAstIdName(stmt.id)
        if (name) locals.add(name)
        continue
      }
      recordScopeNameFromStmt(stmt, locals, globals)
      walk(getChildStatements(stmt), depth + 1)
    }
  }
  walk(getBlockStatements(fnNode.body), 0)
  return { locals, globals }
}

/**
 * Pre-shadow local variables and parameters before walking a function body.
 * @param fnNode - `FunctionDefinition` AST node.
 * @param nested - Cloned facts for the function body.
 * @returns {void}
 */
function preShadowFunctionLocals(fnNode: AstNodeLike, nested: TlsFacts): void {
  const scopeNames = collectFunctionScopeNames(fnNode)
  nested.fnGlobals = scopeNames.globals
  for (const lname of scopeNames.locals) {
    if (scopeNames.globals.has(lname)) continue
    invalidateVarFacts(nested, lname)
    nested.definiteBound.delete(lname)
    nested.shadowedVars.add(lname)
  }
  for (const param of fnNode.parameters ?? []) {
    const pname = getAstIdName(param?.id)
    if (!pname) continue
    invalidateVarFacts(nested, pname)
    nested.definiteBound.add(pname)
    nested.shadowedVars.add(pname)
  }
}

/**
 * Check whether an identifier currently refers to the stdlib `ssl` module.
 * @param name - Identifier name.
 * @param facts - Active facts.
 * @returns {boolean} True when valid `ssl` module alias.
 */
function isSslAlias(name: string, facts: TlsFacts): boolean {
  return facts.imports.sslAliases.has(name) && !facts.shadowedVars.has(name)
}

/**
 * Check whether an identifier currently refers to `ssl.TLSVersion`.
 * @param name - Identifier name.
 * @param facts - Active facts.
 * @returns {boolean} True when valid `TLSVersion` alias.
 */
function isTlsVersionAlias(name: string, facts: TlsFacts): boolean {
  return facts.imports.sslTlsVersionAliases.has(name) && !facts.shadowedVars.has(name)
}

/**
 * Check whether an identifier currently refers to `ssl.Purpose`.
 * @param name - Identifier name.
 * @param facts - Active facts.
 * @returns {boolean} True when valid `Purpose` alias.
 */
function isPurposeAlias(name: string, facts: TlsFacts): boolean {
  return facts.imports.sslPurposeAliases.has(name) && !facts.shadowedVars.has(name)
}

/**
 * Resolve a dotted member expression against tracked `ssl` constants, `TLSVersion`, or `Purpose`.
 * @param dotted - Dotted expression string.
 * @param facts - Active facts.
 * @returns {string | undefined} Canonical SSL constant name.
 */
function resolveDottedSslConst(dotted: string, facts: TlsFacts): string | undefined {
  const parts = dotted.split('.')
  if (parts.length === 2 && isSslAlias(parts[0], facts) && SSL_CONST_NAMES.has(parts[1])) return parts[1]
  if (parts.length === 2 && isTlsVersionAlias(parts[0], facts)) return `TLSVersion.${parts[1]}`
  if (parts.length === 2 && isPurposeAlias(parts[0], facts)) return `Purpose.${parts[1]}`
  if (parts.length === 3 && isSslAlias(parts[0], facts) && parts[1] === 'TLSVersion') {
    return `TLSVersion.${parts[2]}`
  }
  if (parts.length === 3 && isSslAlias(parts[0], facts) && parts[1] === 'Purpose') {
    return `Purpose.${parts[2]}`
  }
  return undefined
}

/**
 * Resolve a module-qualified SSL constant reference (e.g. `ssl.CERT_NONE`, `ssl.TLSVersion.TLSv1`).
 * @param node - AST node.
 * @param facts - Active facts.
 * @returns {string | undefined} Canonical SSL constant name.
 */
function resolveSslConst(node: AstNodeLike | undefined, facts: TlsFacts): string | undefined {
  if (!node) return undefined
  if (node.type === NODE_IDENT && typeof node.name === 'string') {
    const imported = facts.imports.sslConstImports.get(node.name)
    if (imported && !facts.shadowedVars.has(node.name)) return imported
    return facts.sslConstBindings.get(node.name)
  }
  if (node.type !== NODE_MEMBER) return undefined
  const dotted = getDottedAstName(node)
  return dotted ? resolveDottedSslConst(dotted, facts) : undefined
}

/**
 * Resolve an identifier to a tracked boolean, string, or heap object reference.
 * @param name - Identifier name.
 * @param facts - Active facts.
 * @returns {ConfigValue} Evaluated value.
 */
function evaluateIdentValue(name: string, facts: TlsFacts): ConfigValue {
  if (facts.noneBindings.has(name)) return { kind: 'none' }
  if (facts.boolBindings.has(name)) return { kind: 'bool', value: facts.boolBindings.get(name) as boolean }
  if (facts.strBindings.has(name)) return { kind: 'str', value: facts.strBindings.get(name) as string }
  const ids = facts.varObjIds.get(name)
  if (ids && ids.size > 0) return { kind: 'ref', ids: Array.from(ids) }
  return { kind: 'unknown' }
}

/**
 * Dereference a `ConfigValue` into a dict entry map when possible.
 * @param val - Config value.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @returns {Map<string, ConfigValue> | undefined} Dict entries or undefined.
 */
function derefDictValue(
  val: ConfigValue | undefined,
  facts: TlsFacts,
  depth: number = 0
): Map<string, ConfigValue> | undefined {
  if (!val || depth > MAX_AST_DEPTH) return undefined
  if (val.kind === 'dict') return val.entries
  if (val.kind !== 'ref') return undefined
  let merged: Map<string, ConfigValue> | undefined
  for (const id of val.ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind !== 'dict') continue
    const cloned = cloneConfigMap(obj.entries, depth + 1)
    merged = merged ? mergeConfigMaps(merged, cloned, depth + 1) : cloned
  }
  return merged
}

/**
 * Copy entries from a `**spread` dict node into `entries`.
 * @param entries - Destination dict entries.
 * @param spreadNode - Spread argument AST node.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @param evalVal - Recursive config value evaluator callback.
 * @returns {void}
 */
function copySpreadDict(
  entries: Map<string, ConfigValue>,
  spreadNode: AstNodeLike | undefined,
  facts: TlsFacts,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): void {
  const spread = derefDictValue(evalVal(spreadNode, depth + 1), facts, depth + 1)
  if (!spread) return
  for (const [k, v] of spread.entries()) entries.set(k, cloneConfigValue(v, depth + 1))
}

/**
 * Collect entries from a dict literal's property array.
 * @param props - Object property nodes.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @param evalVal - Recursive config value evaluator callback.
 * @returns {Map<string, ConfigValue>} Entry map.
 */
function collectObjDictEntries(
  props: AstPropLike[],
  facts: TlsFacts,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): Map<string, ConfigValue> {
  const entries = new Map<string, ConfigValue>()
  for (const prop of props) {
    if (prop.type === NODE_SPREAD) {
      copySpreadDict(entries, prop.argument, facts, depth, evalVal)
      continue
    }
    const keyRes = extractDictKey(prop.key, facts.strBindings)
    if (keyRes.kind === 'static') entries.set(keyRes.key, evalVal(prop.value, depth + 1))
  }
  return entries
}

/**
 * Collect entries from a `dict(...)` constructor call's arguments.
 * @param args - Argument nodes.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @param evalVal - Recursive config value evaluator callback.
 * @returns {Map<string, ConfigValue>} Entry map.
 */
function collectDictCallEntries(
  args: AstNodeLike[],
  facts: TlsFacts,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): Map<string, ConfigValue> {
  const entries = new Map<string, ConfigValue>()
  for (const arg of args) {
    if (arg?.type === NODE_VAR_DECL) {
      const kw = getAstIdName(arg.id)
      if (kw) entries.set(kw, evalVal(arg.init ?? undefined, depth + 1))
    } else if (arg?.type === NODE_SPREAD) {
      copySpreadDict(entries, arg.argument, facts, depth, evalVal)
    }
  }
  return entries
}

/**
 * Collect entries from a dict literal `ObjectExpression` or `dict(...)` call.
 * @param node - AST node.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @param evalVal - Recursive config value evaluator callback.
 * @returns {Map<string, ConfigValue> | undefined} Entry map or undefined.
 */
function collectDictEntries(
  node: AstNodeLike,
  facts: TlsFacts,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): Map<string, ConfigValue> | undefined {
  if (node.type === NODE_OBJ && !isNumericKeyObject(node)) {
    return collectObjDictEntries(node.properties ?? [], facts, depth, evalVal)
  }
  const isDictCall = node.type === NODE_CALL && node.callee?.type === NODE_IDENT && node.callee.name === 'dict'
  if (isDictCall) return collectDictCallEntries(node.arguments ?? [], facts, depth, evalVal)
  return undefined
}

/**
 * Evaluate a `Literal` node into a `ConfigValue`.
 * Note: `uast4py` represents Python `None` as `Literal { value: '...', literalType: null }`.
 * @param node - Literal AST node.
 * @returns {ConfigValue | undefined} Evaluated literal or undefined.
 */
function evaluateLiteralValue(node: AstNodeLike): ConfigValue | undefined {
  if (node.type !== NODE_LITERAL) return undefined
  if (typeof node.value === 'boolean') return { kind: 'bool', value: node.value }
  if (node.value === null || node.literalType === 'null') return { kind: 'none' }
  if (node.literalType === null && node.value === '...') return { kind: 'none' }
  if (typeof node.value === 'string') return { kind: 'str', value: node.value }
  return undefined
}

/**
 * Evaluate a `ConfigValue` for a call, conditional, or dict argument node.
 * @param node - AST expression node.
 * @param facts - Active facts.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Evaluated value.
 */
function evaluateConfigValue(node: AstNodeLike | undefined, facts: TlsFacts, depth: number = 0): ConfigValue {
  if (!node || depth > MAX_AST_DEPTH) return { kind: 'unknown' }
  const lit = evaluateLiteralValue(node)
  if (lit) return lit
  if (node.type === NODE_CONDITIONAL) {
    const left = evaluateConfigValue(node.consequent as AstNodeLike | undefined, facts, depth + 1)
    const right = evaluateConfigValue((node.alternative ?? node.alternate) as AstNodeLike | undefined, facts, depth + 1)
    return mergeConfigEntry(left, right, depth + 1)
  }
  const sslConst = resolveSslConst(node, facts)
  if (sslConst) return { kind: 'sslConst', name: sslConst }
  if (node.type === NODE_IDENT && typeof node.name === 'string') return evaluateIdentValue(node.name, facts)
  const rec = (n: AstNodeLike | undefined, d: number) => evaluateConfigValue(n, facts, d)
  const dictEntries = collectDictEntries(node, facts, depth, rec)
  return dictEntries ? { kind: 'dict', entries: dictEntries } : { kind: 'unknown' }
}

/**
 * Merge a `**spread` argument into resolved call keyword maps, recording duplicate conflicts.
 * @param spreadNode - Spread argument node.
 * @param facts - Active facts.
 * @param resolved - Mutable resolved call args accumulator.
 * @param seenSpreadKw - Keys already provided by an earlier `**spread`.
 * @param seenExplicitKw - Keys provided by explicit keyword arguments.
 * @returns {void}
 */
function mergeCallSpreadKwargs(
  spreadNode: AstNodeLike | undefined,
  facts: TlsFacts,
  resolved: ResolvedCallArgs,
  seenSpreadKw: Set<string>,
  seenExplicitKw: Set<string>
): void {
  const spread = derefDictValue(evaluateConfigValue(spreadNode, facts, 0), facts, 0)
  if (!spread) return
  for (const [k, v] of spread.entries()) {
    if (seenExplicitKw.has(k) || seenSpreadKw.has(k)) {
      resolved.conflictKeys.add(k)
      continue
    }
    seenSpreadKw.add(k)
    resolved.kwargs.set(k, v)
    if (spreadNode) resolved.kwNodes.set(k, spreadNode)
  }
}

/**
 * Process a single call argument into `resolved`.
 * @param arg - Call argument AST node.
 * @param facts - Active facts.
 * @param resolved - Mutable resolved args accumulator.
 * @param seenExplicitKw - Explicitly passed keyword names.
 * @param seenSpreadKw - Keyword names supplied by earlier spreads.
 * @returns {void}
 */
function processCallArg(
  arg: AstNodeLike,
  facts: TlsFacts,
  resolved: ResolvedCallArgs,
  seenExplicitKw: Set<string>,
  seenSpreadKw: Set<string>
): void {
  if (arg.type === NODE_VAR_DECL) {
    const name = getAstIdName(arg.id)
    if (!name) return
    if (seenExplicitKw.has(name) || seenSpreadKw.has(name)) {
      resolved.conflictKeys.add(name)
      return
    }
    seenExplicitKw.add(name)
    const initNode = arg.init ?? undefined
    resolved.kwargs.set(name, evaluateConfigValue(initNode, facts, 0))
    if (initNode) resolved.kwNodes.set(name, initNode)
  } else if (arg.type === NODE_SPREAD) {
    mergeCallSpreadKwargs(arg.argument, facts, resolved, seenSpreadKw, seenExplicitKw)
  } else if (arg.type === NODE_DEREF) {
    resolved.positionalExact = false
  } else if (resolved.positionalExact) {
    resolved.positional.push(arg)
  }
}

/**
 * Resolve call arguments into positional slots and merged keyword map (detecting duplicate conflicts
 * and stopping exact positional indexing after any `*args` `DereferenceExpression`).
 * @param callNode - `CallExpression` AST node.
 * @param facts - Active facts.
 * @returns {ResolvedCallArgs} Resolved positional, keyword, and conflict data.
 */
function resolveCallArgs(callNode: AstNodeLike, facts: TlsFacts): ResolvedCallArgs {
  const resolved: ResolvedCallArgs = {
    positional: [],
    positionalExact: true,
    kwargs: new Map(),
    kwNodes: new Map(),
    conflictKeys: new Set(),
  }
  const seenExplicitKw = new Set<string>()
  const seenSpreadKw = new Set<string>()
  for (const arg of callNode.arguments ?? []) {
    if (arg) processCallArg(arg, facts, resolved, seenExplicitKw, seenSpreadKw)
  }
  return resolved
}

/**
 * Retrieve a named parameter from keyword arguments or its exact positional slot.
 * @param resolved - Resolved call arguments.
 * @param kwName - Formal keyword parameter name.
 * @param posSlot - 0-based positional slot index.
 * @param facts - Active facts.
 * @returns {{ value: ConfigValue | undefined; node: AstNodeLike | undefined; present: boolean; conflict: boolean }} Slot lookup result.
 */
function getCallParam(
  resolved: ResolvedCallArgs,
  kwName: string,
  posSlot: number | undefined,
  facts: TlsFacts
): { value: ConfigValue | undefined; node: AstNodeLike | undefined; present: boolean; conflict: boolean } {
  if (resolved.conflictKeys.has(kwName)) {
    return { value: undefined, node: undefined, present: false, conflict: true }
  }
  if (resolved.kwargs.has(kwName)) {
    const posConflict = posSlot !== undefined && resolved.positionalExact && resolved.positional.length > posSlot
    if (posConflict) return { value: undefined, node: undefined, present: false, conflict: true }
    return { value: resolved.kwargs.get(kwName), node: resolved.kwNodes.get(kwName), present: true, conflict: false }
  }
  if (posSlot !== undefined && resolved.positionalExact && resolved.positional.length > posSlot) {
    const posNode = resolved.positional[posSlot]
    return { value: evaluateConfigValue(posNode, facts, 0), node: posNode, present: true, conflict: false }
  }
  return { value: undefined, node: undefined, present: false, conflict: false }
}

/**
 * Return true when an exception type AST node names `Exception` or `BaseException`.
 * @param typeNode - Exception type AST node.
 * @returns {boolean} True when catch-all exception type.
 */
function isCatchAllExcType(typeNode: AstNodeLike | null | undefined): boolean {
  if (!typeNode) return false
  if (typeNode.type === NODE_IDENT) {
    return typeNode.name === 'Exception' || typeNode.name === 'BaseException'
  }
  if (typeNode.type === NODE_TUPLE) {
    return (typeNode.elements ?? []).some((el) => isCatchAllExcType(el))
  }
  return false
}

/**
 * Return true when a `CatchClause` is guaranteed to catch any exception
 * (bare `except:`, or typed `except Exception/BaseException as e:`).
 * Note: `uast4py` drops unnamed exception types (`init: null, id.value: null`), so those
 * are conservatively treated as typed (potentially unmatched).
 * @param handler - `CatchClause` AST node.
 * @returns {boolean} True when guaranteed catch-all.
 */
function isCatchAllHandler(handler: CatchHandlerLike): boolean {
  const params = handler.parameter
  if (!params || params.length === 0 || params.some((p) => p == null)) return true
  return params.some((p) => p?.init != null && isCatchAllExcType(p.init))
}

/**
 * Check whether an SSL context object currently has certificate/hostname verification disabled.
 * Explicit server contexts (`role === 'server'`) are excluded from client CWE-295 checks while
 * preserving CWE-327 weak protocol checks elsewhere.
 * @param ctxObj - SSL context heap object.
 * @returns {boolean} True when verification is disabled on a client/generic context.
 */
function isSslCtxVerifyDisabled(ctxObj: SslCtxObj): boolean {
  if (ctxObj.role === 'server') return false
  return ctxObj.checkHostnameDisabled || ctxObj.verifyModeNone
}

/**
 * Return matching SSL context objects referenced by a `ConfigValue` or inline `argObjIds`.
 * @param val - Config value (possibly `ref`).
 * @param node - Argument AST node (for inline calls like `ssl._create_unverified_context()`).
 * @param facts - Active facts.
 * @param argObjIds - Inline object IDs created while evaluating call arguments.
 * @returns {Array<{ id: ObjId; obj: SslCtxObj }>} Referenced SSL contexts.
 */
function resolveSslContextsFromArg(
  val: ConfigValue | undefined,
  node: AstNodeLike | undefined,
  facts: TlsFacts,
  argObjIds?: Map<AstNodeLike, ObjId>
): Array<{ id: ObjId; obj: SslCtxObj }> {
  const out: Array<{ id: ObjId; obj: SslCtxObj }> = []
  const seen = new Set<ObjId>()
  const pushId = (id: ObjId): void => {
    if (seen.has(id)) return
    const obj = facts.objects.get(id)
    if (obj?.kind === 'sslCtx') {
      seen.add(id)
      out.push({ id, obj })
    }
  }
  if (val?.kind === 'ref') {
    for (const id of val.ids) pushId(id)
  }
  if (node && argObjIds) {
    const inlineId = argObjIds.get(node)
    if (inlineId !== undefined) pushId(inlineId)
  }
  return out
}

/**
 * Return matching connector objects referenced by a `ConfigValue`.
 * @param val - Config value (possibly `ref`).
 * @param facts - Active facts.
 * @returns {Array<{ id: ObjId; obj: ConnectorObj }>} Referenced connectors.
 */
function derefConnectors(val: ConfigValue | undefined, facts: TlsFacts): Array<{ id: ObjId; obj: ConnectorObj }> {
  if (!val || val.kind !== 'ref') return []
  const out: Array<{ id: ObjId; obj: ConnectorObj }> = []
  for (const id of val.ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind === 'connector') out.push({ id, obj })
  }
  return out
}

/**
 * Return true when a `ConfigValue` explicitly resolves to `True`.
 * @param val - Config value.
 * @returns {boolean} True when explicitly true.
 */
function isExplicitTrue(val: ConfigValue | undefined): boolean {
  return val?.kind === 'bool' && val.value === true
}

/**
 * Return true when a `ConfigValue` explicitly resolves to `False`.
 * @param val - Config value.
 * @returns {boolean} True when explicitly false.
 */
function isExplicitFalse(val: ConfigValue | undefined): boolean {
  return val?.kind === 'bool' && val.value === false
}

/**
 * Return true when a `ConfigValue` resolves to `'CERT_NONE'` or `ssl.CERT_NONE`.
 * @param val - Config value.
 * @returns {boolean} True when `CERT_NONE`.
 */
function isCertReqsNone(val: ConfigValue | undefined): boolean {
  if (!val) return false
  if (val.kind === 'str' && val.value.trim().toUpperCase() === CONST_CERT_NONE) return true
  return val.kind === 'sslConst' && val.name === CONST_CERT_NONE
}

/**
 * Map an `ssl.<method>` name to its internal callee key.
 * @param prop - Method name on `ssl`.
 * @returns {string | undefined} Callee key.
 */
function classifySslMemberMethod(prop: string): string | undefined {
  if (prop === 'create_default_context') return CALLEE_SSL_DEFAULT_CTX
  if (prop === '_create_unverified_context') return CALLEE_SSL_UNVERIFIED_CTX
  if (prop === 'SSLContext') return CALLEE_SSL_CONTEXT
  if (prop === 'wrap_socket') return CALLEE_SSL_WRAP_SOCKET
  return undefined
}

/**
 * Check whether a dotted expression refers to `urllib.request`.
 * @param dotted - Dotted AST name.
 * @param facts - Active facts.
 * @returns {boolean} True when valid `urllib.request` reference.
 */
function isUrllibRequestRef(dotted: string, facts: TlsFacts): boolean {
  if (facts.shadowedVars.has(getRootModule(dotted))) return false
  if (facts.imports.urllibRequestAliases.has(dotted)) return true
  const parts = dotted.split('.')
  return parts.length === 2 && parts[1] === 'request' && facts.imports.urllibRootAliases.has(parts[0])
}

/**
 * Classify a bare identifier callee against imported TLS/HTTP symbols.
 * @param name - Identifier name.
 * @param facts - Active facts.
 * @returns {string | undefined} Callee descriptor key.
 */
function classifyIdentCallee(name: string, facts: TlsFacts): string | undefined {
  if (facts.shadowedVars.has(name)) return undefined
  const imp = facts.imports
  const table: Array<[boolean, string]> = [
    [imp.requestsFuncs.has(name), CALLEE_REQUESTS_REQUEST],
    [imp.requestsSessionCtors.has(name), CALLEE_REQUESTS_SESSION],
    [imp.httpxFuncs.has(name), CALLEE_HTTPX_REQUEST],
    [imp.httpxClientCtors.has(name), CALLEE_HTTPX_CLIENT],
    [imp.aiohttpTCPConnectorCtors.has(name), CALLEE_AIOHTTP_CONNECTOR],
    [imp.aiohttpClientSessionCtors.has(name), CALLEE_AIOHTTP_SESSION],
    [imp.urllib3Factories.has(name), CALLEE_URLLIB3_FACTORY],
    [imp.urllibUrlopenFuncs.has(name), CALLEE_URLLIB_URLOPEN],
    [imp.sslCreateDefaultFuncs.has(name), CALLEE_SSL_DEFAULT_CTX],
    [imp.sslUnverifiedFuncs.has(name), CALLEE_SSL_UNVERIFIED_CTX],
    [imp.sslContextCtors.has(name), CALLEE_SSL_CONTEXT],
    [imp.sslWrapSocketFuncs.has(name), CALLEE_SSL_WRAP_SOCKET],
  ]
  const match = table.find(([hit]) => hit)
  return match ? match[1] : undefined
}

/**
 * Classify a member call on `requests`, `httpx`, or `aiohttp` module aliases.
 * @param dotted - Dotted module expression.
 * @param prop - Property/method name.
 * @param imp - Active import state.
 * @returns {string | undefined} Callee key or undefined.
 */
function classifyHttpMember(dotted: string, prop: string, imp: ImportState): string | undefined {
  if (imp.requestsAliases.has(dotted)) {
    if (REQUESTS_HTTP_METHODS.has(prop)) return CALLEE_REQUESTS_REQUEST
    return prop === 'Session' ? CALLEE_REQUESTS_SESSION : undefined
  }
  if (imp.httpxAliases.has(dotted)) {
    if (HTTPX_HTTP_METHODS.has(prop)) return CALLEE_HTTPX_REQUEST
    return HTTPX_CLIENT_CTORS.has(prop) ? CALLEE_HTTPX_CLIENT : undefined
  }
  if (imp.aiohttpAliases.has(dotted)) {
    if (prop === 'TCPConnector') return CALLEE_AIOHTTP_CONNECTOR
    return prop === 'ClientSession' ? CALLEE_AIOHTTP_SESSION : undefined
  }
  return undefined
}

/**
 * Classify a `MemberAccess` callee against imported modules.
 * @param callee - `MemberAccess` node.
 * @param facts - Active facts.
 * @returns {string | undefined} Callee descriptor key.
 */
function classifyMemberCallee(callee: AstNodeLike, facts: TlsFacts): string | undefined {
  const prop = callee.property?.name
  if (typeof prop !== 'string') return undefined
  const dotted = getDottedAstName(callee.object)
  if (!dotted || facts.shadowedVars.has(getRootModule(dotted))) return undefined
  const httpKey = classifyHttpMember(dotted, prop, facts.imports)
  if (httpKey) return httpKey
  if (facts.imports.urllib3Aliases.has(dotted) && URLLIB3_FACTORIES.has(prop)) {
    return prop === 'HTTPSConnectionPool' ? CALLEE_URLLIB3_HTTPS_POOL : CALLEE_URLLIB3_FACTORY
  }
  if (isUrllibRequestRef(dotted, facts) && prop === 'urlopen') return CALLEE_URLLIB_URLOPEN
  if (facts.imports.sslAliases.has(dotted)) return classifySslMemberMethod(prop)
  return undefined
}

/**
 * Resolve callee category for a Python `CallExpression`.
 * @param callee - Callee AST node.
 * @param facts - Active facts.
 * @returns {string | undefined} Callee descriptor key.
 */
function classifyCallee(callee: AstNodeLike | undefined, facts: TlsFacts): string | undefined {
  if (!callee) return undefined
  if (callee.type === NODE_IDENT && typeof callee.name === 'string') return classifyIdentCallee(callee.name, facts)
  if (callee.type === NODE_MEMBER) return classifyMemberCallee(callee, facts)
  return undefined
}

/**
 * Build a deduplication key for a finding site.
 * @param node - AST sink node.
 * @param sinkRule - Sink rule ID.
 * @returns {string} Deduplication key.
 */
function buildSiteKey(node: AstNodeLike, sinkRule: string): string {
  const file = toCanonicalRelativePath(String(node.loc?.sourcefile || ''))
  const sl = node.loc?.start?.line ?? 0
  const sc = node.loc?.start?.column ?? 0
  const el = node.loc?.end?.line ?? sl
  const ec = node.loc?.end?.column ?? sc
  return `${file}|${sl}|${sc}|${el}|${ec}|${sinkRule}`
}

/**
 * Record a deduplicated finding into `ctx.findings` when emission is active.
 * @param ctx - Active index context.
 * @param node - Sink AST node.
 * @param sinkRule - Canonical sink rule ID.
 * @param cwe - CWE identifier (`CWE-295` or `CWE-327`).
 * @param desc - Human-readable finding description.
 * @param originNode - Optional origin config/mutation AST node.
 * @returns {void}
 */
function emitFinding(
  ctx: IndexContext,
  node: AstNodeLike | undefined,
  sinkRule: string,
  cwe: string,
  desc: string,
  originNode?: AstNodeLike
): void {
  if (!ctx.emitEnabled || !node || !hasValidLoc(node.loc)) return
  const key = buildSiteKey(node, sinkRule)
  if (ctx.reportedSites.has(key)) return
  ctx.reportedSites.add(key)
  ctx.findings.push({
    node,
    originNode: originNode && hasValidLoc(originNode.loc) ? originNode : undefined,
    sinkRule,
    cwe,
    desc,
    entrypointName: ctx.enclosingFnName,
    filePath: String(node.loc?.sourcefile || ctx.filePath),
  })
}

/**
 * Check SSL contexts referenced by a call argument and emit findings if unsafe.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - Consuming `CallExpression` node.
 * @param val - Config value potentially referencing `SslCtxObj`.
 * @param argNode - Argument AST node (for inline calls).
 * @param verifyRule - Sink rule for disabled verification (`CWE-295`).
 * @param apiLabel - Human-readable API label.
 * @param argObjIds - Inline object IDs created while evaluating call arguments.
 * @returns {boolean} True if any unsafe context was reported.
 */
function checkSslCtxArg(
  ctx: IndexContext,
  facts: TlsFacts,
  callNode: AstNodeLike,
  val: ConfigValue | undefined,
  argNode: AstNodeLike | undefined,
  verifyRule: string,
  apiLabel: string,
  argObjIds?: Map<AstNodeLike, ObjId>
): boolean {
  let reported = false
  for (const { id, obj } of resolveSslContextsFromArg(val, argNode, facts, argObjIds)) {
    if (isSslCtxVerifyDisabled(obj)) {
      ctx.reportedVerifyCtxIds.add(id)
      emitFinding(
        ctx,
        callNode,
        verifyRule,
        CWE_295,
        `${apiLabel} uses an SSLContext with certificate or hostname verification disabled (${CWE_295}).`,
        obj.unsafeVerifyNode ?? obj.originNode
      )
      reported = true
    }
    if (obj.weakProtocol) {
      ctx.reportedProtoCtxIds.add(id)
      emitFinding(
        ctx,
        callNode,
        SINK_SSL_WEAK_PROTO,
        CWE_327,
        `${apiLabel} uses an SSLContext configured with weak TLS/SSL protocol ${obj.weakProtocol} (${CWE_327}).`,
        obj.weakProtoNode ?? obj.originNode
      )
      reported = true
    }
  }
  return reported
}

/**
 * Return tracked `SessionObj` instances bound to `objName`.
 * @param objName - Receiver variable name.
 * @param facts - Active facts.
 * @returns {Array<{ id: ObjId; obj: SessionObj }>} Matching sessions.
 */
function getSessionsByName(objName: string, facts: TlsFacts): Array<{ id: ObjId; obj: SessionObj }> {
  const ids = facts.varObjIds.get(objName)
  if (!ids) return []
  const out: Array<{ id: ObjId; obj: SessionObj }> = []
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind === 'session') out.push({ id, obj })
  }
  return out
}

/**
 * Evaluate a `requests` call or `session.<method>` call for `verify=False` (handling `verify=None`
 * inheritance and `Session.request` positional slot 13).
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @param sessionList - Receiver sessions (empty for module-level `requests.get`).
 * @param isSessionRequest - True when invoking `Session.request(...)` (enables positional slot 13).
 * @returns {void}
 */
function checkRequestsCall(
  ctx: IndexContext,
  facts: TlsFacts,
  callNode: AstNodeLike,
  sessionList: Array<{ id: ObjId; obj: SessionObj }>,
  isSessionRequest: boolean = false
): void {
  const resolved = resolveCallArgs(callNode, facts)
  const posSlot = isSessionRequest ? REQUESTS_SESSION_REQUEST_VERIFY_SLOT : undefined
  const verifyParam = getCallParam(resolved, CONST_VERIFY_KW, posSlot, facts)
  if (verifyParam.conflict) return
  for (const { obj } of sessionList) obj.used = true
  if (verifyParam.present && verifyParam.value?.kind !== 'none') {
    if (isExplicitFalse(verifyParam.value)) {
      emitFinding(
        ctx,
        callNode,
        SINK_REQUESTS_VERIFY,
        CWE_295,
        'requests call disables TLS certificate verification via verify=False (CWE-295).',
        verifyParam.node
      )
    }
    return
  }
  for (const { id, obj } of sessionList) {
    if (!obj.verifyFalse) continue
    ctx.reportedSessionIds.add(id)
    emitFinding(
      ctx,
      callNode,
      SINK_REQUESTS_VERIFY,
      CWE_295,
      'requests.Session call inherits session.verify=False with certificate verification disabled (CWE-295).',
      obj.verifyNode
    )
  }
}

/**
 * Evaluate an `httpx` module function or `Client`/`AsyncClient` constructor for `verify=False`
 * or unsafe `SSLContext` (instance methods like `client.get` do not accept `verify` in HTTPX 0.28.1).
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @param label - API description label.
 * @param argObjIds - Inline object IDs from evaluated arguments.
 * @returns {void}
 */
function checkHttpxCall(
  ctx: IndexContext,
  facts: TlsFacts,
  callNode: AstNodeLike,
  label: string,
  argObjIds?: Map<AstNodeLike, ObjId>
): void {
  const resolved = resolveCallArgs(callNode, facts)
  const verifyParam = getCallParam(resolved, CONST_VERIFY_KW, undefined, facts)
  if (verifyParam.conflict || !verifyParam.present) return
  if (isExplicitFalse(verifyParam.value)) {
    emitFinding(
      ctx,
      callNode,
      SINK_HTTPX_VERIFY,
      CWE_295,
      `${label} disables TLS certificate verification via verify=False (CWE-295).`,
      verifyParam.node
    )
    return
  }
  checkSslCtxArg(ctx, facts, callNode, verifyParam.value, verifyParam.node, SINK_HTTPX_VERIFY, label, argObjIds)
}

interface MergedAiohttpSsl {
  conflict: boolean
  value: ConfigValue
  node?: AstNodeLike
  key: string
}

/**
 * Apply one aiohttp override parameter (`ssl_context` or `fingerprint`) under `_merge_ssl_params()`.
 * @param current - Current effective SSL value.
 * @param param - Override parameter lookup result.
 * @param key - Override parameter name.
 * @returns {MergedAiohttpSsl} Updated state or conflict marker.
 */
function applyAiohttpOverride(
  current: MergedAiohttpSsl,
  param: ReturnType<typeof getCallParam>,
  key: string
): MergedAiohttpSsl {
  if (!param.present || param.value?.kind === 'none') return current
  if (!isExplicitTrue(current.value)) return { conflict: true, value: { kind: 'unknown' }, key }
  return { conflict: false, value: param.value ?? { kind: 'unknown' }, node: param.node, key }
}

/**
 * Normalize aiohttp `ssl`, `verify_ssl`, `ssl_context`, and `fingerprint` following
 * aiohttp 3.11.18 `_merge_ssl_params()` semantics.
 * @param resolved - Resolved call arguments.
 * @param facts - Active facts.
 * @returns {MergedAiohttpSsl} Effective SSL parameter or conflict marker.
 */
function mergeAiohttpSslParams(resolved: ResolvedCallArgs, facts: TlsFacts): MergedAiohttpSsl {
  const ssl = getCallParam(resolved, CONST_SSL_PKG, undefined, facts)
  const verifySsl = getCallParam(resolved, CONST_VERIFY_SSL_KW, undefined, facts)
  const sslContext = getCallParam(resolved, CONST_SSL_CONTEXT_KW, undefined, facts)
  const fingerprint = getCallParam(resolved, CONST_FINGERPRINT_KW, undefined, facts)
  const empty: MergedAiohttpSsl = { conflict: true, value: { kind: 'unknown' }, key: CONST_SSL_PKG }
  if (ssl.conflict || verifySsl.conflict || sslContext.conflict || fingerprint.conflict) return empty
  let cur: MergedAiohttpSsl =
    !ssl.present || ssl.value?.kind === 'none'
      ? { conflict: false, value: { kind: 'bool', value: true }, node: undefined, key: CONST_SSL_PKG }
      : { conflict: false, value: ssl.value ?? { kind: 'unknown' }, node: ssl.node, key: CONST_SSL_PKG }
  if (verifySsl.present && isExplicitFalse(verifySsl.value)) {
    if (!isExplicitTrue(cur.value)) return empty
    cur = { conflict: false, value: verifySsl.value as ConfigValue, node: verifySsl.node, key: CONST_VERIFY_SSL_KW }
  }
  cur = applyAiohttpOverride(cur, sslContext, CONST_SSL_CONTEXT_KW)
  if (cur.conflict) return empty
  return applyAiohttpOverride(cur, fingerprint, CONST_FINGERPRINT_KW)
}

/**
 * Evaluate an `aiohttp.TCPConnector` or `session.<method>` call using real `_merge_ssl_params()` semantics.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @param label - API label.
 * @param argObjIds - Inline object IDs from evaluated arguments.
 * @returns {boolean} True if reported.
 */
function checkAiohttpSslArgs(
  ctx: IndexContext,
  facts: TlsFacts,
  callNode: AstNodeLike,
  label: string,
  argObjIds?: Map<AstNodeLike, ObjId>
): boolean {
  const resolved = resolveCallArgs(callNode, facts)
  const merged = mergeAiohttpSslParams(resolved, facts)
  if (merged.conflict) return false
  if (isExplicitFalse(merged.value)) {
    emitFinding(
      ctx,
      callNode,
      SINK_AIOHTTP_SSL,
      CWE_295,
      `${label} disables TLS certificate verification via ${merged.key}=False (CWE-295).`,
      merged.node
    )
    return true
  }
  return checkSslCtxArg(ctx, facts, callNode, merged.value, merged.node, SINK_AIOHTTP_SSL, label, argObjIds)
}

/**
 * Check SSL contexts referenced inside an `aiohttp.TCPConnector` passed to `ClientSession`.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `ClientSession(...)` call node.
 * @param connId - Connector object ID.
 * @param connObj - Connector state.
 * @returns {void}
 */
function checkConnectorContexts(
  ctx: IndexContext,
  facts: TlsFacts,
  callNode: AstNodeLike,
  connId: ObjId,
  connObj: ConnectorObj
): void {
  for (const ctxId of connObj.unsafeCtxIds) {
    const sslObj = facts.objects.get(ctxId)
    if (sslObj?.kind !== 'sslCtx') continue
    if (isSslCtxVerifyDisabled(sslObj)) {
      connObj.reported = true
      ctx.reportedVerifyCtxIds.add(ctxId)
      ctx.reportedConnectorIds.add(connId)
      emitFinding(
        ctx,
        callNode,
        SINK_AIOHTTP_SSL,
        CWE_295,
        'aiohttp.ClientSession uses a TCPConnector referencing an unverified SSLContext (CWE-295).',
        sslObj.unsafeVerifyNode ?? sslObj.originNode
      )
    }
    if (sslObj.weakProtocol) {
      ctx.reportedProtoCtxIds.add(ctxId)
      emitFinding(
        ctx,
        callNode,
        SINK_SSL_WEAK_PROTO,
        CWE_327,
        `aiohttp.ClientSession uses a TCPConnector with weak TLS/SSL protocol ${sslObj.weakProtocol} (CWE-327).`,
        sslObj.weakProtoNode ?? sslObj.originNode
      )
    }
  }
}

/**
 * Evaluate an `aiohttp.ClientSession(...)` call for an unsafe connector.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @returns {void}
 */
function checkAiohttpClientSession(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike): void {
  const resolved = resolveCallArgs(callNode, facts)
  const connParam = getCallParam(resolved, 'connector', undefined, facts)
  if (connParam.conflict) return
  for (const { id, obj } of derefConnectors(connParam.value, facts)) {
    if (obj.reported) continue
    if (obj.sslFalse) {
      obj.reported = true
      ctx.reportedConnectorIds.add(id)
      emitFinding(
        ctx,
        callNode,
        SINK_AIOHTTP_SSL,
        CWE_295,
        'aiohttp.ClientSession uses a TCPConnector with SSL verification disabled (CWE-295).',
        obj.originNode
      )
      continue
    }
    checkConnectorContexts(ctx, facts, callNode, id, obj)
  }
}

/**
 * Evaluate a `urllib3` pool/manager call for `cert_reqs='CERT_NONE'` or `ssl.CERT_NONE`
 * (supports positional slot 11 on `HTTPSConnectionPool`).
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @param isHttpsPool - True when callee is `urllib3.HTTPSConnectionPool`.
 * @returns {void}
 */
function checkUrllib3Call(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike, isHttpsPool: boolean): void {
  const resolved = resolveCallArgs(callNode, facts)
  const posSlot = isHttpsPool ? URLLIB3_HTTPS_POOL_CERT_REQS_SLOT : undefined
  const param = getCallParam(resolved, CONST_CERT_REQS_KW, posSlot, facts)
  if (param.conflict) return
  if (isCertReqsNone(param.value)) {
    emitFinding(
      ctx,
      callNode,
      SINK_URLLIB3_CERT_REQS,
      CWE_295,
      'urllib3 call disables TLS certificate verification via cert_reqs=CERT_NONE (CWE-295).',
      param.node
    )
  }
}

/**
 * Evaluate `ssl.create_default_context(purpose=...)` distinguishing client vs server role.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @returns {ObjId} Allocated `SslCtxObj` ID.
 */
function evalDefaultContextCtor(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike): ObjId {
  const resolved = resolveCallArgs(callNode, facts)
  const purposeParam = getCallParam(resolved, 'purpose', 0, facts)
  const isServer = purposeParam.value?.kind === 'sslConst' && purposeParam.value.name === 'Purpose.CLIENT_AUTH'
  return allocObj(ctx, facts, {
    kind: 'sslCtx',
    role: isServer ? 'server' : 'client',
    unverifiedOrigin: false,
    checkHostnameEnabled: !isServer,
    checkHostnameDisabled: false,
    verifyModeNone: false,
    originNode: callNode,
  })
}

/**
 * Evaluate `ssl._create_unverified_context(cert_reqs=..., check_hostname=...)`.
 * Defaults to unverified (`checkHostnameDisabled=true, verifyModeNone=true`), but respects overrides.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @returns {ObjId} Allocated `SslCtxObj` ID.
 */
function evalUnverifiedContextCtor(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike): ObjId {
  const resolved = resolveCallArgs(callNode, facts)
  const certReqsParam = getCallParam(resolved, CONST_CERT_REQS_KW, undefined, facts)
  const checkHostParam = getCallParam(resolved, CONST_CHECK_HOSTNAME_KW, undefined, facts)
  let verifyModeNone = true
  let checkHostnameEnabled = false
  let checkHostnameDisabled = true
  if (
    certReqsParam.present &&
    certReqsParam.value?.kind === 'sslConst' &&
    certReqsParam.value.name === CONST_CERT_REQUIRED
  ) {
    verifyModeNone = false
  }
  if (checkHostParam.present && checkHostParam.value?.kind === 'bool' && checkHostParam.value.value) {
    checkHostnameEnabled = true
    checkHostnameDisabled = false
    verifyModeNone = false
  }
  const stillUnsafe = checkHostnameDisabled || verifyModeNone
  return allocObj(ctx, facts, {
    kind: 'sslCtx',
    role: 'client',
    unverifiedOrigin: true,
    checkHostnameEnabled,
    checkHostnameDisabled,
    verifyModeNone,
    originNode: callNode,
    unsafeVerifyNode: stillUnsafe ? callNode : undefined,
  })
}

/**
 * Evaluate an `ssl.SSLContext(...)` call aligned with CPython 3.12.10 roles and defaults.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @returns {ObjId} Allocated `SslCtxObj` ID.
 */
function evalSslContextCtor(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike): ObjId {
  const resolved = resolveCallArgs(callNode, facts)
  const protoParam = getCallParam(resolved, 'protocol', 0, facts)
  const protoName = protoParam.value?.kind === 'sslConst' ? protoParam.value.name : undefined
  const weak = isWeakProtocolName(protoName)
  const isClient = protoName === CONST_PROTO_TLS_CLIENT
  const isServer = protoName === 'PROTOCOL_TLS_SERVER'
  const isGenericUnverified = protoName === CONST_PROTO_TLS || protoName === CONST_PROTO_SSLV23 || weak
  let role: SslCtxObj['role'] = 'generic'
  if (isClient) role = 'client'
  else if (isServer) role = 'server'
  const id = allocObj(ctx, facts, {
    kind: 'sslCtx',
    role,
    unverifiedOrigin: false,
    checkHostnameEnabled: isClient,
    checkHostnameDisabled: isGenericUnverified,
    verifyModeNone: isGenericUnverified,
    weakProtocol: weak ? protoName : undefined,
    originNode: callNode,
    unsafeVerifyNode: isGenericUnverified && !weak ? callNode : undefined,
    weakProtoNode: weak ? callNode : undefined,
  })
  if (weak && protoName) {
    ctx.reportedProtoCtxIds.add(id)
    emitFinding(
      ctx,
      callNode,
      SINK_SSL_WEAK_PROTO,
      CWE_327,
      `ssl.SSLContext configured with weak TLS/SSL protocol ${protoName} (CWE-327).`
    )
  }
  return id
}

/**
 * Evaluate an `ssl.wrap_socket(...)` call for weak `ssl_version` (keyword or positional slot 5).
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param callNode - `CallExpression` node.
 * @returns {void}
 */
function checkSslWrapSocket(ctx: IndexContext, facts: TlsFacts, callNode: AstNodeLike): void {
  const resolved = resolveCallArgs(callNode, facts)
  const verParam = getCallParam(resolved, CONST_SSL_VERSION_KW, SSL_WRAP_SOCKET_VERSION_SLOT, facts)
  if (verParam.conflict) return
  const verName = verParam.value?.kind === 'sslConst' ? verParam.value.name : undefined
  if (isWeakProtocolName(verName)) {
    emitFinding(
      ctx,
      callNode,
      SINK_SSL_WEAK_PROTO,
      CWE_327,
      `ssl.wrap_socket uses weak TLS/SSL protocol ${verName} (CWE-327).`,
      verParam.node
    )
  }
}

/**
 * Update `check_hostname` on an `SslCtxObj` following CPython `_ssl.c` `set_check_hostname`:
 * enabling `check_hostname = True` on a single alias also auto-restores `verify_mode` from `CERT_NONE`.
 * @param obj - SSL context object.
 * @param val - Assigned value.
 * @param siteNode - Assignment target node.
 * @param isSingleAlias - True for strong update.
 * @returns {void}
 */
function updateCheckHostname(obj: SslCtxObj, val: ConfigValue, siteNode: AstNodeLike, isSingleAlias: boolean): void {
  if (val.kind !== 'bool') return
  if (!val.value) {
    obj.checkHostnameDisabled = true
    obj.checkHostnameDisabledNode = siteNode
    if (isSingleAlias) obj.checkHostnameEnabled = false
    obj.unsafeVerifyNode = siteNode
  } else if (isSingleAlias) {
    obj.checkHostnameEnabled = true
    obj.checkHostnameDisabled = false
    obj.checkHostnameDisabledNode = undefined
    obj.verifyModeNone = false
    obj.verifyModeNoneNode = undefined
    obj.unsafeVerifyNode = undefined
  } else {
    obj.checkHostnameEnabled = true
  }
}

/**
 * Update `verify_mode` on an `SslCtxObj` following CPython `_ssl.c`:
 * setting `CERT_NONE` while `check_hostname` is definitely enabled raises `ValueError`,
 * so we do not mark that unreachable path as vulnerable.
 * @param obj - SSL context object.
 * @param val - Assigned value.
 * @param siteNode - Assignment target node.
 * @param isSingleAlias - True for strong update.
 * @returns {void}
 */
function updateVerifyMode(obj: SslCtxObj, val: ConfigValue, siteNode: AstNodeLike, isSingleAlias: boolean): void {
  if (val.kind !== 'sslConst') return
  if (val.name === CONST_CERT_NONE) {
    if (obj.checkHostnameEnabled && !obj.checkHostnameDisabled) return
    obj.verifyModeNone = true
    obj.verifyModeNoneNode = siteNode
    obj.unsafeVerifyNode = siteNode
  } else if (val.name === CONST_CERT_REQUIRED && isSingleAlias) {
    obj.verifyModeNone = false
    obj.verifyModeNoneNode = undefined
    obj.unsafeVerifyNode = obj.checkHostnameDisabled ? obj.checkHostnameDisabledNode : undefined
  }
}

/**
 * Update `minimum_version` on an `SslCtxObj`.
 * @param obj - SSL context object.
 * @param val - Assigned value.
 * @param siteNode - Assignment target node.
 * @param isSingleAlias - True for strong update.
 * @returns {void}
 */
function updateMinimumVersion(obj: SslCtxObj, val: ConfigValue, siteNode: AstNodeLike, isSingleAlias: boolean): void {
  if (val.kind !== 'sslConst') return
  if (isWeakProtocolName(val.name)) {
    obj.weakProtocol = val.name
    obj.weakProtoNode = siteNode
  } else if (SAFE_TLS_VERSIONS.has(val.name) && isSingleAlias) {
    obj.weakProtocol = undefined
    obj.weakProtoNode = undefined
  }
}

/**
 * Update a single `SslCtxObj` field in response to attribute assignment.
 * @param obj - Target SSL context state.
 * @param prop - Attribute name.
 * @param val - Assigned value.
 * @param siteNode - Assignment target node.
 * @param isSingleAlias - True for strong update; false for weak update.
 * @returns {void}
 */
function applySslCtxMutation(
  obj: SslCtxObj,
  prop: string,
  val: ConfigValue,
  siteNode: AstNodeLike,
  isSingleAlias: boolean
): void {
  if (prop === CONST_CHECK_HOSTNAME_KW) updateCheckHostname(obj, val, siteNode, isSingleAlias)
  else if (prop === 'verify_mode') updateVerifyMode(obj, val, siteNode, isSingleAlias)
  else if (prop === 'minimum_version') updateMinimumVersion(obj, val, siteNode, isSingleAlias)
}

/**
 * Update a `requests.Session` `verify` attribute with strong/weak update semantics.
 * Resets `obj.used` when `verify = False` is re-applied so subsequent unconsumed risk is reported.
 * @param ctx - Active index context.
 * @param id - Session object ID.
 * @param obj - Target session state.
 * @param val - Assigned value.
 * @param siteNode - Assignment target node.
 * @param isSingleAlias - True for strong update.
 * @returns {void}
 */
function applySessionVerifyMutation(
  ctx: IndexContext,
  id: ObjId,
  obj: SessionObj,
  val: ConfigValue,
  siteNode: AstNodeLike,
  isSingleAlias: boolean
): void {
  if (val.kind === 'bool' && val.value === false) {
    obj.verifyFalse = true
    obj.verifyNode = siteNode
    obj.used = false
    ctx.reportedSessionIds.delete(id)
  } else if (isSingleAlias && ((val.kind === 'bool' && val.value === true) || val.kind === 'str')) {
    obj.verifyFalse = false
    obj.verifyNode = undefined
  }
}

/**
 * Apply an attribute mutation on a tracked `SslCtxObj` or `SessionObj`.
 * @param ctx - Active index context.
 * @param facts - Active facts.
 * @param target - Left-hand `MemberAccess` node.
 * @param rhs - Right-hand value AST node.
 * @returns {void}
 */
function applyMemberMutation(
  ctx: IndexContext,
  facts: TlsFacts,
  target: AstNodeLike,
  rhs: AstNodeLike | undefined
): void {
  if (target.object?.type !== NODE_IDENT || typeof target.object.name !== 'string') return
  const prop = target.property?.name
  if (typeof prop !== 'string') return
  const ids = facts.varObjIds.get(target.object.name)
  if (!ids || ids.size === 0) return
  const isSingleAlias = ids.size === 1
  const val = evaluateConfigValue(rhs, facts, 0)
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind === 'sslCtx') applySslCtxMutation(obj, prop, val, target, isSingleAlias)
    else if (obj?.kind === 'session' && obj.library === CONST_REQUESTS_PKG && prop === CONST_VERIFY_KW) {
      applySessionVerifyMutation(ctx, id, obj, val, target, isSingleAlias)
    }
  }
}

/**
 * Apply a dict subscript write (`opts['verify'] = ...`) with strong/weak update semantics.
 * @param facts - Active facts.
 * @param target - `MemberAccess` subscript target.
 * @param rhs - Assigned value AST node.
 * @returns {void}
 */
function applyDictSubscriptMutation(facts: TlsFacts, target: AstNodeLike, rhs: AstNodeLike | undefined): void {
  if (target.object?.type !== NODE_IDENT || typeof target.object.name !== 'string') return
  const keyRes = extractDictKey(target.property, facts.strBindings)
  if (keyRes.kind !== 'static') return
  const ids = facts.varObjIds.get(target.object.name)
  if (!ids || ids.size === 0) return
  const isSingleAlias = ids.size === 1
  const val = evaluateConfigValue(rhs, facts, 0)
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind !== 'dict') continue
    if (isSingleAlias) obj.entries.set(keyRes.key, val)
    else obj.entries.set(keyRes.key, mergeConfigEntry(obj.entries.get(keyRes.key), val, 0))
  }
}

/**
 * Apply `d.update(...)` entries to target dict objects.
 * @param facts - Active facts.
 * @param ids - Target heap object IDs.
 * @param callNode - `update(...)` call AST node.
 * @param isSingleAlias - True for strong update.
 * @returns {void}
 */
function applyDictUpdate(facts: TlsFacts, ids: Set<ObjId>, callNode: AstNodeLike, isSingleAlias: boolean): void {
  const incoming = new Map<string, ConfigValue>()
  const resolved = resolveCallArgs(callNode, facts)
  const firstDict = resolved.positional[0]
    ? derefDictValue(evaluateConfigValue(resolved.positional[0], facts, 0), facts, 0)
    : undefined
  if (firstDict) {
    for (const [k, v] of firstDict.entries()) incoming.set(k, v)
  }
  for (const [k, v] of resolved.kwargs.entries()) incoming.set(k, v)
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind !== 'dict') continue
    for (const [k, v] of incoming.entries()) {
      const next = isSingleAlias ? cloneConfigValue(v, 0) : mergeConfigEntry(obj.entries.get(k), v, 0)
      obj.entries.set(k, next)
    }
  }
}

/**
 * Clear or pop a single static key from uniquely aliased dict objects.
 * @param facts - Active facts.
 * @param ids - Target object IDs.
 * @param method - `'clear'` or `'pop'`.
 * @param callNode - Mutating call node.
 * @returns {void}
 */
function applyDictRemove(facts: TlsFacts, ids: Set<ObjId>, method: 'clear' | 'pop', callNode: AstNodeLike): void {
  const keyRes = method === 'pop' ? extractDictKey(callNode.arguments?.[0], facts.strBindings) : undefined
  if (method === 'pop' && keyRes?.kind !== 'static') return
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind !== 'dict') continue
    if (method === 'clear') obj.entries.clear()
    else if (keyRes?.kind === 'static') obj.entries.delete(keyRes.key)
  }
}

/**
 * Apply a dict mutating method call (`update`, `pop`, `clear`).
 * @param facts - Active facts.
 * @param callee - `MemberAccess` callee node.
 * @param callNode - `CallExpression` node.
 * @returns {void}
 */
function applyDictMethodMutation(facts: TlsFacts, callee: AstNodeLike, callNode: AstNodeLike): void {
  if (callee.object?.type !== NODE_IDENT || typeof callee.object.name !== 'string') return
  const method = callee.property?.name
  if (method !== 'update' && method !== 'pop' && method !== 'clear') return
  const ids = facts.varObjIds.get(callee.object.name)
  if (!ids || ids.size === 0) return
  const isSingleAlias = ids.size === 1
  if (method === 'update') {
    applyDictUpdate(facts, ids, callNode, isSingleAlias)
    return
  }
  if (isSingleAlias) applyDictRemove(facts, ids, method, callNode)
}

/**
 * Return true when an assignment sets `ssl._create_default_https_context = ssl._create_unverified_context`.
 * @param target - LHS `MemberAccess` node.
 * @param rhs - RHS AST node.
 * @param facts - Active facts.
 * @returns {boolean} True when globally disabling stdlib HTTPS verification.
 */
function isGlobalHttpsContextDisable(target: AstNodeLike, rhs: AstNodeLike | undefined, facts: TlsFacts): boolean {
  if (target.property?.name !== '_create_default_https_context') return false
  const lhsObj = getDottedAstName(target.object)
  if (!lhsObj || !isSslAlias(lhsObj, facts) || !rhs) return false
  if (rhs.type === NODE_IDENT && typeof rhs.name === 'string') {
    return facts.imports.sslUnverifiedFuncs.has(rhs.name) && !facts.shadowedVars.has(rhs.name)
  }
  if (rhs.type === NODE_MEMBER && rhs.property?.name === '_create_unverified_context') {
    const rhsObj = getDottedAstName(rhs.object)
    return Boolean(rhsObj && isSslAlias(rhsObj, facts))
  }
  return false
}

/**
 * Emit unconsumed unsafe `SslCtxObj` findings if not already reported at a sink call.
 * @param ctx - Active index context.
 * @param id - Context object ID.
 * @param obj - SSL context state.
 * @returns {void}
 */
function flushSslCtx(ctx: IndexContext, id: ObjId, obj: SslCtxObj): void {
  if (isSslCtxVerifyDisabled(obj) && !ctx.reportedVerifyCtxIds.has(id)) {
    ctx.reportedVerifyCtxIds.add(id)
    emitFinding(
      ctx,
      obj.unsafeVerifyNode ?? obj.originNode,
      SINK_SSL_UNVERIFIED,
      CWE_295,
      'SSLContext disables TLS certificate or hostname verification without restoring safe settings (CWE-295).',
      obj.originNode
    )
  }
  if (obj.weakProtocol && !ctx.reportedProtoCtxIds.has(id)) {
    ctx.reportedProtoCtxIds.add(id)
    emitFinding(
      ctx,
      obj.weakProtoNode ?? obj.originNode,
      SINK_SSL_WEAK_PROTO,
      CWE_327,
      `SSLContext sets weak TLS/SSL protocol ${obj.weakProtocol} without upgrading minimum_version (CWE-327).`,
      obj.originNode
    )
  }
}

/**
 * Emit unconsumed `session.verify = False` finding if never used or restored.
 * @param ctx - Active index context.
 * @param id - Session object ID.
 * @param obj - Session state.
 * @returns {void}
 */
function flushSession(ctx: IndexContext, id: ObjId, obj: SessionObj): void {
  if (obj.verifyFalse && !obj.used && !ctx.reportedSessionIds.has(id)) {
    ctx.reportedSessionIds.add(id)
    emitFinding(
      ctx,
      obj.verifyNode,
      SINK_REQUESTS_VERIFY,
      CWE_295,
      'requests.Session disables TLS certificate verification via session.verify=False (CWE-295).'
    )
  }
}

/**
 * Flush unconsumed unsafe `SslCtxObj` and `SessionObj` instances at scope end.
 * @param ctx - Active index context.
 * @param facts - Final facts at scope exit.
 * @returns {void}
 */
function flushUnconsumedUnsafeObjects(ctx: IndexContext, facts: TlsFacts): void {
  if (!ctx.emitEnabled) return
  for (const [id, obj] of facts.objects.entries()) {
    if (obj.kind === 'sslCtx') flushSslCtx(ctx, id, obj)
    else if (obj.kind === 'session') flushSession(ctx, id, obj)
  }
}

/**
 * Build a baseline merged state for a `finally` block from normal, throw, and early-exit states.
 * @param tryFacts - Post-`try` facts.
 * @param tryMayThrow - Optional merged pre-exception facts.
 * @param tryExits - Early-exit snapshots from inside `try`.
 * @param bodyExits - True when `try` always exits.
 * @returns {TlsFacts} Baseline facts for `finally`.
 */
function buildTryFinallyBaseline(
  tryFacts: TlsFacts,
  tryMayThrow: TlsFacts | undefined,
  tryExits: TlsFacts[],
  bodyExits: boolean
): TlsFacts {
  let allPaths: TlsFacts | undefined = bodyExits ? undefined : cloneTlsFacts(tryFacts)
  if (tryMayThrow) allPaths = mergeOptionalFacts(allPaths, tryMayThrow)
  for (const exitState of tryExits) allPaths = mergeOptionalFacts(allPaths, exitState)
  return allPaths ?? cloneTlsFacts(tryFacts)
}

/**
 * Build a `TaintOutputStrategy`-compatible finding object for SARIF 2.1.0 serialization.
 * @param rec - Recorded finding metadata.
 * @returns {Record<string, any>} Finding record ready for `resultManager.newFinding`.
 */
function buildOutputFinding(rec: FindingRecord): Record<string, any> {
  const { node, originNode, sinkRule, cwe, desc, entrypointName, filePath } = rec
  const trace: Array<Record<string, any>> = []
  if (originNode && originNode !== node) {
    trace.push({
      file: originNode.loc?.sourcefile ?? filePath,
      line: originNode.loc?.start?.line ?? 0,
      tag: 'SOURCE: ',
      node: originNode,
    })
  }
  trace.push({
    file: filePath,
    line: node.loc?.start?.line ?? 0,
    tag: 'SINK: ',
    node,
  })
  return {
    type: CHECKER_ID,
    checkerId: CHECKER_ID,
    ruleId: sinkRule,
    issuecause: sinkRule,
    cwe,
    desc,
    severity: 1,
    sourcefile: filePath,
    line: node.loc?.start?.line ?? 0,
    node,
    sinkRule,
    sinkAttribute: [cwe],
    sinkInfo: {
      sinkRule,
      sinkAttribute: [cwe],
    },
    entrypoint: {
      filePath,
      functionName: entrypointName,
      attribute: entrypointName === '<module>' ? 'MODULE' : 'FUNC',
      type: 'python',
    },
    trace,
    matchedSanitizerTags: [],
    callstack: [],
  }
}

/**
 * Check whether a `MemberAccess` assignment target uses subscript syntax (`d[k]` / `d["k"]`).
 * Uses AST location metadata and literal property checks rather than `strBindings` alone.
 * @param left - Left-hand `MemberAccess` node.
 * @param facts - Active facts.
 * @returns {boolean} True when target should be treated as a dict subscript write.
 */
function isDictSubscriptTarget(left: AstNodeLike, facts: TlsFacts): boolean {
  const prop = left.property
  if (!prop) return false
  if (prop.literalType || prop.type === NODE_LITERAL) return true
  if (left.object?.type === NODE_IDENT && typeof left.object.name === 'string') {
    const ids = facts.varObjIds.get(left.object.name)
    if (ids && ids.size > 0) {
      const kinds = new Set(Array.from(ids).map((id) => facts.objects.get(id)?.kind))
      if (kinds.size === 1 && kinds.has('dict')) return true
      if (!kinds.has('dict')) return false
    }
  }
  return prop.loc?.start?.line != null
}

/**
 * Standalone context-aware Python checker for insecure TLS/SSL certificate verification
 * (CWE-295) and weak TLS/SSL protocol versions (CWE-327).
 */
class PythonInsecureTlsChecker extends PythonTaintAbstractChecker {
  static hasValidLoc = hasValidLoc

  private localShadowedModules: Map<string, Set<string>> = new Map()

  private currentCtx: IndexContext = this.createEmptyContext('')

  /**
   * Initialize the standalone Python insecure TLS/SSL checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
    this.desc = 'Improper TLS/SSL Certificate Validation or Weak Protocol Version (CWE-295, CWE-327).'
  }

  /**
   * Create a fresh per-file indexing context.
   * @param filePath - File path being indexed.
   * @returns {IndexContext} Empty context.
   */
  private createEmptyContext(filePath: string): IndexContext {
    return {
      filePath,
      nextObjId: 1,
      shadowedTop: new Set(),
      deferredTopDefs: [],
      emitEnabled: true,
      enclosingFnName: '<module>',
      exitCollectors: [],
      throwCollectors: [],
      reportedVerifyCtxIds: new Set(),
      reportedProtoCtxIds: new Set(),
      reportedSessionIds: new Set(),
      reportedConnectorIds: new Set(),
      reportedSites: new Set(),
      findings: [],
    }
  }

  /**
   * Disable default identifier taint introduction.
   * @returns {void}
   */
  triggerAtIdentifier(): void {
    // Explicit no-op: insecure TLS detection is performed by context-aware AST analysis.
  }

  /**
   * Disable default sink matching before calls.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(): void {
    // Explicit no-op: insecure TLS detection is performed in triggerAtStartOfAnalyze.
  }

  /**
   * Disable default return-value taint introduction.
   * @returns {void}
   */
  triggerAtFunctionCallAfter(): void {
    // Explicit no-op: insecure TLS detection is performed in triggerAtStartOfAnalyze.
  }

  /**
   * Emit deduplicated finding records collected from a single file into `resultManager`.
   * @param records - Records produced for one file.
   * @param emittedGlobalKeys - Cross-file deduplication key set.
   * @returns {void}
   */
  private emitFileRecords(records: FindingRecord[], emittedGlobalKeys: Set<string>): void {
    for (const rec of records) {
      const key = buildSiteKey(rec.node, rec.sinkRule)
      if (emittedGlobalKeys.has(key)) continue
      const finding = buildOutputFinding(rec)
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      emittedGlobalKeys.add(key)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * Analyze every project file in `fileManager` and emit deduplicated SARIF-ready findings.
   * @param analyzer - Python analyzer instance.
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (!fileManager || !analyzer?.symbolTable) return
    this.localShadowedModules = collectLocalShadowedModules(fileManager)
    const emittedGlobalKeys = new Set<string>()
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = (unit?.astNode ?? unit?.ast?.node) as AstNodeLike | undefined
      if (compileUnit?.type !== 'CompileUnit' || !Array.isArray(compileUnit.body)) continue
      this.emitFileRecords(this.analyzeSingleFile(filePath, compileUnit.body), emittedGlobalKeys)
    }
  }

  /**
   * Two-pass analyze a single Python file's `CompileUnit` body.
   * @param filePath - Source file path.
   * @param body - Top-level statement list.
   * @returns {FindingRecord[]} Collected findings for this file.
   */
  private analyzeSingleFile(filePath: string, body: AstNodeLike[]): FindingRecord[] {
    const ctx = this.createEmptyContext(filePath)
    for (const modName of SHADOWABLE_TOP_MODULES) {
      if (isModuleShadowed(modName, filePath, this.localShadowedModules)) ctx.shadowedTop.add(modName)
    }
    this.currentCtx = ctx
    const moduleFacts = createEmptyTlsFacts()
    this.walkStatements(body, moduleFacts, true, 0, new Set())
    for (const def of ctx.deferredTopDefs) this.walkDeferredDef(def, moduleFacts)
    flushUnconsumedUnsafeObjects(ctx, moduleFacts)
    return ctx.findings
  }

  /**
   * Walk a deferred top-level function or class method body against final module facts.
   * @param def - Deferred definition descriptor.
   * @param moduleFacts - Final module-level facts.
   * @returns {void}
   */
  private walkDeferredDef(def: DeferredTopDef, moduleFacts: TlsFacts): void {
    const prevFn = this.currentCtx.enclosingFnName
    if (def.enclosingClass) {
      const clsName = getAstIdName(def.stmt.id) ?? '<class>'
      for (const member of getBlockStatements(def.stmt.body)) {
        if (member?.type !== NODE_FUNC_DEF) continue
        const methodName = getAstIdName(member.id) ?? '<method>'
        this.currentCtx.enclosingFnName = `${clsName}.${methodName}`
        const methodFacts = cloneTlsFacts(moduleFacts)
        preShadowFunctionLocals(member, methodFacts)
        this.walkStatements(getBlockStatements(member.body), methodFacts, false, 0, new Set())
        this.flushLocalUnsafeObjects(methodFacts, moduleFacts)
      }
      this.currentCtx.enclosingFnName = prevFn
      return
    }
    this.currentCtx.enclosingFnName = getAstIdName(def.stmt.id) ?? '<function>'
    const fnFacts = cloneTlsFacts(moduleFacts)
    preShadowFunctionLocals(def.stmt, fnFacts)
    this.walkStatements(getBlockStatements(def.stmt.body), fnFacts, false, 0, new Set())
    this.flushLocalUnsafeObjects(fnFacts, moduleFacts)
    this.currentCtx.enclosingFnName = prevFn
  }

  /**
   * Flush only function-local unsafe objects (deferring module-level ones until file end).
   * @param localFacts - Facts at end of function body.
   * @param moduleFacts - Final module-level facts.
   * @returns {void}
   */
  private flushLocalUnsafeObjects(localFacts: TlsFacts, moduleFacts: TlsFacts): void {
    const ctx = this.currentCtx
    if (!ctx.emitEnabled) return
    for (const [id, obj] of localFacts.objects.entries()) {
      if (moduleFacts.objects.has(id)) continue
      if (obj.kind === 'sslCtx') flushSslCtx(ctx, id, obj)
      else if (obj.kind === 'session') flushSession(ctx, id, obj)
    }
  }

  /**
   * Walk a statement list in program order, halting after any unconditional exit statement.
   * @param stmts - Statement AST list.
   * @param facts - Active facts.
   * @param isModuleTop - True when walking module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkStatements(
    stmts: AstNodeLike[],
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (!stmt) continue
      this.walkSingleStatement(stmt, facts, isModuleTop, depth, visited)
      if (stmtAlwaysExitsWith(stmt, depth, visited, blockAlwaysExits)) break
    }
  }

  /**
   * Dispatch a single statement node.
   * @param stmt - Statement AST node.
   * @param facts - Active facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkSingleStatement(
    stmt: AstNodeLike,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH || visited.has(stmt)) return
    visited.add(stmt)
    if (stmt.type === NODE_FUNC_DEF || stmt.type === NODE_CLASS_DEF) {
      this.walkDefStatement(stmt, facts, isModuleTop, depth, visited)
    } else if (stmt.type === 'Sequence' || stmt.type === 'ScopedStatement') {
      this.walkStatements(getBlockStatements(stmt), facts, isModuleTop, depth + 1, visited)
    } else if (stmt.type === NODE_ASSIGN) {
      this.recordThrowIfNeeded(stmt, facts)
      this.walkAssignment(stmt, facts, visited)
    } else if (stmt.type === NODE_VAR_DECL) {
      this.recordThrowIfNeeded(stmt, facts)
      this.walkVarDecl(stmt, facts, visited)
    } else if (stmt.type === 'IfStatement') {
      this.walkIfStatement(stmt, facts, isModuleTop, depth, visited)
    } else if (stmt.type === 'TryStatement') {
      this.walkTryStatement(stmt, facts, isModuleTop, depth, visited)
    } else {
      this.walkFallbackStatement(stmt, facts, isModuleTop, depth, visited)
    }
    visited.delete(stmt)
  }

  /**
   * Walk an expression, evaluating nested calls first and returning an allocated `ObjId` if applicable.
   * @param expr - Expression AST node.
   * @param facts - Active facts.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ObjId | undefined} Allocated heap object ID if expression creates a tracked object.
   */
  private evalExpr(
    expr: AstNodeLike | undefined,
    facts: TlsFacts,
    depth: number = 0,
    visited: Set<AstNodeLike> = new Set()
  ): ObjId | undefined {
    if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH || visited.has(expr)) return undefined
    visited.add(expr)
    let createdId: ObjId | undefined
    if (expr.type === NODE_CALL) createdId = this.evalCallExpr(expr, facts, depth, visited)
    else this.evalSubExprs(expr, facts, depth, visited)
    visited.delete(expr)
    return createdId
  }

  /**
   * Recursively visit non-call expression children (including `ConditionalExpression`).
   * @param expr - Parent expression node.
   * @param facts - Active facts.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private evalSubExprs(expr: AstNodeLike, facts: TlsFacts, depth: number, visited: Set<AstNodeLike>): void {
    const next = depth + 1
    this.evalExpr(expr.left, facts, next, visited)
    this.evalExpr(expr.right, facts, next, visited)
    this.evalExpr(expr.object, facts, next, visited)
    this.evalExpr(expr.argument, facts, next, visited)
    this.evalExpr(expr.init ?? undefined, facts, next, visited)
    this.evalExpr(expr.test, facts, next, visited)
    if (!Array.isArray(expr.consequent)) this.evalExpr(expr.consequent, facts, next, visited)
    const alt = expr.alternative ?? expr.alternate
    if (!Array.isArray(alt)) this.evalExpr(alt, facts, next, visited)
    for (const el of expr.elements ?? []) this.evalExpr(el, facts, next, visited)
    for (const prop of expr.properties ?? []) {
      this.evalExpr(prop?.value, facts, next, visited)
      this.evalExpr(prop?.argument, facts, next, visited)
    }
  }

  /**
   * Evaluate a `CallExpression`, tracking argument/receiver objects and checking TLS sinks.
   * @param expr - `CallExpression` node.
   * @param facts - Active facts.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ObjId | undefined} Allocated heap object ID if call constructs a tracked object.
   */
  private evalCallExpr(
    expr: AstNodeLike,
    facts: TlsFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ObjId | undefined {
    this.evalExpr(expr.callee, facts, depth + 1, visited)
    const argObjIds = new Map<AstNodeLike, ObjId>()
    for (const arg of expr.arguments ?? []) {
      const argExpr = arg?.type === NODE_VAR_DECL ? (arg.init ?? undefined) : arg
      const id = this.evalExpr(argExpr, facts, depth + 1, visited)
      if (id !== undefined && argExpr) argObjIds.set(argExpr, id)
    }
    const calleeKey = classifyCallee(expr.callee, facts)
    if (calleeKey) return this.handleClassifiedCall(calleeKey, expr, facts, argObjIds)
    return this.handleMethodCall(expr, facts, argObjIds)
  }

  /**
   * Handle a classified library call or constructor.
   * @param calleeKey - Classified callee identifier.
   * @param expr - `CallExpression` AST node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs returned by evaluated argument expressions.
   * @returns {ObjId | undefined} Newly allocated heap object ID if any.
   */
  private handleClassifiedCall(
    calleeKey: string,
    expr: AstNodeLike,
    facts: TlsFacts,
    argObjIds: Map<AstNodeLike, ObjId>
  ): ObjId | undefined {
    const ctx = this.currentCtx
    if (calleeKey === CALLEE_REQUESTS_REQUEST) {
      checkRequestsCall(ctx, facts, expr, [])
      return undefined
    }
    if (calleeKey === CALLEE_REQUESTS_SESSION) {
      return allocObj(ctx, facts, {
        kind: 'session',
        library: 'requests',
        verifyFalse: false,
        unsafeCtxIds: new Set(),
        connectorUnsafe: false,
        used: false,
      })
    }
    if (calleeKey === CALLEE_HTTPX_REQUEST || calleeKey === CALLEE_HTTPX_CLIENT) {
      const label = calleeKey === CALLEE_HTTPX_CLIENT ? 'httpx client constructor' : 'httpx call'
      checkHttpxCall(ctx, facts, expr, label, argObjIds)
      if (calleeKey !== CALLEE_HTTPX_CLIENT) return undefined
      return allocObj(ctx, facts, {
        kind: 'session',
        library: 'httpx',
        verifyFalse: false,
        unsafeCtxIds: new Set(),
        connectorUnsafe: false,
        used: true,
      })
    }
    return this.handleAiohttpUrllibSslCall(calleeKey, expr, facts, argObjIds)
  }

  /**
   * Handle `aiohttp`, `urllib3`, `urllib.request`, and `ssl` calls/constructors.
   * @param calleeKey - Classified callee key.
   * @param expr - `CallExpression` AST node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {ObjId | undefined} Allocated heap object ID if any.
   */
  private handleAiohttpUrllibSslCall(
    calleeKey: string,
    expr: AstNodeLike,
    facts: TlsFacts,
    argObjIds: Map<AstNodeLike, ObjId>
  ): ObjId | undefined {
    const ctx = this.currentCtx
    if (calleeKey === CALLEE_AIOHTTP_CONNECTOR) return this.createAiohttpConnector(expr, facts, argObjIds)
    if (calleeKey === CALLEE_AIOHTTP_SESSION) {
      this.checkInlineConnectorInSession(expr, facts, argObjIds)
      checkAiohttpClientSession(ctx, facts, expr)
      return allocObj(ctx, facts, {
        kind: 'session',
        library: 'aiohttp',
        verifyFalse: false,
        unsafeCtxIds: new Set(),
        connectorUnsafe: false,
        used: true,
      })
    }
    if (calleeKey === CALLEE_URLLIB3_FACTORY || calleeKey === CALLEE_URLLIB3_HTTPS_POOL) {
      checkUrllib3Call(ctx, facts, expr, calleeKey === CALLEE_URLLIB3_HTTPS_POOL)
      return undefined
    }
    if (calleeKey === CALLEE_URLLIB_URLOPEN) {
      const resolved = resolveCallArgs(expr, facts)
      const ctxParam = getCallParam(resolved, 'context', undefined, facts)
      if (!ctxParam.conflict) {
        checkSslCtxArg(
          ctx,
          facts,
          expr,
          ctxParam.value,
          ctxParam.node,
          SINK_URLLIB_CONTEXT,
          'urllib.request.urlopen',
          argObjIds
        )
      }
      return undefined
    }
    return this.handleSslFactoryCall(calleeKey, expr, facts)
  }

  /**
   * Create and check an `aiohttp.TCPConnector` heap object.
   * @param expr - `TCPConnector(...)` call node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {ObjId} Allocated connector ID.
   */
  private createAiohttpConnector(expr: AstNodeLike, facts: TlsFacts, argObjIds: Map<AstNodeLike, ObjId>): ObjId {
    const ctx = this.currentCtx
    const resolved = resolveCallArgs(expr, facts)
    const merged = mergeAiohttpSslParams(resolved, facts)
    const reported = checkAiohttpSslArgs(ctx, facts, expr, CALLEE_AIOHTTP_CONNECTOR, argObjIds)
    const unsafeCtxIds = new Set<ObjId>()
    if (!merged.conflict) {
      for (const { id, obj } of resolveSslContextsFromArg(merged.value, merged.node, facts, argObjIds)) {
        if (isSslCtxVerifyDisabled(obj) || obj.weakProtocol) unsafeCtxIds.add(id)
      }
    }
    return allocObj(ctx, facts, {
      kind: 'connector',
      sslFalse: !merged.conflict && isExplicitFalse(merged.value),
      unsafeCtxIds,
      originNode: expr,
      reported,
    })
  }

  /**
   * Check an inline `aiohttp.TCPConnector(...)` passed directly inside `ClientSession(connector=...)`.
   * @param expr - `ClientSession(...)` call node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {void}
   */
  private checkInlineConnectorInSession(expr: AstNodeLike, facts: TlsFacts, argObjIds: Map<AstNodeLike, ObjId>): void {
    const resolved = resolveCallArgs(expr, facts)
    const connParam = getCallParam(resolved, 'connector', undefined, facts)
    const connId = connParam.node ? argObjIds.get(connParam.node) : undefined
    if (connId === undefined) return
    const connObj = facts.objects.get(connId)
    if (connObj?.kind !== 'connector' || connObj.reported || !connObj.sslFalse) return
    connObj.reported = true
    emitFinding(
      this.currentCtx,
      expr,
      SINK_AIOHTTP_SSL,
      CWE_295,
      'aiohttp.ClientSession uses a TCPConnector with SSL verification disabled (CWE-295).',
      connObj.originNode
    )
  }

  /**
   * Handle `ssl` factory calls and `ssl.wrap_socket`.
   * @param calleeKey - Classified callee key.
   * @param expr - `CallExpression` node.
   * @param facts - Active facts.
   * @returns {ObjId | undefined} Allocated SSL context ID if applicable.
   */
  private handleSslFactoryCall(calleeKey: string, expr: AstNodeLike, facts: TlsFacts): ObjId | undefined {
    const ctx = this.currentCtx
    if (calleeKey === CALLEE_SSL_DEFAULT_CTX) return evalDefaultContextCtor(ctx, facts, expr)
    if (calleeKey === CALLEE_SSL_UNVERIFIED_CTX) return evalUnverifiedContextCtor(ctx, facts, expr)
    if (calleeKey === CALLEE_SSL_CONTEXT) return evalSslContextCtor(ctx, facts, expr)
    if (calleeKey === CALLEE_SSL_WRAP_SOCKET) checkSslWrapSocket(ctx, facts, expr)
    return undefined
  }

  /**
   * Check a chained constructor call such as `requests.Session().delete(url, verify=False)`.
   * HTTPX `Client.get()` does not accept `verify` and is intentionally excluded here.
   * @param ctorNode - Inner constructor `CallExpression` node.
   * @param method - Chained method name.
   * @param expr - Outer call node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {void}
   */
  private checkChainedSessionCall(
    ctorNode: AstNodeLike,
    method: string,
    expr: AstNodeLike,
    facts: TlsFacts,
    argObjIds: Map<AstNodeLike, ObjId>
  ): void {
    const ctorKey = classifyCallee(ctorNode.callee, facts)
    if (ctorKey === CALLEE_REQUESTS_SESSION && REQUESTS_HTTP_METHODS.has(method)) {
      checkRequestsCall(this.currentCtx, facts, expr, [], method === 'request')
    } else if (ctorKey === CALLEE_AIOHTTP_SESSION && AIOHTTP_HTTP_METHODS.has(method)) {
      checkAiohttpSslArgs(this.currentCtx, facts, expr, CALLEE_AIOHTTP_SESSION, argObjIds)
    }
  }

  /**
   * Handle method calls on tracked session/client instances or dicts (`update`, `pop`, `clear`).
   * @param expr - `CallExpression` node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {undefined} Always undefined.
   */
  private handleMethodCall(expr: AstNodeLike, facts: TlsFacts, argObjIds: Map<AstNodeLike, ObjId>): undefined {
    const { callee } = expr
    if (callee?.type !== NODE_MEMBER) return undefined
    const method = callee.property?.name
    if (typeof method !== 'string') return undefined
    if (callee.object?.type === NODE_CALL) {
      this.checkChainedSessionCall(callee.object, method, expr, facts, argObjIds)
      return undefined
    }
    if (callee.object?.type !== NODE_IDENT || typeof callee.object.name !== 'string') return undefined
    const sessions = getSessionsByName(callee.object.name, facts)
    if (sessions.length > 0) {
      this.checkSessionMethodCall(sessions, method, expr, facts, argObjIds)
      return undefined
    }
    applyDictMethodMutation(facts, callee, expr)
    return undefined
  }

  /**
   * Check a method call on one or more tracked session instances (`requests` or `aiohttp`).
   * HTTPX `Client`/`AsyncClient` instance methods do not accept `verify`.
   * @param sessions - Candidate session objects.
   * @param method - Called method name.
   * @param expr - `CallExpression` node.
   * @param facts - Active facts.
   * @param argObjIds - Inline object IDs from evaluated arguments.
   * @returns {void}
   */
  private checkSessionMethodCall(
    sessions: Array<{ id: ObjId; obj: SessionObj }>,
    method: string,
    expr: AstNodeLike,
    facts: TlsFacts,
    argObjIds: Map<AstNodeLike, ObjId>
  ): void {
    const reqSessions = sessions.filter((s) => s.obj.library === CONST_REQUESTS_PKG)
    if (reqSessions.length > 0 && REQUESTS_HTTP_METHODS.has(method)) {
      checkRequestsCall(this.currentCtx, facts, expr, reqSessions, method === 'request')
      return
    }
    if (sessions.some((s) => s.obj.library === CONST_AIOHTTP_PKG) && AIOHTTP_HTTP_METHODS.has(method)) {
      checkAiohttpSslArgs(this.currentCtx, facts, expr, CALLEE_AIOHTTP_SESSION, argObjIds)
    }
  }

  /**
   * Process an `AssignmentExpression` statement.
   * @param stmt - Assignment AST node.
   * @param facts - Active facts.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkAssignment(stmt: AstNodeLike, facts: TlsFacts, visited: Set<AstNodeLike>): void {
    const createdId = this.evalExpr(stmt.right, facts, 0, visited)
    if (stmt.left?.type === NODE_IDENT && typeof stmt.left.name === 'string') {
      this.applyVarBinding(facts, stmt.left.name, stmt.right, createdId)
    } else if (stmt.left?.type === NODE_MEMBER) {
      if (isGlobalHttpsContextDisable(stmt.left, stmt.right, facts)) {
        emitFinding(
          this.currentCtx,
          stmt,
          SINK_SSL_UNVERIFIED,
          CWE_295,
          'Global HTTPS SSL verification disabled via ssl._create_default_https_context = ssl._create_unverified_context (CWE-295).'
        )
        return
      }
      if (isDictSubscriptTarget(stmt.left, facts)) {
        applyDictSubscriptMutation(facts, stmt.left, stmt.right)
      } else {
        applyMemberMutation(this.currentCtx, facts, stmt.left, stmt.right)
      }
    }
  }

  /**
   * Process a `VariableDeclaration` statement (import, `global`, or binding).
   * @param stmt - Variable declaration AST node.
   * @param facts - Active facts.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkVarDecl(stmt: AstNodeLike, facts: TlsFacts, visited: Set<AstNodeLike>): void {
    const varName = getAstIdName(stmt.id)
    if (!varName) return
    if (stmt.init === null) {
      facts.fnGlobals.add(varName)
      return
    }
    if (stmt.init?.type === NODE_IMPORT) {
      applyImportBinding(facts, varName, stmt.init, this.currentCtx.shadowedTop)
      return
    }
    const createdId = this.evalExpr(stmt.init, facts, 0, visited)
    this.applyVarBinding(facts, varName, stmt.init ?? undefined, createdId)
  }

  /**
   * Evaluate RHS against pre-assignment facts, then detach old LHS binding and attach new value.
   * @param facts - Active facts updated in place.
   * @param name - Variable name on LHS.
   * @param rhs - RHS AST node.
   * @param createdId - Inline heap object ID returned when RHS constructed an object.
   * @returns {void}
   */
  private applyVarBinding(
    facts: TlsFacts,
    name: string,
    rhs: AstNodeLike | undefined,
    createdId: ObjId | undefined
  ): void {
    let evaluated: ConfigValue = { kind: 'unknown' }
    if (createdId === undefined && rhs) evaluated = evaluateConfigValue(rhs, facts, 0)
    invalidateVarFacts(facts, name)
    facts.shadowedVars.add(name)
    facts.definiteBound.add(name)
    if (createdId !== undefined) facts.varObjIds.set(name, new Set([createdId]))
    else if (evaluated.kind === 'none') facts.noneBindings.add(name)
    else if (evaluated.kind === 'bool') facts.boolBindings.set(name, evaluated.value)
    else if (evaluated.kind === 'str') facts.strBindings.set(name, evaluated.value)
    else if (evaluated.kind === 'sslConst') facts.sslConstBindings.set(name, evaluated.name)
    else if (evaluated.kind === 'ref') facts.varObjIds.set(name, new Set(evaluated.ids))
    else if (evaluated.kind === 'dict') {
      const id = allocObj(this.currentCtx, facts, { kind: 'dict', entries: evaluated.entries })
      facts.varObjIds.set(name, new Set([id]))
    }
  }

  /**
   * Walk an `IfStatement` with dominating early-exit handling and conservative merges.
   * @param stmt - `IfStatement` AST node.
   * @param facts - Active facts updated in place.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkIfStatement(
    stmt: AstNodeLike,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    this.evalExpr(stmt.test, facts, 0, visited)
    if (!isNonThrowingExpr(stmt.test, facts)) this.recordThrowState(facts)
    const thenFacts = cloneTlsFacts(facts)
    this.walkStatements(getBlockStatements(stmt.consequent), thenFacts, isModuleTop, depth + 1, visited)
    const altBlock = stmt.alternative ?? stmt.alternate
    const elseFacts = cloneTlsFacts(facts)
    if (altBlock) {
      this.walkStatements(getBlockStatements(altBlock), elseFacts, isModuleTop, depth + 1, visited)
    }
    const thenExits = blockAlwaysExits(stmt.consequent)
    const elseExits = Boolean(altBlock && blockAlwaysExits(altBlock))
    let next = mergeTlsFacts(thenFacts, elseFacts)
    if (thenExits && !elseExits) next = elseFacts
    else if (elseExits && !thenExits) next = thenFacts
    assignTlsFacts(facts, next)
  }

  /**
   * Record a pre-exception state on the active `try` collector if any.
   * @param facts - Active facts before potentially throwing statement.
   * @returns {void}
   */
  private recordThrowState(facts: TlsFacts): void {
    const collectors = this.currentCtx.throwCollectors
    if (collectors.length > 0) collectors[collectors.length - 1].push(cloneTlsFacts(facts))
  }

  /**
   * Record a pre-exception snapshot when `stmt` may raise inside a `try` block.
   * @param stmt - Statement AST node.
   * @param facts - Active facts.
   * @returns {void}
   */
  private recordThrowIfNeeded(stmt: AstNodeLike, facts: TlsFacts): void {
    if (this.currentCtx.throwCollectors.length > 0 && stmtMayThrow(stmt, facts)) {
      this.recordThrowState(facts)
    }
  }

  /**
   * Propagate uncaught exceptions from an inner `try` (after applying any inner `finally` without
   * emitting duplicate findings) into the enclosing `try`'s throw collector.
   * @param uncaught - Merged uncaught exception state from inner `try` or `except` handlers.
   * @param finalizer - Optional inner `finally` block.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private propagateUncaughtToOuterTry(
    uncaught: TlsFacts | undefined,
    finalizer: AstNodeLike | AstNodeLike[] | undefined,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (!uncaught || this.currentCtx.throwCollectors.length === 0) return
    if (finalizer && blockAlwaysExits(finalizer)) return
    const propagated = cloneTlsFacts(uncaught)
    if (finalizer) {
      const prevEmit = this.currentCtx.emitEnabled
      this.currentCtx.emitEnabled = false
      this.walkStatements(getBlockStatements(finalizer), propagated, isModuleTop, depth + 1, visited)
      this.currentCtx.emitEnabled = prevEmit
    }
    this.recordThrowState(propagated)
  }

  /**
   * Forward early-exit snapshots (`return`/`raise`) from an inner `try` or `except` through an
   * optional inner `finalizer` into the enclosing `try`'s exit collector.
   * @param innerExits - Collected exit snapshots from inner `try` and `except` blocks.
   * @param finalizer - Optional inner `finally` block.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private propagateExitsToOuterTry(
    innerExits: TlsFacts[],
    finalizer: AstNodeLike | AstNodeLike[] | undefined,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const collectors = this.currentCtx.exitCollectors
    if (collectors.length === 0 || innerExits.length === 0) return
    if (finalizer && blockAlwaysExits(finalizer)) return
    const target = collectors[collectors.length - 1]
    for (const exitState of innerExits) {
      const propagated = cloneTlsFacts(exitState)
      if (finalizer) {
        const prevEmit = this.currentCtx.emitEnabled
        this.currentCtx.emitEnabled = false
        this.walkStatements(getBlockStatements(finalizer), propagated, isModuleTop, depth + 1, visited)
        this.currentCtx.emitEnabled = prevEmit
      }
      target.push(propagated)
    }
  }

  /**
   * Walk all `except` handlers against `tryMayThrow`, collecting uncaught throws and continuing states.
   * Typed handlers (or unnamed types where `uast4py` omits type metadata) do not suppress `tryMayThrow`.
   * @param handlers - `except` handler AST list.
   * @param tryMayThrow - Merged pre-exception state from `try` body.
   * @param allPaths - Combined paths accumulator updated across handlers.
   * @param continuing - Output list of non-exiting handler continuation states.
   * @param collectedExits - Output list of early-exit states from handlers.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {{ allPaths: TlsFacts; uncaught: TlsFacts | undefined }} Updated paths and uncaught throws.
   */
  private walkTryHandlers(
    handlers: CatchHandlerLike[],
    tryMayThrow: TlsFacts | undefined,
    allPaths: TlsFacts,
    continuing: TlsFacts[],
    collectedExits: TlsFacts[],
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): { allPaths: TlsFacts; uncaught: TlsFacts | undefined } {
    let mergedPaths = allPaths
    const hasCatchAll = handlers.some((h) => isCatchAllHandler(h))
    let uncaught: TlsFacts | undefined = hasCatchAll ? undefined : tryMayThrow
    if (!tryMayThrow) return { allPaths: mergedPaths, uncaught }
    for (const handler of handlers) {
      const hFacts = cloneTlsFacts(tryMayThrow)
      const hThrows: TlsFacts[] = []
      const hExits: TlsFacts[] = []
      this.currentCtx.exitCollectors.push(hExits)
      this.currentCtx.throwCollectors.push(hThrows)
      this.walkStatements(getBlockStatements(handler.body), hFacts, isModuleTop, depth + 1, visited)
      this.currentCtx.throwCollectors.pop()
      this.currentCtx.exitCollectors.pop()
      for (const snap of hThrows) {
        uncaught = mergeOptionalFacts(uncaught, snap)
        mergedPaths = mergeTlsFacts(mergedPaths, snap)
      }
      for (const exitState of hExits) mergedPaths = mergeTlsFacts(mergedPaths, exitState)
      collectedExits.push(...hExits)
      mergedPaths = mergeTlsFacts(mergedPaths, hFacts)
      if (!blockAlwaysExits(handler.body)) continuing.push(hFacts)
    }
    return { allPaths: mergedPaths, uncaught }
  }

  /**
   * Walk a `TryStatement`, only entering `except` handlers when the `try` body may raise an exception,
   * and propagating uncaught exceptions and early exits through any `finally` block to enclosing `try` blocks.
   * @param stmt - `TryStatement` AST node.
   * @param facts - Active facts updated in place.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkTryStatement(
    stmt: AstNodeLike,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const tryFacts = cloneTlsFacts(facts)
    const tryExits: TlsFacts[] = []
    const tryThrows: TlsFacts[] = []
    this.currentCtx.exitCollectors.push(tryExits)
    this.currentCtx.throwCollectors.push(tryThrows)
    this.walkStatements(getBlockStatements(stmt.body), tryFacts, isModuleTop, depth + 1, visited)
    this.currentCtx.throwCollectors.pop()
    this.currentCtx.exitCollectors.pop()
    let tryMayThrow: TlsFacts | undefined
    for (const snap of tryThrows) tryMayThrow = mergeOptionalFacts(tryMayThrow, snap)
    const bodyExits = blockAlwaysExits(stmt.body)
    const continuing: TlsFacts[] = bodyExits ? [] : [tryFacts]
    const baseline = buildTryFinallyBaseline(tryFacts, tryMayThrow, tryExits, bodyExits)
    const allInnerExits: TlsFacts[] = [...tryExits]
    const { allPaths, uncaught } = this.walkTryHandlers(
      stmt.handlers ?? [],
      tryMayThrow,
      baseline,
      continuing,
      allInnerExits,
      isModuleTop,
      depth,
      visited
    )
    this.propagateUncaughtToOuterTry(uncaught, stmt.finalizer, isModuleTop, depth, visited)
    this.propagateExitsToOuterTry(allInnerExits, stmt.finalizer, isModuleTop, depth, visited)
    let postNormal: TlsFacts | undefined
    for (const cont of continuing) postNormal = mergeOptionalFacts(postNormal, cont)
    if (stmt.finalizer) {
      this.walkTryFinally(stmt.finalizer, allPaths, postNormal, facts, isModuleTop, depth, visited)
    } else {
      assignTlsFacts(facts, postNormal ?? allPaths)
    }
  }

  /**
   * Walk a `finally` block over combined paths for emission and isolated normal path for continuation.
   * @param finNode - Finalizer block.
   * @param allPaths - Combined normal/except/exit facts.
   * @param postNormal - Normal continuation facts or undefined.
   * @param facts - Destination facts updated in place.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkTryFinally(
    finNode: AstNodeLike | AstNodeLike[],
    allPaths: TlsFacts,
    postNormal: TlsFacts | undefined,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const finStmts = getBlockStatements(finNode)
    const finFacts = cloneTlsFacts(allPaths)
    this.walkStatements(finStmts, finFacts, isModuleTop, depth + 1, visited)
    if (!postNormal) {
      assignTlsFacts(facts, finFacts)
      return
    }
    const prevEmit = this.currentCtx.emitEnabled
    this.currentCtx.emitEnabled = false
    this.walkStatements(finStmts, postNormal, isModuleTop, depth + 1, visited)
    this.currentCtx.emitEnabled = prevEmit
    assignTlsFacts(facts, postNormal)
  }

  /**
   * Handle a `FunctionDefinition` or `ClassDefinition` with isolated collector stacks.
   * @param stmt - Definition AST node.
   * @param facts - Enclosing facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkDefStatement(
    stmt: AstNodeLike,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const defName = getAstIdName(stmt.id)
    if (defName) {
      invalidateVarFacts(facts, defName)
      facts.shadowedVars.add(defName)
      facts.definiteBound.add(defName)
    }
    if (isModuleTop) {
      this.currentCtx.deferredTopDefs.push({ stmt, enclosingClass: stmt.type === NODE_CLASS_DEF })
      return
    }
    const prevExits = this.currentCtx.exitCollectors
    const prevThrows = this.currentCtx.throwCollectors
    const prevFn = this.currentCtx.enclosingFnName
    this.currentCtx.exitCollectors = []
    this.currentCtx.throwCollectors = []
    try {
      this.walkNestedDefBody(stmt, facts, depth, visited)
    } finally {
      this.currentCtx.exitCollectors = prevExits
      this.currentCtx.throwCollectors = prevThrows
      this.currentCtx.enclosingFnName = prevFn
    }
  }

  /**
   * Walk the body of a nested class or function definition.
   * @param stmt - Definition AST node.
   * @param facts - Enclosing facts.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkNestedDefBody(stmt: AstNodeLike, facts: TlsFacts, depth: number, visited: Set<AstNodeLike>): void {
    if (stmt.type === NODE_CLASS_DEF) {
      const clsFacts = cloneTlsFacts(facts)
      for (const member of getBlockStatements(stmt.body)) {
        if (member?.type === NODE_FUNC_DEF) this.walkDefStatement(member, facts, false, depth + 1, visited)
        else if (member) this.walkSingleStatement(member, clsFacts, false, depth + 1, visited)
      }
      return
    }
    this.currentCtx.enclosingFnName = getAstIdName(stmt.id) ?? '<function>'
    const nested = cloneTlsFacts(facts)
    preShadowFunctionLocals(stmt, nested)
    this.walkStatements(getBlockStatements(stmt.body), nested, false, depth + 1, visited)
    this.flushLocalUnsafeObjects(nested, facts)
  }

  /**
   * Handle expression, return, throw, and loop statements.
   * @param stmt - Statement AST node.
   * @param facts - Active facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkFallbackStatement(
    stmt: AstNodeLike,
    facts: TlsFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (stmt.type === 'ExpressionStatement') {
      this.recordThrowIfNeeded(stmt, facts)
      this.evalExpr(stmt.expression, facts, 0, visited)
    } else if (stmt.type === NODE_RETURN || stmt.type === NODE_THROW) {
      const isThrow = stmt.type === NODE_THROW
      if (isThrow || !isNonThrowingExpr(stmt.argument, facts)) this.recordThrowState(facts)
      this.evalExpr(stmt.argument, facts, 0, visited)
      if (isThrow) this.recordThrowState(facts)
      const collectors = this.currentCtx.exitCollectors
      if (collectors.length > 0) collectors[collectors.length - 1].push(cloneTlsFacts(facts))
    } else if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
      const header = stmt.right ?? stmt.test
      if (!isNonThrowingExpr(header, facts)) this.recordThrowState(facts)
      this.evalExpr(header, facts, 0, visited)
      const loopFacts = cloneTlsFacts(facts)
      this.walkStatements(getBlockStatements(stmt.body), loopFacts, isModuleTop, depth + 1, visited)
      assignTlsFacts(facts, mergeTlsFacts(facts, loopFacts))
    }
  }
}

module.exports = PythonInsecureTlsChecker

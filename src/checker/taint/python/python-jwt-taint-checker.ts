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

const CHECKER_ID = 'taint_flow_python_jwt'
const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const CWE_347 = 'CWE-347'
const MAX_AST_DEPTH = 32

const SINK_PYJWT_VERIFY_DISABLED = 'python.jwt.pyjwt.verify_disabled'
const SINK_PYJWT_ALG_NONE = 'python.jwt.pyjwt.alg_none'
const SINK_JOSE_UNVERIFIED_CLAIMS = 'python.jwt.jose.unverified_claims'
const SINK_JOSE_VERIFY_DISABLED = 'python.jwt.jose.verify_disabled'
const SINK_JOSE_ALG_NONE = 'python.jwt.jose.alg_none'
const SINK_AUTHLIB_ALG_NONE = 'python.jwt.authlib.alg_none'

const SHADOWABLE_TOP_MODULES = new Set(['jwt', 'jose', 'authlib'])

const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_IDENT = 'Identifier'
const NODE_CALL = 'CallExpression'
const NODE_MEMBER = 'MemberAccess'
const NODE_BIN = 'BinaryExpression'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IMPORT = 'ImportExpression'
const NODE_SPREAD = 'SpreadElement'
const NODE_DEREF = 'DereferenceExpression'
const NODE_OBJ = 'ObjectExpression'
const NODE_TUPLE = 'TupleExpression'
const NODE_LITERAL = 'Literal'
const NODE_FUNC_DEF = 'FunctionDefinition'
const NODE_CLASS_DEF = 'ClassDefinition'

const LIB_PYJWT = 'pyjwt' as const
const LIB_JOSE = 'jose' as const
const LIB_AUTHLIB = 'authlib' as const

const ALG_ADD_METHODS = new Set(['append', 'add'])
const ALG_EXTEND_METHODS = new Set(['extend'])
const ALG_INSERT_METHODS = new Set(['insert'])
const ALG_CLEAR_METHODS = new Set(['clear'])

const PYJWT_DECODE_TOKEN_KW = ['jwt']
const JOSE_DECODE_TOKEN_KW = ['token']
const AUTHLIB_DECODE_TOKEN_KW = ['s']

const KEY_VERIFY_SIG = 'verify_signature'

type JwtLibrary = typeof LIB_PYJWT | typeof LIB_JOSE | typeof LIB_AUTHLIB
type ConfigObjectId = number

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
  operator?: string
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
  handlers?: Array<{ body?: AstNodeLike | AstNodeLike[] }>
  finalizer?: AstNodeLike | AstNodeLike[]
  expression?: AstNodeLike
  from?: { value?: string } | null
  imported?: { name?: string; value?: string } | null
  local?: { name?: string } | null
  loc?: AstLocLike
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

interface TaintMatchResult {
  nd: SymbolicValueLike
  matchedSanitizerTags: unknown[]
}

interface ImportState {
  pyjwtAliases: Set<string>
  pyjwtDecodeFuncs: Set<string>
  joseJwtAliases: Set<string>
  joseRootAliases: Set<string>
  joseDecodeFuncs: Set<string>
  joseUnverifiedClaimsFuncs: Set<string>
  authlibJoseAliases: Set<string>
  authlibRootAliases: Set<string>
  authlibJwtAliases: Set<string>
  authlibJsonWebTokenCtors: Set<string>
}

type ConfigValue =
  | { kind: 'bool'; value: boolean }
  | { kind: 'str'; value: string }
  | { kind: 'ref'; ids: ConfigObjectId[] }
  | { kind: 'algs'; hasNone: boolean }
  | { kind: 'dict'; entries: Map<string, ConfigValue> }
  | { kind: 'unknown' }

interface DictConfigObj {
  kind: 'dict'
  entries: Map<string, ConfigValue>
}

interface SeqConfigObj {
  kind: 'seq'
  hasNone: boolean
  elements: ConfigValue[]
  elementsKnown: boolean
}

type MutableConfigObj = DictConfigObj | SeqConfigObj

interface AuthlibInstanceState {
  hasNoneAlg: boolean
}

interface JwtFacts {
  imports: ImportState
  shadowedVars: Set<string>
  boolBindings: Map<string, boolean>
  strBindings: Map<string, string>
  varObjIds: Map<string, Set<ConfigObjectId>>
  objects: Map<ConfigObjectId, MutableConfigObj>
  authlibInstances: Map<string, AuthlibInstanceState>
  fnGlobals: Set<string>
}

interface CallSiteSnapshot {
  imports: ImportState
  shadowedVars: Set<string>
  boolBindings: Map<string, boolean>
  strBindings: Map<string, string>
  varObjIds: Map<string, Set<ConfigObjectId>>
  objects: Map<ConfigObjectId, MutableConfigObj>
  authlibInstances: Map<string, AuthlibInstanceState>
}

interface DeferredTopDef {
  stmt: AstNodeLike
  enclosingClass: boolean
}

interface IndexContext {
  nextObjId: number
  shadowedTop: Set<string>
  deferredTopDefs: DeferredTopDef[]
  snapshotEnabled: boolean
  exitCollectors: JwtFacts[][]
  throwCollectors: JwtFacts[][]
}

interface SinkCheckHit {
  sinkRule: string
  description: string
}

interface ResolvedDecodeSink {
  library: JwtLibrary
  kind: 'decode' | 'unverified_claims' | 'authlib_decode'
  apiName: string
  tokenKwNames: string[]
  inlineAuthlibHasNone?: boolean
}

interface ResolvedDecodeConfig {
  verifySignature: boolean | undefined
  verifyLegacy: boolean | undefined
  algHasNone: boolean
  hasDuplicateKw: boolean
  seenPosSlots: Set<number>
  seenExplicitKw: Set<string>
  seenSpreadKw: Set<string>
}

interface LogicalSlotState {
  cfg: ResolvedDecodeConfig
  tokenResolved: boolean
  tokenStaticLiteral: boolean
  tokenCandidates: SymbolicValueLike[]
  symByAstIndex: Map<number, CallArgLike[]>
  kwNames: string[]
  snapshot: CallSiteSnapshot
}

interface LogicalSlotResult {
  cfg: ResolvedDecodeConfig
  tokenStaticLiteral: boolean
  tokenCandidates: SymbolicValueLike[]
  hasConflict: boolean
}

type DictKeyResult = { kind: 'static'; key: string } | { kind: 'dynamic' }

/**
 * Create an empty statement-ordered JWT import state.
 * @returns {ImportState} Empty import bindings.
 */
function createEmptyImportState(): ImportState {
  return {
    pyjwtAliases: new Set(),
    pyjwtDecodeFuncs: new Set(),
    joseJwtAliases: new Set(),
    joseRootAliases: new Set(),
    joseDecodeFuncs: new Set(),
    joseUnverifiedClaimsFuncs: new Set(),
    authlibJoseAliases: new Set(),
    authlibRootAliases: new Set(),
    authlibJwtAliases: new Set(),
    authlibJsonWebTokenCtors: new Set(),
  }
}

/**
 * Clone an `ImportState` container so nested scopes and snapshots stay isolated.
 * @param src - Source import state.
 * @returns {ImportState} Cloned import state.
 */
function cloneImportState(src: ImportState): ImportState {
  return {
    pyjwtAliases: new Set(src.pyjwtAliases),
    pyjwtDecodeFuncs: new Set(src.pyjwtDecodeFuncs),
    joseJwtAliases: new Set(src.joseJwtAliases),
    joseRootAliases: new Set(src.joseRootAliases),
    joseDecodeFuncs: new Set(src.joseDecodeFuncs),
    joseUnverifiedClaimsFuncs: new Set(src.joseUnverifiedClaimsFuncs),
    authlibJoseAliases: new Set(src.authlibJoseAliases),
    authlibRootAliases: new Set(src.authlibRootAliases),
    authlibJwtAliases: new Set(src.authlibJwtAliases),
    authlibJsonWebTokenCtors: new Set(src.authlibJsonWebTokenCtors),
  }
}

/**
 * Return the union of two string sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Union set.
 */
function unionSets(a: Set<string>, b: Set<string>): Set<string> {
  return new Set<string>([...a, ...b])
}

/**
 * Merge import states across branches: keep bindings recognized on both branches and
 * allow union when a binding stays strictly non-shadowed on both branches.
 * @param a - First branch import state.
 * @param b - Second branch import state.
 * @param shadowedUnion - Names shadowed to non-JWT values on either branch.
 * @returns {ImportState} Merged import state.
 */
function mergeImportStates(a: ImportState, b: ImportState, shadowedUnion: Set<string>): ImportState {
  const mergeKey = (sa: Set<string>, sb: Set<string>): Set<string> => {
    const out = new Set<string>()
    for (const name of unionSets(sa, sb)) {
      if (shadowedUnion.has(name)) continue
      if (sa.has(name) && sb.has(name)) out.add(name)
    }
    return out
  }
  return {
    pyjwtAliases: mergeKey(a.pyjwtAliases, b.pyjwtAliases),
    pyjwtDecodeFuncs: mergeKey(a.pyjwtDecodeFuncs, b.pyjwtDecodeFuncs),
    joseJwtAliases: mergeKey(a.joseJwtAliases, b.joseJwtAliases),
    joseRootAliases: mergeKey(a.joseRootAliases, b.joseRootAliases),
    joseDecodeFuncs: mergeKey(a.joseDecodeFuncs, b.joseDecodeFuncs),
    joseUnverifiedClaimsFuncs: mergeKey(a.joseUnverifiedClaimsFuncs, b.joseUnverifiedClaimsFuncs),
    authlibJoseAliases: mergeKey(a.authlibJoseAliases, b.authlibJoseAliases),
    authlibRootAliases: mergeKey(a.authlibRootAliases, b.authlibRootAliases),
    authlibJwtAliases: mergeKey(a.authlibJwtAliases, b.authlibJwtAliases),
    authlibJsonWebTokenCtors: mergeKey(a.authlibJsonWebTokenCtors, b.authlibJsonWebTokenCtors),
  }
}

/**
 * Revoke every JWT import binding associated with `localName`.
 * @param state - Import state updated in place.
 * @param localName - Local identifier name being overwritten.
 * @returns {void}
 */
function revokeImportBinding(state: ImportState, localName: string): void {
  state.pyjwtAliases.delete(localName)
  state.pyjwtDecodeFuncs.delete(localName)
  state.joseJwtAliases.delete(localName)
  state.joseRootAliases.delete(localName)
  state.joseDecodeFuncs.delete(localName)
  state.joseUnverifiedClaimsFuncs.delete(localName)
  state.authlibJoseAliases.delete(localName)
  state.authlibRootAliases.delete(localName)
  state.authlibJwtAliases.delete(localName)
  state.authlibJsonWebTokenCtors.delete(localName)
}

/**
 * Deep-clone a single `ConfigValue` with depth guard.
 * @param val - Config value to clone.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Cloned value.
 */
function cloneConfigValue(val: ConfigValue, depth: number = 0): ConfigValue {
  if (depth > MAX_AST_DEPTH) return { kind: 'unknown' }
  if (val.kind === 'dict') {
    const entries = new Map<string, ConfigValue>()
    for (const [k, v] of val.entries.entries()) entries.set(k, cloneConfigValue(v, depth + 1))
    return { kind: 'dict', entries }
  }
  if (val.kind === 'ref') return { kind: 'ref', ids: [...val.ids] }
  if (val.kind === 'algs') return { kind: 'algs', hasNone: val.hasNone }
  if (val.kind === 'str') return { kind: 'str', value: val.value }
  if (val.kind === 'bool') return { kind: 'bool', value: val.value }
  return { kind: 'unknown' }
}

/**
 * Deep-clone a dict entry map with depth guard.
 * @param src - Source dict map.
 * @param depth - Current recursion depth.
 * @returns {Map<string, ConfigValue>} Cloned dict map.
 */
function cloneConfigMap(src: Map<string, ConfigValue>, depth: number = 0): Map<string, ConfigValue> {
  const out = new Map<string, ConfigValue>()
  if (depth > MAX_AST_DEPTH) return out
  for (const [k, v] of src.entries()) out.set(k, cloneConfigValue(v, depth + 1))
  return out
}

/**
 * Deep-clone a single mutable config object from the heap.
 * @param obj - Source heap object.
 * @returns {MutableConfigObj} Deep-cloned object.
 */
function cloneMutableObj(obj: MutableConfigObj): MutableConfigObj {
  if (obj.kind === 'dict') return { kind: 'dict', entries: cloneConfigMap(obj.entries, 0) }
  return {
    kind: 'seq',
    hasNone: obj.hasNone,
    elements: obj.elements.map((e) => cloneConfigValue(e, 1)),
    elementsKnown: obj.elementsKnown,
  }
}

/**
 * Clone the heap of mutable config objects.
 * @param src - Source heap map.
 * @returns {Map<ConfigObjectId, MutableConfigObj>} Cloned heap map.
 */
function cloneObjects(src: Map<ConfigObjectId, MutableConfigObj>): Map<ConfigObjectId, MutableConfigObj> {
  const out = new Map<ConfigObjectId, MutableConfigObj>()
  for (const [id, obj] of src.entries()) out.set(id, cloneMutableObj(obj))
  return out
}

/**
 * Clone a variable-to-object-ID alias map.
 * @param src - Source alias map.
 * @returns {Map<string, Set<ConfigObjectId>>} Cloned alias map.
 */
function cloneVarObjIds(src: Map<string, Set<ConfigObjectId>>): Map<string, Set<ConfigObjectId>> {
  const out = new Map<string, Set<ConfigObjectId>>()
  for (const [name, ids] of src.entries()) out.set(name, new Set(ids))
  return out
}

/**
 * Clone an Authlib instance state map.
 * @param src - Source instance map.
 * @returns {Map<string, AuthlibInstanceState>} Cloned map.
 */
function cloneAuthlibInstances(src: Map<string, AuthlibInstanceState>): Map<string, AuthlibInstanceState> {
  const out = new Map<string, AuthlibInstanceState>()
  for (const [k, v] of src.entries()) out.set(k, { ...v })
  return out
}

/**
 * Create an empty `JwtFacts` state container.
 * @returns {JwtFacts} Empty facts container.
 */
function createEmptyJwtFacts(): JwtFacts {
  return {
    imports: createEmptyImportState(),
    shadowedVars: new Set(),
    boolBindings: new Map(),
    strBindings: new Map(),
    varObjIds: new Map(),
    objects: new Map(),
    authlibInstances: new Map(),
    fnGlobals: new Set(),
  }
}

/**
 * Clone a `JwtFacts` state container for branch isolation.
 * @param facts - Source facts.
 * @returns {JwtFacts} Isolated clone.
 */
function cloneJwtFacts(facts: JwtFacts): JwtFacts {
  return {
    imports: cloneImportState(facts.imports),
    shadowedVars: new Set(facts.shadowedVars),
    boolBindings: new Map(facts.boolBindings),
    strBindings: new Map(facts.strBindings),
    varObjIds: cloneVarObjIds(facts.varObjIds),
    objects: cloneObjects(facts.objects),
    authlibInstances: cloneAuthlibInstances(facts.authlibInstances),
    fnGlobals: new Set(facts.fnGlobals),
  }
}

/**
 * Capture a deeply frozen immutable call-site snapshot of JWT import and config facts.
 * @param facts - Active facts at the call site.
 * @returns {CallSiteSnapshot} Immutable snapshot.
 */
function snapshotJwtFacts(facts: JwtFacts): CallSiteSnapshot {
  return {
    imports: cloneImportState(facts.imports),
    shadowedVars: new Set(facts.shadowedVars),
    boolBindings: new Map(facts.boolBindings),
    strBindings: new Map(facts.strBindings),
    varObjIds: cloneVarObjIds(facts.varObjIds),
    objects: cloneObjects(facts.objects),
    authlibInstances: cloneAuthlibInstances(facts.authlibInstances),
  }
}

/**
 * Merge two non-identical `ConfigValue` entries conservatively (insecure value wins).
 * @param a - First branch value.
 * @param b - Second branch value.
 * @returns {ConfigValue} Conservative merge result.
 */
function mergeMismatchedConfigValues(a: ConfigValue, b: ConfigValue): ConfigValue {
  if ((a.kind === 'bool' && !a.value) || (b.kind === 'bool' && !b.value)) {
    return { kind: 'bool', value: false }
  }
  if ((a.kind === 'algs' && a.hasNone) || (b.kind === 'algs' && b.hasNone)) {
    return { kind: 'algs', hasNone: true }
  }
  if (a.kind === 'ref' && b.kind === 'ref') {
    return { kind: 'ref', ids: Array.from(new Set([...a.ids, ...b.ids])) }
  }
  return { kind: 'unknown' }
}

/**
 * Merge two non-dict `ConfigValue` entries of identical kind.
 * @param va - First branch value.
 * @param vb - Second branch value.
 * @returns {ConfigValue | undefined} Merged value or undefined when kinds differ or are dicts.
 */
function mergeSameScalarConfig(va: ConfigValue, vb: ConfigValue): ConfigValue | undefined {
  if (va.kind === 'bool' && vb.kind === 'bool') return { kind: 'bool', value: va.value && vb.value }
  if (va.kind === 'str' && vb.kind === 'str') {
    return va.value === vb.value ? { kind: 'str', value: va.value } : { kind: 'unknown' }
  }
  if (va.kind === 'algs' && vb.kind === 'algs') return { kind: 'algs', hasNone: va.hasNone || vb.hasNone }
  if (va.kind === 'ref' && vb.kind === 'ref') {
    return { kind: 'ref', ids: Array.from(new Set([...va.ids, ...vb.ids])) }
  }
  return undefined
}

/**
 * Merge two `ConfigValue` entries with depth guard.
 * @param va - First branch value.
 * @param vb - Second branch value.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Merged value.
 */
function mergeConfigEntry(va: ConfigValue | undefined, vb: ConfigValue | undefined, depth: number): ConfigValue {
  if (depth > MAX_AST_DEPTH || (!va && !vb)) return { kind: 'unknown' }
  if (!va || !vb) return cloneConfigValue((va ?? vb) as ConfigValue, depth + 1)
  const scalar = mergeSameScalarConfig(va, vb)
  if (scalar) return scalar
  if (va.kind === 'dict' && vb.kind === 'dict') {
    const entries = new Map<string, ConfigValue>()
    for (const key of new Set<string>([...va.entries.keys(), ...vb.entries.keys()])) {
      entries.set(key, mergeConfigEntry(va.entries.get(key), vb.entries.get(key), depth + 1))
    }
    return { kind: 'dict', entries }
  }
  return mergeMismatchedConfigValues(va, vb)
}

/**
 * Merge two dict entry maps conservatively with depth guard.
 * @param a - First dict map.
 * @param b - Second dict map.
 * @param depth - Current recursion depth.
 * @returns {Map<string, ConfigValue>} Merged dict map.
 */
function mergeConfigMaps(
  a: Map<string, ConfigValue>,
  b: Map<string, ConfigValue>,
  depth: number = 0
): Map<string, ConfigValue> {
  const out = new Map<string, ConfigValue>()
  if (depth > MAX_AST_DEPTH) return out
  for (const key of new Set<string>([...a.keys(), ...b.keys()])) {
    out.set(key, mergeConfigEntry(a.get(key), b.get(key), depth + 1))
  }
  return out
}

/**
 * Merge two sequence objects conservatively (unioning `hasNone`).
 * @param a - First sequence object.
 * @param b - Second sequence object.
 * @returns {SeqConfigObj} Merged sequence object.
 */
function mergeSeqObjs(a: SeqConfigObj, b: SeqConfigObj): SeqConfigObj {
  const sameLen = a.elementsKnown && b.elementsKnown && a.elements.length === b.elements.length
  const elements = sameLen ? a.elements.map((el, i) => mergeConfigEntry(el, b.elements[i], 1)) : []
  return {
    kind: 'seq',
    hasNone: a.hasNone || b.hasNone,
    elements,
    elementsKnown: sameLen,
  }
}

/**
 * Merge two heap maps across branches conservatively.
 * @param a - First branch heap.
 * @param b - Second branch heap.
 * @returns {Map<ConfigObjectId, MutableConfigObj>} Merged heap.
 */
function mergeObjects(
  a: Map<ConfigObjectId, MutableConfigObj>,
  b: Map<ConfigObjectId, MutableConfigObj>
): Map<ConfigObjectId, MutableConfigObj> {
  const out = new Map<ConfigObjectId, MutableConfigObj>()
  for (const id of new Set<ConfigObjectId>([...a.keys(), ...b.keys()])) {
    const oa = a.get(id)
    const ob = b.get(id)
    if (oa && !ob) out.set(id, cloneMutableObj(oa))
    else if (!oa && ob) out.set(id, cloneMutableObj(ob))
    else if (oa?.kind === 'dict' && ob?.kind === 'dict') {
      out.set(id, { kind: 'dict', entries: mergeConfigMaps(oa.entries, ob.entries, 0) })
    } else if (oa?.kind === 'seq' && ob?.kind === 'seq') {
      out.set(id, mergeSeqObjs(oa, ob))
    } else if (oa) {
      out.set(id, cloneMutableObj(oa))
    }
  }
  return out
}

/**
 * Merge variable-to-object-ID alias maps across branches via union (preserves conditional aliases).
 * @param a - First branch alias map.
 * @param b - Second branch alias map.
 * @returns {Map<string, Set<ConfigObjectId>>} Merged alias map.
 */
function mergeVarObjIds(
  a: Map<string, Set<ConfigObjectId>>,
  b: Map<string, Set<ConfigObjectId>>
): Map<string, Set<ConfigObjectId>> {
  const out = new Map<string, Set<ConfigObjectId>>()
  for (const name of new Set<string>([...a.keys(), ...b.keys()])) {
    const sa = a.get(name)
    const sb = b.get(name)
    const merged = new Set<ConfigObjectId>()
    if (sa) for (const id of sa) merged.add(id)
    if (sb) for (const id of sb) merged.add(id)
    if (merged.size > 0) out.set(name, merged)
  }
  return out
}

/**
 * Merge boolean bindings conservatively (false wins across paths).
 * @param a - First branch booleans.
 * @param b - Second branch booleans.
 * @returns {Map<string, boolean>} Merged boolean map.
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
 * Merge exact string literal bindings (retain only when identical on both branches).
 * @param a - First branch strings.
 * @param b - Second branch strings.
 * @returns {Map<string, string>} Merged string map.
 */
function mergeStrBindings(a: Map<string, string>, b: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of a.entries()) {
    if (b.get(k) === v) out.set(k, v)
  }
  return out
}

/**
 * Merge Authlib `JsonWebToken` instance state maps across two branches.
 * @param a - First branch instances.
 * @param b - Second branch instances.
 * @returns {Map<string, AuthlibInstanceState>} Merged instances.
 */
function mergeAuthlibInstanceMaps(
  a: Map<string, AuthlibInstanceState>,
  b: Map<string, AuthlibInstanceState>
): Map<string, AuthlibInstanceState> {
  const out = new Map<string, AuthlibInstanceState>()
  for (const key of new Set<string>([...a.keys(), ...b.keys()])) {
    const ia = a.get(key)
    const ib = b.get(key)
    if (ia && ib) out.set(key, { hasNoneAlg: ia.hasNoneAlg || ib.hasNoneAlg })
    else if (ia?.hasNoneAlg) out.set(key, { hasNoneAlg: true })
    else if (ib?.hasNoneAlg) out.set(key, { hasNoneAlg: true })
  }
  return out
}

/**
 * Merge two `JwtFacts` states at a control-flow reconvergence point.
 * @param a - First branch facts.
 * @param b - Second branch facts.
 * @returns {JwtFacts} Merged facts.
 */
function mergeJwtFacts(a: JwtFacts, b: JwtFacts): JwtFacts {
  const shadowedVars = unionSets(a.shadowedVars, b.shadowedVars)
  return {
    imports: mergeImportStates(a.imports, b.imports, shadowedVars),
    shadowedVars,
    boolBindings: mergeBoolBindings(a.boolBindings, b.boolBindings),
    strBindings: mergeStrBindings(a.strBindings, b.strBindings),
    varObjIds: mergeVarObjIds(a.varObjIds, b.varObjIds),
    objects: mergeObjects(a.objects, b.objects),
    authlibInstances: mergeAuthlibInstanceMaps(a.authlibInstances, b.authlibInstances),
    fnGlobals: unionSets(a.fnGlobals, b.fnGlobals),
  }
}

/**
 * Replace contents of `target` in place with `source`.
 * @param target - Destination facts object.
 * @param source - Source facts object.
 * @returns {void}
 */
function assignJwtFacts(target: JwtFacts, source: JwtFacts): void {
  target.imports = source.imports
  target.shadowedVars = source.shadowedVars
  target.boolBindings = source.boolBindings
  target.strBindings = source.strBindings
  target.varObjIds = source.varObjIds
  target.objects = source.objects
  target.authlibInstances = source.authlibInstances
  target.fnGlobals = source.fnGlobals
}

/**
 * Normalize path separators to forward slashes and collapse duplicates.
 * @param filePath - Raw file path.
 * @returns {string} Normalized path.
 */
function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/\/+/g, '/')
}

/**
 * Return the normalized parent directory of a file path.
 * @param sourceFile - File path string.
 * @returns {string} Parent directory path.
 */
function getNormalizedDir(sourceFile: string): string {
  const norm = normalizePath(sourceFile)
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(0, idx) : ''
}

/**
 * Convert a file path to a canonical project-relative path.
 * @param rawPath - Raw file path.
 * @returns {string} Canonical relative path.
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
 * Verify an AST location has four finite integer, 1-based line, non-negative column,
 * non-inverted coordinates and a non-empty `sourcefile`.
 * @param loc - AST location metadata.
 * @returns {boolean} True when strictly valid.
 */
function hasStrictFourCoordLoc(loc: AstLocLike | undefined): boolean {
  if (!loc || typeof loc.sourcefile !== 'string' || loc.sourcefile.trim().length === 0) return false
  const sl = loc.start?.line
  const sc = loc.start?.column
  const el = loc.end?.line
  const ec = loc.end?.column
  if (!Number.isInteger(sl) || !Number.isInteger(sc) || !Number.isInteger(el) || !Number.isInteger(ec)) {
    return false
  }
  if ((sl as number) < 1 || (el as number) < 1 || (sc as number) < 0 || (ec as number) < 0) {
    return false
  }
  return (el as number) > (sl as number) || ((el as number) === (sl as number) && (ec as number) >= (sc as number))
}

/**
 * Extract identifier string from `{ name }` or plain string `id`.
 * @param id - AST id field.
 * @returns {string | undefined} Identifier name.
 */
function getAstIdName(id: AstNodeLike['id']): string | undefined {
  if (typeof id === 'string') return id
  return typeof id?.name === 'string' ? id.name : undefined
}

/**
 * Flatten a MemberAccess chain into a dotted name with cycle and depth guards.
 * @param node - AST node.
 * @param visited - Nodes visited on current path.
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
 * Record a package-level local module shadow when `<pkg>/__init__.py` exists.
 * @param dir - Normalized package directory.
 * @param base - Basename of the file.
 * @param addShadow - Callback registering shadowed module dir.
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
 * Collect local Python files/packages shadowing `jwt`, `jose`, or `authlib` in the same directory.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map of shadowed module name to directories.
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
 * Check whether `moduleName` is shadowed by a sibling file/package in the directory of `sourceFile`.
 * @param moduleName - Top-level module name.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Collected shadow map.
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
 * Extract the top-level module name from a dotted module path.
 * @param modPath - Dotted module path.
 * @returns {string} Root module name.
 */
function getRootModule(modPath: string): string {
  const dot = modPath.indexOf('.')
  return dot >= 0 ? modPath.slice(0, dot) : modPath
}

/**
 * Extract the imported symbol name from an `ImportExpression` AST node.
 * @param init - `ImportExpression` node.
 * @returns {string | undefined} Imported symbol or module name.
 */
function extractImportedName(init: AstNodeLike): string | undefined {
  if (typeof init.imported?.name === 'string') return init.imported.name
  if (typeof init.imported?.value === 'string') return init.imported.value
  return undefined
}

/**
 * Register `from authlib... import ...` bindings into `ImportState`.
 * @param info - Import state accumulator.
 * @param fromVal - Module path string.
 * @param importedName - Original symbol name.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked binding was recorded.
 */
function recordAuthlibFromImport(info: ImportState, fromVal: string, importedName: string, localName: string): boolean {
  if (fromVal === 'authlib' && importedName === 'jose') {
    info.authlibJoseAliases.add(localName)
    return true
  }
  if (fromVal === 'authlib.jose' && importedName === 'jwt') {
    info.authlibJwtAliases.add(localName)
    return true
  }
  if (fromVal === 'authlib.jose' && importedName === 'JsonWebToken') {
    info.authlibJsonWebTokenCtors.add(localName)
    return true
  }
  return false
}

/**
 * Register a `from <fromVal> import <importedName> as <localName>` binding.
 * @param info - Import state accumulator.
 * @param fromVal - Module path string.
 * @param importedName - Original symbol name.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked JWT binding was recorded.
 */
function recordFromImport(info: ImportState, fromVal: string, importedName: string, localName: string): boolean {
  if (fromVal === 'jwt' && importedName === 'decode') {
    info.pyjwtDecodeFuncs.add(localName)
    return true
  }
  if (fromVal === 'jose' && importedName === 'jwt') {
    info.joseJwtAliases.add(localName)
    return true
  }
  if (fromVal === 'jose.jwt' && importedName === 'decode') {
    info.joseDecodeFuncs.add(localName)
    return true
  }
  if (fromVal === 'jose.jwt' && importedName === 'get_unverified_claims') {
    info.joseUnverifiedClaimsFuncs.add(localName)
    return true
  }
  return recordAuthlibFromImport(info, fromVal, importedName, localName)
}

/**
 * Register a bare `import <modName> [as <localName>]` binding.
 * @param info - Import state accumulator.
 * @param modName - Imported module path.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked binding was recorded.
 */
function recordDirectImport(info: ImportState, modName: string, localName: string): boolean {
  const map: Record<string, Set<string>> = {
    jwt: info.pyjwtAliases,
    jose: info.joseRootAliases,
    'jose.jwt': info.joseJwtAliases,
    authlib: info.authlibRootAliases,
    'authlib.jose': info.authlibJoseAliases,
  }
  const bucket = map[modName]
  if (!bucket) return false
  bucket.add(localName)
  return true
}

/**
 * Check whether an import statement targets a module shadowed locally in the current file's directory.
 * @param fromVal - Optional `from` module path.
 * @param importedName - Imported name or module path.
 * @param shadowedTop - Shadowed top-level module names for this file.
 * @returns {boolean} True when shadowed locally.
 */
function isImportLocallyShadowed(fromVal: string | undefined, importedName: string, shadowedTop: Set<string>): boolean {
  const target = fromVal || importedName
  return shadowedTop.has(getRootModule(target))
}

/**
 * Clear every tracked variable binding for `localName` (without mutating shared heap objects).
 * @param facts - Active facts.
 * @param localName - Variable name.
 * @returns {void}
 */
function invalidateVarFacts(facts: JwtFacts, localName: string): void {
  revokeImportBinding(facts.imports, localName)
  facts.boolBindings.delete(localName)
  facts.strBindings.delete(localName)
  facts.varObjIds.delete(localName)
  facts.authlibInstances.delete(localName)
}

/**
 * Apply an `ImportExpression` binding in exact statement order.
 * @param facts - Active facts updated in place.
 * @param localName - Local identifier bound by the import.
 * @param init - `ImportExpression` AST node.
 * @param shadowedTop - Locally shadowed top-level modules for the current file.
 * @returns {void}
 */
function applyImportBinding(facts: JwtFacts, localName: string, init: AstNodeLike, shadowedTop: Set<string>): void {
  invalidateVarFacts(facts, localName)
  const importedName = extractImportedName(init)
  if (!importedName) {
    facts.shadowedVars.add(localName)
    return
  }
  const fromVal = typeof init.from?.value === 'string' ? init.from.value : undefined
  if (isImportLocallyShadowed(fromVal, importedName, shadowedTop)) {
    facts.shadowedVars.add(localName)
    return
  }
  const recorded = fromVal
    ? recordFromImport(facts.imports, fromVal, importedName, localName)
    : recordDirectImport(facts.imports, importedName, localName)
  if (recorded) facts.shadowedVars.delete(localName)
  else facts.shadowedVars.add(localName)
}

/**
 * Allocate a fresh mutable config object ID in the current indexing context.
 * @param ctx - Active index context.
 * @param facts - Facts heap updated in place.
 * @param obj - New mutable config object.
 * @returns {ConfigObjectId} Allocated object ID.
 */
function allocObj(ctx: IndexContext, facts: JwtFacts, obj: MutableConfigObj): ConfigObjectId {
  const id = ctx.nextObjId++
  facts.objects.set(id, obj)
  return id
}

/**
 * Extract a Python boolean literal value.
 * @param node - AST node.
 * @returns {boolean | undefined} Boolean value or undefined.
 */
function extractBoolLiteral(node: AstNodeLike | undefined): boolean | undefined {
  if (!node || node.type !== NODE_LITERAL || typeof node.value !== 'boolean') return undefined
  return node.value
}

/**
 * Extract a Python string literal value.
 * @param node - AST node.
 * @returns {string | undefined} String value or undefined.
 */
function extractStrLiteral(node: AstNodeLike | undefined): string | undefined {
  if (!node || node.type !== NODE_LITERAL || typeof node.value !== 'string') return undefined
  return node.value
}

/**
 * Return true when a string literal or resolved constant string equals `"none"` case-insensitively.
 * @param node - AST node.
 * @param strBindings - Optional constant string bindings map.
 * @returns {boolean} True when `"none"`.
 */
function isNoneAlgLiteral(node: AstNodeLike | undefined, strBindings?: Map<string, string>): boolean {
  const lit = extractStrLiteral(node)
  let s = lit
  if (s === undefined && strBindings && node?.type === NODE_IDENT && typeof node.name === 'string') {
    s = strBindings.get(node.name)
  }
  return s !== undefined && s.trim().toLowerCase() === 'none'
}

/**
 * Return true when an `ObjectExpression` represents a Python list/set (numeric keys only).
 * @param node - `ObjectExpression` AST node.
 * @returns {boolean} True when sequence-like.
 */
function isNumericKeyObject(node: AstNodeLike): boolean {
  const props = node.properties ?? []
  if (props.length === 0) return false
  return props.every((p) => p.type !== NODE_SPREAD && p.key?.type === NODE_LITERAL && typeof p.key.value === 'number')
}

/**
 * Resolve a dict key strictly from string literals or known constant string variables.
 * Unknown identifier keys return `{ kind: 'dynamic' }` (never treated as variable name string).
 * @param key - Key AST node.
 * @param strBindings - Known static string bindings.
 * @returns {DictKeyResult} Static string key or dynamic marker.
 */
function extractDictKey(key: AstNodeLike | undefined, strBindings: Map<string, string>): DictKeyResult {
  if (!key) return { kind: 'dynamic' }
  const lit = extractStrLiteral(key)
  if (lit !== undefined) return { kind: 'static', key: lit }
  if (key.type === NODE_IDENT && typeof key.name === 'string') {
    const resolved = strBindings.get(key.name)
    if (resolved !== undefined) return { kind: 'static', key: resolved }
  }
  return { kind: 'dynamic' }
}

/**
 * Determine whether an expression is strictly side-effect-free and non-throwing
 * (literals, identifiers, and static dict/list/tuple containers of non-throwing expressions).
 * @param expr - AST expression node.
 * @param depth - Current recursion depth.
 * @param visited - Path-level cycle guard set.
 * @returns {boolean} True when guaranteed not to throw.
 */
function isNonThrowingExpr(
  expr: AstNodeLike | undefined,
  depth: number = 0,
  visited: Set<AstNodeLike> = new Set()
): boolean {
  if (!expr || depth > MAX_AST_DEPTH || visited.has(expr)) return false
  if (expr.type === NODE_LITERAL || expr.type === NODE_IDENT) return true
  visited.add(expr)
  let safe = false
  if (expr.type === NODE_TUPLE) {
    safe = (expr.elements ?? []).every((el) => isNonThrowingExpr(el, depth + 1, visited))
  } else if (expr.type === NODE_OBJ) {
    safe = (expr.properties ?? []).every(
      (p) =>
        p.type !== NODE_SPREAD &&
        isNonThrowingExpr(p.key, depth + 1, visited) &&
        isNonThrowingExpr(p.value, depth + 1, visited)
    )
  }
  visited.delete(expr)
  return safe
}

/**
 * Determine whether a statement inside a `try` block is a deterministic non-throwing
 * local dict subscript write (`opts['verify_signature'] = True`) on a uniquely aliased dict.
 * @param stmt - `AssignmentExpression` AST node.
 * @param facts - Active facts before the write.
 * @returns {boolean} True when guaranteed not to raise an exception.
 */
function isDeterministicLocalDictWrite(stmt: AstNodeLike, facts: JwtFacts): boolean {
  const { left, right } = stmt
  if (left?.type !== NODE_MEMBER || left.object?.type !== NODE_IDENT || typeof left.object.name !== 'string') {
    return false
  }
  const ids = facts.varObjIds.get(left.object.name)
  if (!ids || ids.size !== 1) return false
  const [onlyId] = ids
  if (facts.objects.get(onlyId)?.kind !== 'dict') return false
  return extractDictKey(left.property, facts.strBindings).kind === 'static' && isNonThrowingExpr(right)
}

/**
 * Conservatively determine whether executing `stmt` inside a `try` body may raise an exception.
 * Deterministic local variable bindings and static writes to uniquely aliased dicts return `false`.
 * @param stmt - Statement AST node.
 * @param facts - Active facts before `stmt`.
 * @returns {boolean} True when `stmt` may transfer control to `except`/`finally` via exception.
 */
function stmtMayThrow(stmt: AstNodeLike, facts: JwtFacts): boolean {
  if (stmt.type === 'ReturnStatement') return false
  if (stmt.type === NODE_VAR_DECL && stmt.init && stmt.init.type !== NODE_IMPORT) {
    return !isNonThrowingExpr(stmt.init)
  }
  if (stmt.type === NODE_ASSIGN) {
    if (stmt.left?.type === NODE_IDENT) return !isNonThrowingExpr(stmt.right)
    return !isDeterministicLocalDictWrite(stmt, facts)
  }
  return true
}

/**
 * Merge two optional `JwtFacts` snapshots conservatively.
 * @param acc - Existing accumulated facts or undefined.
 * @param next - Incoming facts to merge.
 * @returns {JwtFacts} Merged facts.
 */
function mergeOptionalFacts(acc: JwtFacts | undefined, next: JwtFacts): JwtFacts {
  return acc ? mergeJwtFacts(acc, next) : cloneJwtFacts(next)
}

/**
 * Collect the combined entry facts for a `finally` block from normal, throwing, and early-exit paths.
 * @param tryFacts - Post-`try` facts.
 * @param tryMayThrow - Optional merged pre-exception intermediate state from `try`.
 * @param tryExits - Collected nested early-exit (`return`/`throw`) snapshots inside `try`.
 * @param bodyExits - True when `try` body unconditionally exits.
 * @returns {JwtFacts} Combined baseline for `finally`.
 */
function buildTryFinallyBaseline(
  tryFacts: JwtFacts,
  tryMayThrow: JwtFacts | undefined,
  tryExits: JwtFacts[],
  bodyExits: boolean
): JwtFacts {
  let allPaths: JwtFacts | undefined = bodyExits ? undefined : cloneJwtFacts(tryFacts)
  if (tryMayThrow) allPaths = mergeOptionalFacts(allPaths, tryMayThrow)
  for (const exitState of tryExits) allPaths = mergeOptionalFacts(allPaths, exitState)
  return allPaths ?? cloneJwtFacts(tryFacts)
}

/**
 * Resolve a boolean expression against tracked boolean bindings.
 * @param node - AST node.
 * @param boolBindings - Tracked booleans.
 * @returns {boolean | undefined} Resolved boolean or undefined.
 */
function resolveBoolExpr(node: AstNodeLike | undefined, boolBindings: Map<string, boolean>): boolean | undefined {
  if (!node) return undefined
  const lit = extractBoolLiteral(node)
  if (lit !== undefined) return lit
  if (node.type === NODE_IDENT && typeof node.name === 'string') return boolBindings.get(node.name)
  return undefined
}

/**
 * Resolve a string expression against tracked constant string bindings.
 * @param node - AST node.
 * @param strBindings - Tracked constant strings.
 * @returns {string | undefined} Resolved string or undefined.
 */
function resolveStrExpr(node: AstNodeLike | undefined, strBindings: Map<string, string>): string | undefined {
  if (!node) return undefined
  const lit = extractStrLiteral(node)
  if (lit !== undefined) return lit
  if (node.type === NODE_IDENT && typeof node.name === 'string') return strBindings.get(node.name)
  return undefined
}

/**
 * Extract elements from a Python list/set (`ObjectExpression`) or tuple (`TupleExpression`).
 * @param node - Container AST node.
 * @returns {AstNodeLike[] | undefined} Sequence elements when static container.
 */
function extractSequenceElements(node: AstNodeLike | undefined): AstNodeLike[] | undefined {
  if (!node) return undefined
  if (node.type === NODE_TUPLE && Array.isArray(node.elements)) return node.elements
  if (node.type === NODE_OBJ && isNumericKeyObject(node)) {
    return (node.properties ?? []).map((p) => p.value).filter((v): v is AstNodeLike => Boolean(v))
  }
  return undefined
}

type ReadStateSlice = Pick<CallSiteSnapshot, 'boolBindings' | 'strBindings' | 'varObjIds' | 'objects'>

/**
 * Resolve a `ConfigValue` into a merged dict entry map (resolving any `ref` IDs through `objects`).
 * @param val - Config value to dereference.
 * @param state - State slice holding heap objects.
 * @param depth - Current recursion depth.
 * @param visited - Visited heap object IDs to guard against cycles.
 * @returns {Map<string, ConfigValue> | undefined} Resolved dict entries or undefined.
 */
function derefDictValue(
  val: ConfigValue | undefined,
  state: ReadStateSlice,
  depth: number = 0,
  visited: Set<ConfigObjectId> = new Set()
): Map<string, ConfigValue> | undefined {
  if (!val || depth > MAX_AST_DEPTH) return undefined
  if (val.kind === 'dict') return val.entries
  if (val.kind !== 'ref') return undefined
  let merged: Map<string, ConfigValue> | undefined
  for (const id of val.ids) {
    if (visited.has(id)) continue
    const obj = state.objects.get(id)
    if (obj?.kind !== 'dict') continue
    visited.add(id)
    const cloned = cloneConfigMap(obj.entries, depth + 1)
    visited.delete(id)
    merged = merged ? mergeConfigMaps(merged, cloned, depth + 1) : cloned
  }
  return merged
}

/**
 * Resolve whether a `ConfigValue` represents an algorithm sequence containing case-insensitive `'none'`.
 * @param val - Config value to dereference.
 * @param state - State slice holding heap objects.
 * @param depth - Current recursion depth.
 * @returns {boolean} True when `'none'` is present.
 */
function derefAlgHasNone(val: ConfigValue | undefined, state: ReadStateSlice, depth: number = 0): boolean {
  if (!val || depth > MAX_AST_DEPTH) return false
  if (val.kind === 'algs') return val.hasNone
  if (val.kind !== 'ref') return false
  for (const id of val.ids) {
    const obj = state.objects.get(id)
    if (obj?.kind === 'seq' && obj.hasNone) return true
  }
  return false
}

/**
 * Resolve a `ConfigValue` into its expanded positional elements if it represents a known sequence.
 * @param val - Config value to inspect.
 * @param state - State slice holding heap objects.
 * @returns {ConfigValue[] | undefined} Positional elements when uniquely resolvable.
 */
function derefSeqElements(val: ConfigValue | undefined, state: ReadStateSlice): ConfigValue[] | undefined {
  if (!val || val.kind !== 'ref' || val.ids.length !== 1) return undefined
  const obj = state.objects.get(val.ids[0])
  if (obj?.kind !== 'seq' || !obj.elementsKnown) return undefined
  return obj.elements
}

/**
 * Copy entries from a spread dict expression into `entries`.
 * @param entries - Destination dict entry map.
 * @param spreadNode - Spread argument node.
 * @param depth - Current recursion depth.
 * @param evalDict - Dict evaluator callback.
 * @returns {void}
 */
function copySpreadDictInto(
  entries: Map<string, ConfigValue>,
  spreadNode: AstNodeLike | undefined,
  depth: number,
  evalDict: (n: AstNodeLike | undefined, d: number) => Map<string, ConfigValue> | undefined
): void {
  const spread = evalDict(spreadNode, depth + 1)
  if (!spread) return
  for (const [k, v] of spread.entries()) entries.set(k, cloneConfigValue(v, depth + 1))
}

/**
 * Collect entries from a dict literal `ObjectExpression`.
 * @param props - Property nodes.
 * @param strBindings - Known constant string bindings.
 * @param depth - Current recursion depth.
 * @param evalVal - Value evaluator callback.
 * @param evalDict - Dict evaluator callback.
 * @returns {Map<string, ConfigValue>} Entry map.
 */
function collectObjLiteralEntries(
  props: AstPropLike[],
  strBindings: Map<string, string>,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue,
  evalDict: (n: AstNodeLike | undefined, d: number) => Map<string, ConfigValue> | undefined
): Map<string, ConfigValue> {
  const entries = new Map<string, ConfigValue>()
  for (const prop of props) {
    if (prop.type === NODE_SPREAD) {
      copySpreadDictInto(entries, prop.argument, depth, evalDict)
      continue
    }
    const keyRes = extractDictKey(prop.key, strBindings)
    if (keyRes.kind === 'static') entries.set(keyRes.key, evalVal(prop.value, depth + 1))
  }
  return entries
}

/**
 * Collect entries from a `dict(...)` constructor call.
 * @param args - Argument nodes.
 * @param depth - Current recursion depth.
 * @param evalVal - Value evaluator callback.
 * @param evalDict - Dict evaluator callback.
 * @returns {Map<string, ConfigValue>} Entry map.
 */
function collectDictCallEntries(
  args: AstNodeLike[],
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue,
  evalDict: (n: AstNodeLike | undefined, d: number) => Map<string, ConfigValue> | undefined
): Map<string, ConfigValue> {
  const entries = new Map<string, ConfigValue>()
  for (const arg of args) {
    if (arg?.type === NODE_VAR_DECL) {
      const kw = getAstIdName(arg.id)
      if (kw) entries.set(kw, evalVal(arg.init ?? undefined, depth + 1))
    } else if (arg?.type === NODE_SPREAD) {
      copySpreadDictInto(entries, arg.argument, depth, evalDict)
    }
  }
  return entries
}

/**
 * Evaluate a `dict` literal or `dict(...)` call into a fresh entry map.
 * @param node - AST node.
 * @param state - Read state slice.
 * @param depth - Current recursion depth.
 * @param evalVal - Value evaluator callback.
 * @param evalDict - Dict evaluator callback.
 * @returns {Map<string, ConfigValue> | undefined} Entry map or undefined.
 */
function collectDictEntriesFromNode(
  node: AstNodeLike,
  state: ReadStateSlice,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue,
  evalDict: (n: AstNodeLike | undefined, d: number) => Map<string, ConfigValue> | undefined
): Map<string, ConfigValue> | undefined {
  if (node.type === NODE_OBJ && !isNumericKeyObject(node)) {
    return collectObjLiteralEntries(node.properties ?? [], state.strBindings, depth, evalVal, evalDict)
  }
  if (node.type === NODE_CALL && node.callee?.type === NODE_IDENT && node.callee.name === 'dict') {
    return collectDictCallEntries(node.arguments ?? [], depth, evalVal, evalDict)
  }
  return undefined
}

/**
 * Evaluate sequence concatenation (`left + right`).
 * @param node - `BinaryExpression` node.
 * @param state - Read state slice.
 * @param depth - Current recursion depth.
 * @param evalVal - Value evaluator callback.
 * @returns {SeqConfigObj | undefined} Combined sequence descriptor or undefined.
 */
function evalBinSeqConcat(
  node: AstNodeLike,
  state: ReadStateSlice,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): SeqConfigObj | undefined {
  const lv = evalVal(node.left, depth + 1)
  const rv = evalVal(node.right, depth + 1)
  const lElems = derefSeqElements(lv, state)
  const rElems = derefSeqElements(rv, state)
  const hasNone = derefAlgHasNone(lv, state, depth + 1) || derefAlgHasNone(rv, state, depth + 1)
  if (lElems && rElems) {
    return { kind: 'seq', hasNone, elements: [...lElems, ...rElems], elementsKnown: true }
  }
  const isSeqLike = (v: ConfigValue) => v.kind === 'algs' || v.kind === 'ref'
  if (hasNone || isSeqLike(lv) || isSeqLike(rv)) {
    return { kind: 'seq', hasNone, elements: [], elementsKnown: false }
  }
  return undefined
}

/**
 * Resolve sequence elements and `hasNone` flag for a list/tuple/set or concatenation node.
 * @param node - AST expression node.
 * @param state - Read state slice.
 * @param depth - Current recursion depth.
 * @param evalVal - Value evaluator callback.
 * @returns {SeqConfigObj | undefined} Sequence descriptor or undefined.
 */
function evalSeqNodeWith(
  node: AstNodeLike,
  state: ReadStateSlice,
  depth: number,
  evalVal: (n: AstNodeLike | undefined, d: number) => ConfigValue
): SeqConfigObj | undefined {
  if (depth > MAX_AST_DEPTH) return undefined
  const elems = extractSequenceElements(node)
  if (elems) {
    let hasNone = false
    const vals: ConfigValue[] = []
    for (const el of elems) {
      if (isNoneAlgLiteral(el, state.strBindings)) hasNone = true
      vals.push(evalVal(el, depth + 1))
    }
    return { kind: 'seq', hasNone, elements: vals, elementsKnown: true }
  }
  if (node.type === NODE_BIN && node.operator === '+') return evalBinSeqConcat(node, state, depth, evalVal)
  return undefined
}

/**
 * Evaluate an AST expression into a `ConfigValue` without losing heap object references.
 * @param node - AST expression node.
 * @param state - Active facts or snapshot.
 * @param depth - Current recursion depth.
 * @returns {ConfigValue} Evaluated config value.
 */
function evaluateConfigValue(node: AstNodeLike | undefined, state: ReadStateSlice, depth: number = 0): ConfigValue {
  if (!node || depth > MAX_AST_DEPTH) return { kind: 'unknown' }
  const b = resolveBoolExpr(node, state.boolBindings)
  if (b !== undefined) return { kind: 'bool', value: b }
  const s = resolveStrExpr(node, state.strBindings)
  if (s !== undefined) return { kind: 'str', value: s }
  if (node.type === NODE_IDENT && typeof node.name === 'string') {
    const ids = state.varObjIds.get(node.name)
    if (ids && ids.size > 0) return { kind: 'ref', ids: Array.from(ids) }
    return { kind: 'unknown' }
  }
  const recVal = (n: AstNodeLike | undefined, d: number) => evaluateConfigValue(n, state, d)
  const recDict = (n: AstNodeLike | undefined, d: number) => derefDictValue(recVal(n, d), state, d)
  const seq = evalSeqNodeWith(node, state, depth, recVal)
  if (seq) return { kind: 'algs', hasNone: seq.hasNone }
  const dictEntries = collectDictEntriesFromNode(node, state, depth, recVal, recDict)
  if (dictEntries) return { kind: 'dict', entries: dictEntries }
  return { kind: 'unknown' }
}

/**
 * Evaluate a dict expression into a dereferenced entry map.
 * @param node - AST expression node.
 * @param state - Active facts or snapshot.
 * @returns {Map<string, ConfigValue> | undefined} Resolved dict entries or undefined.
 */
function evaluateDictExpr(node: AstNodeLike | undefined, state: ReadStateSlice): Map<string, ConfigValue> | undefined {
  return derefDictValue(evaluateConfigValue(node, state, 0), state, 0)
}

/**
 * Evaluate a sequence expression into a `SeqConfigObj` (including var refs and concats).
 * @param node - AST expression node.
 * @param state - Active facts or snapshot.
 * @returns {SeqConfigObj | undefined} Resolved sequence descriptor or undefined.
 */
function evaluateSeqExpr(node: AstNodeLike | undefined, state: ReadStateSlice): SeqConfigObj | undefined {
  if (!node) return undefined
  if (node.type === NODE_IDENT && typeof node.name === 'string') {
    const ids = state.varObjIds.get(node.name)
    if (!ids || ids.size === 0) return undefined
    let merged: SeqConfigObj | undefined
    for (const id of ids) {
      const obj = state.objects.get(id)
      if (obj?.kind !== 'seq') continue
      const cloned = cloneMutableObj(obj) as SeqConfigObj
      merged = merged ? mergeSeqObjs(merged, cloned) : cloned
    }
    return merged
  }
  return evalSeqNodeWith(node, state, 0, (n, d) => evaluateConfigValue(n, state, d))
}

/**
 * Check whether an AST node is a verified constructor call to `authlib.jose.JsonWebToken`.
 * @param callNode - `CallExpression` AST node.
 * @param state - Import state and shadowed identifiers.
 * @returns {boolean} True when verified `JsonWebToken(...)`.
 */
function isAuthlibJsonWebTokenCtorCall(
  callNode: AstNodeLike | undefined,
  state: Pick<CallSiteSnapshot, 'imports' | 'shadowedVars'>
): boolean {
  if (!callNode || callNode.type !== NODE_CALL) return false
  const { callee } = callNode
  if (!callee) return false
  if (callee.type === NODE_IDENT && typeof callee.name === 'string') {
    return state.imports.authlibJsonWebTokenCtors.has(callee.name) && !state.shadowedVars.has(callee.name)
  }
  if (callee.type === NODE_MEMBER && callee.property?.name === 'JsonWebToken') {
    const dotted = getDottedAstName(callee.object)
    if (!dotted) return false
    const root = getRootModule(dotted)
    if (state.shadowedVars.has(root)) return false
    if (state.imports.authlibJoseAliases.has(dotted)) return true
    const parts = dotted.split('.')
    return parts.length === 2 && parts[1] === 'jose' && state.imports.authlibRootAliases.has(parts[0])
  }
  return false
}

/**
 * Extract the `algorithms` argument AST expression from a `JsonWebToken(...)` constructor call.
 * @param callNode - `JsonWebToken(...)` call node.
 * @returns {AstNodeLike | undefined} Algorithms argument AST node.
 */
function getAuthlibCtorAlgorithmsArg(callNode: AstNodeLike): AstNodeLike | undefined {
  let pos0: AstNodeLike | undefined
  let kwAlg: AstNodeLike | undefined
  let posIndex = 0
  for (const arg of callNode.arguments ?? []) {
    if (arg?.type === NODE_VAR_DECL) {
      if (getAstIdName(arg.id) === 'algorithms') kwAlg = arg.init ?? undefined
      continue
    }
    if (arg?.type === NODE_SPREAD || arg?.type === NODE_DEREF) continue
    if (posIndex === 0) pos0 = arg
    posIndex++
  }
  return kwAlg ?? pos0
}

/**
 * Evaluate whether a `JsonWebToken(...)` constructor call configures `'none'`.
 * @param callNode - `JsonWebToken(...)` call node.
 * @param state - Active facts or snapshot.
 * @returns {boolean} True when `'none'` is configured.
 */
function authlibCtorHasNoneAlg(callNode: AstNodeLike, state: ReadStateSlice): boolean {
  const algArg = getAuthlibCtorAlgorithmsArg(callNode)
  const seq = evaluateSeqExpr(algArg, state)
  return Boolean(seq?.hasNone)
}

/**
 * Pre-evaluated binding result captured from the RHS before invalidating LHS bindings.
 */
interface EvaluatedBinding {
  authlibHit?: boolean
  aliasIds?: Set<ConfigObjectId>
  boolVal?: boolean
  strVal?: string
  seqObj?: SeqConfigObj
  dictEntries?: Map<string, ConfigValue>
}

/**
 * Evaluate an assignment RHS against pre-assignment `facts`.
 * @param facts - Active pre-assignment facts.
 * @param rhs - Right-hand side AST node.
 * @returns {EvaluatedBinding} Captured binding value.
 */
function evaluateRhsBinding(facts: JwtFacts, rhs: AstNodeLike): EvaluatedBinding {
  if (rhs.type === NODE_CALL && isAuthlibJsonWebTokenCtorCall(rhs, facts)) {
    return { authlibHit: authlibCtorHasNoneAlg(rhs, facts) }
  }
  const aliasSrcIds =
    rhs.type === NODE_IDENT && typeof rhs.name === 'string' ? facts.varObjIds.get(rhs.name) : undefined
  if (aliasSrcIds && aliasSrcIds.size > 0) return { aliasIds: new Set(aliasSrcIds) }
  const boolVal = resolveBoolExpr(rhs, facts.boolBindings)
  if (boolVal !== undefined) return { boolVal }
  const strVal = resolveStrExpr(rhs, facts.strBindings)
  if (strVal !== undefined) return { strVal }
  const recVal = (n: AstNodeLike | undefined, d: number) => evaluateConfigValue(n, facts, d)
  const recDict = (n: AstNodeLike | undefined, d: number) => derefDictValue(recVal(n, d), facts, d)
  const seqObj = evalSeqNodeWith(rhs, facts, 0, recVal)
  if (seqObj) return { seqObj }
  const dictEntries = collectDictEntriesFromNode(rhs, facts, 0, recVal, recDict)
  return dictEntries ? { dictEntries } : {}
}

/**
 * Commit a pre-evaluated RHS binding onto `name` after prior bindings are detached.
 * @param ctx - Active index context.
 * @param facts - Active facts updated in place.
 * @param name - Target variable name.
 * @param res - Pre-evaluated binding result.
 * @returns {void}
 */
function commitEvaluatedBinding(ctx: IndexContext, facts: JwtFacts, name: string, res: EvaluatedBinding): void {
  if (res.authlibHit !== undefined) facts.authlibInstances.set(name, { hasNoneAlg: res.authlibHit })
  else if (res.aliasIds) facts.varObjIds.set(name, res.aliasIds)
  else if (res.boolVal !== undefined) facts.boolBindings.set(name, res.boolVal)
  else if (res.strVal !== undefined) facts.strBindings.set(name, res.strVal)
  else if (res.seqObj) facts.varObjIds.set(name, new Set([allocObj(ctx, facts, res.seqObj)]))
  else if (res.dictEntries) {
    facts.varObjIds.set(name, new Set([allocObj(ctx, facts, { kind: 'dict', entries: res.dictEntries })]))
  }
}

/**
 * Bind `name = rhs` in `facts`. Evaluates `rhs` against pre-assignment state FIRST
 * (matching Python semantics for self-referential rebinding such as `opts = {**opts, ...}`
 * and `algs = algs + ['none']`), then detaches `name` from prior bindings before committing.
 * @param ctx - Active index context.
 * @param facts - Active facts updated in place.
 * @param name - Assigned variable name.
 * @param rhs - Right-hand side AST node.
 * @returns {void}
 */
function applyBindingFacts(ctx: IndexContext, facts: JwtFacts, name: string, rhs: AstNodeLike | undefined): void {
  const evaluated = rhs ? evaluateRhsBinding(facts, rhs) : undefined
  invalidateVarFacts(facts, name)
  facts.shadowedVars.add(name)
  if (evaluated) commitEvaluatedBinding(ctx, facts, name, evaluated)
}

/**
 * Update or conservatively invalidate a sequence object on subscript write (`seq[idx] = val`).
 * @param obj - Target sequence object.
 * @param propNode - Subscript index AST node.
 * @param rhs - Right-hand value AST node.
 * @param nextVal - Evaluated right-hand config value.
 * @param strong - True when receiver is uniquely aliased.
 * @param strBindings - Optional constant string bindings map.
 * @returns {void}
 */
function mutateSeqSubscript(
  obj: SeqConfigObj,
  propNode: AstNodeLike | undefined,
  rhs: AstNodeLike | undefined,
  nextVal: ConfigValue,
  strong: boolean,
  strBindings?: Map<string, string>
): void {
  if (isNoneAlgLiteral(rhs, strBindings)) obj.hasNone = true
  const rawIdx = propNode?.type === NODE_LITERAL && typeof propNode.value === 'number' ? propNode.value : undefined
  const validIdx =
    strong &&
    obj.elementsKnown &&
    rawIdx !== undefined &&
    Number.isInteger(rawIdx) &&
    rawIdx >= 0 &&
    rawIdx < obj.elements.length
  if (!validIdx) {
    obj.elementsKnown = false
    return
  }
  obj.elements[rawIdx] = cloneConfigValue(nextVal, 0)
  obj.hasNone = obj.elements.some((el) => el.kind === 'str' && el.value.trim().toLowerCase() === 'none')
}

/**
 * Mutate a tracked dict or sequence receiver on subscript assignment (`obj[key] = value`).
 * Resolves literal and constant-string keys for dicts; updates/invalidates sequences safely.
 * Performs weak update when the receiver may alias multiple objects.
 * @param facts - Active facts updated in place.
 * @param left - Left-hand `MemberAccess` node.
 * @param rhs - Right-hand expression node.
 * @returns {void}
 */
function applySubscriptMutation(facts: JwtFacts, left: AstNodeLike, rhs: AstNodeLike | undefined): void {
  if (left.object?.type !== NODE_IDENT || typeof left.object.name !== 'string') return
  const ids = facts.varObjIds.get(left.object.name)
  if (!ids || ids.size === 0) return
  const nextVal = evaluateConfigValue(rhs, facts, 0)
  const strong = ids.size === 1
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind === 'seq') {
      mutateSeqSubscript(obj, left.property, rhs, nextVal, strong, facts.strBindings)
      continue
    }
    if (obj?.kind !== 'dict') continue
    const keyRes = extractDictKey(left.property, facts.strBindings)
    if (keyRes.kind !== 'static') continue
    if (strong) obj.entries.set(keyRes.key, cloneConfigValue(nextVal, 0))
    else obj.entries.set(keyRes.key, mergeConfigEntry(obj.entries.get(keyRes.key), nextVal, 0))
  }
}

/**
 * Merge a single key-value pair into a dict object using strong or weak update semantics.
 * @param obj - Target dict object.
 * @param key - Resolved static key.
 * @param val - New config value.
 * @param strong - True when uniquely aliased.
 * @returns {void}
 */
function writeDictEntry(obj: DictConfigObj, key: string, val: ConfigValue, strong: boolean): void {
  const cloned = cloneConfigValue(val, 0)
  obj.entries.set(key, strong ? cloned : mergeConfigEntry(obj.entries.get(key), cloned, 0))
}

/**
 * Apply `dict.update` arguments onto a dict object with strong/weak update semantics.
 * @param facts - Active facts.
 * @param obj - Target dict object.
 * @param strong - True when uniquely aliased.
 * @param args - Call arguments.
 * @returns {void}
 */
function applyDictUpdateArgs(facts: JwtFacts, obj: DictConfigObj, strong: boolean, args: AstNodeLike[]): void {
  for (const arg of args) {
    if (arg?.type === NODE_VAR_DECL) {
      const kw = getAstIdName(arg.id)
      if (kw) writeDictEntry(obj, kw, evaluateConfigValue(arg.init ?? undefined, facts, 0), strong)
      continue
    }
    const other = evaluateDictExpr(arg, facts)
    if (!other) continue
    for (const [k, v] of other.entries()) writeDictEntry(obj, k, v, strong)
  }
}

/**
 * Apply `dict.clear/pop/update` only on actual tracked dict objects.
 * @param facts - Active facts.
 * @param obj - Target dict object.
 * @param strong - True when receiver refers to exactly one object.
 * @param method - Method name.
 * @param callNode - `CallExpression` node.
 * @returns {void}
 */
function mutateDictObj(
  facts: JwtFacts,
  obj: DictConfigObj,
  strong: boolean,
  method: string,
  callNode: AstNodeLike
): void {
  if (method === 'clear') {
    if (strong) obj.entries.clear()
    return
  }
  if (method === 'pop') {
    if (!strong) return
    const keyRes = extractDictKey(callNode.arguments?.[0], facts.strBindings)
    if (keyRes.kind === 'static') obj.entries.delete(keyRes.key)
    return
  }
  if (method === 'update') {
    applyDictUpdateArgs(facts, obj, strong, callNode.arguments ?? [])
  }
}

/**
 * Apply `list.append` / `set.add` mutation on a sequence object with strong/weak length tracking.
 * @param facts - Active facts.
 * @param obj - Target sequence object.
 * @param strong - True when receiver is uniquely aliased.
 * @param method - `'append'` or `'add'`.
 * @param firstArg - Added element AST node.
 * @returns {void}
 */
function mutateSeqAdd(
  facts: JwtFacts,
  obj: SeqConfigObj,
  strong: boolean,
  method: string,
  firstArg: AstNodeLike | undefined
): void {
  if (isNoneAlgLiteral(firstArg, facts.strBindings)) obj.hasNone = true
  if (strong && obj.elementsKnown && method === 'append' && firstArg) {
    obj.elements.push(evaluateConfigValue(firstArg, facts, 0))
  } else {
    obj.elementsKnown = false
  }
}

/**
 * Apply `list.extend` mutation on a sequence object with strong/weak length tracking.
 * @param facts - Active facts.
 * @param obj - Target sequence object.
 * @param strong - True when receiver is uniquely aliased.
 * @param firstArg - Iterable argument AST node.
 * @returns {void}
 */
function mutateSeqExtend(facts: JwtFacts, obj: SeqConfigObj, strong: boolean, firstArg: AstNodeLike | undefined): void {
  const ext = evaluateSeqExpr(firstArg, facts)
  if (ext?.hasNone) obj.hasNone = true
  if (strong && obj.elementsKnown && ext?.elementsKnown) obj.elements.push(...ext.elements)
  else obj.elementsKnown = false
}

/**
 * Apply `list/set` mutations (`append`, `add`, `insert`, `extend`, `clear`) on tracked sequence objects.
 * @param facts - Active facts.
 * @param obj - Target sequence object.
 * @param strong - True when receiver refers to exactly one object.
 * @param method - Method name.
 * @param callNode - `CallExpression` node.
 * @returns {void}
 */
function mutateSeqObj(
  facts: JwtFacts,
  obj: SeqConfigObj,
  strong: boolean,
  method: string,
  callNode: AstNodeLike
): void {
  const args = callNode.arguments ?? []
  if (ALG_CLEAR_METHODS.has(method)) {
    if (strong) {
      obj.hasNone = false
      obj.elements = []
      obj.elementsKnown = true
    }
    return
  }
  if (ALG_ADD_METHODS.has(method)) {
    mutateSeqAdd(facts, obj, strong, method, args[0])
    return
  }
  if (ALG_INSERT_METHODS.has(method)) {
    if (isNoneAlgLiteral(args[1], facts.strBindings)) obj.hasNone = true
    obj.elementsKnown = false
    return
  }
  if (ALG_EXTEND_METHODS.has(method)) mutateSeqExtend(facts, obj, strong, args[0])
}

/**
 * Dispatch member call mutations strictly according to each aliased target object's actual kind.
 * Fixes the P0-2 bug where `dict.clear()` intercepted `list.clear()`.
 * @param callee - Call callee AST node.
 * @param callNode - Full `CallExpression` AST node.
 * @param facts - Active facts updated in place.
 * @returns {void}
 */
function maybeApplyReceiverMutation(callee: AstNodeLike | undefined, callNode: AstNodeLike, facts: JwtFacts): void {
  if (callee?.type !== NODE_MEMBER || callee.object?.type !== NODE_IDENT) return
  const objName = callee.object.name
  const method = callee.property?.name
  if (typeof objName !== 'string' || typeof method !== 'string') return
  const ids = facts.varObjIds.get(objName)
  if (!ids || ids.size === 0) return
  const strong = ids.size === 1
  for (const id of ids) {
    const obj = facts.objects.get(id)
    if (obj?.kind === 'dict') mutateDictObj(facts, obj, strong, method, callNode)
    else if (obj?.kind === 'seq') mutateSeqObj(facts, obj, strong, method, callNode)
  }
}

/**
 * Normalize a block AST node into a flat list of statements.
 * @param block - Block node or statement array.
 * @returns {AstNodeLike[]} Statement list.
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

/**
 * Return true when a single statement unconditionally exits via return/raise or exhaustive if/else.
 * @param stmt - Statement AST node.
 * @param depth - Current recursion depth.
 * @param visited - Nodes currently on recursion path.
 * @param checkBlock - Recursive block checker callback.
 * @returns {boolean} True when unconditionally exiting.
 */
function stmtAlwaysExits(
  stmt: AstNodeLike,
  depth: number,
  visited: Set<AstNodeLike>,
  checkBlock: (b: AstNodeLike | AstNodeLike[] | undefined, d: number, v: Set<AstNodeLike>) => boolean
): boolean {
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true
  if (stmt.type !== 'IfStatement') return false
  const alt = stmt.alternative ?? stmt.alternate
  return Boolean(alt && checkBlock(stmt.consequent, depth + 1, visited) && checkBlock(alt, depth + 1, visited))
}

/**
 * Check whether every path through a statement block exits via return or raise,
 * with unified depth and path-cycle guards.
 * @param block - Block node or statement array.
 * @param depth - Current recursion depth.
 * @param visited - Nodes currently on recursion path.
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
    (stmt) => stmt && !visited.has(stmt) && stmtAlwaysExits(stmt, depth, visited, blockAlwaysExits)
  )
  if (!Array.isArray(block)) visited.delete(block)
  return exits
}

/**
 * Collect child statement blocks for recursive scope-name collection.
 * @param node - Statement AST node.
 * @returns {AstNodeLike[]} Child statements.
 */
function getNestedScopeChildren(node: AstNodeLike): AstNodeLike[] {
  const children: AstNodeLike[] = [
    ...getBlockStatements(node.body),
    ...getBlockStatements(node.consequent),
    ...getBlockStatements(node.alternative ?? node.alternate),
    ...getBlockStatements(node.finalizer),
  ]
  for (const h of node.handlers ?? []) children.push(...getBlockStatements(h.body))
  return children
}

/**
 * Record variable declaration or assignment targets encountered during scope scan.
 * @param node - Statement AST node.
 * @param locals - Collected local variable names.
 * @param globals - Collected `global` variable names.
 * @returns {boolean} True when traversal should stop descending into nested defs.
 */
function recordScopeNode(node: AstNodeLike, locals: Set<string>, globals: Set<string>): boolean {
  if (node.type === NODE_FUNC_DEF || node.type === NODE_CLASS_DEF) {
    const name = getAstIdName(node.id)
    if (name) locals.add(name)
    return true
  }
  if (node.type === NODE_VAR_DECL) {
    const name = getAstIdName(node.id)
    if (name && node.init === null) globals.add(name)
    else if (name) locals.add(name)
    return true
  }
  if (node.type === NODE_ASSIGN && node.left?.type === NODE_IDENT && typeof node.left.name === 'string') {
    locals.add(node.left.name)
  }
  return false
}

/**
 * Collect local variable names and `global` declarations inside a function body,
 * with depth and cycle guards.
 * @param fnNode - `FunctionDefinition` AST node.
 * @returns {{ locals: Set<string>; globals: Set<string> }} Scope variable sets.
 */
function collectFunctionScopeNames(fnNode: AstNodeLike): { locals: Set<string>; globals: Set<string> } {
  const locals = new Set<string>()
  const globals = new Set<string>()
  const visited = new Set<AstNodeLike>()
  const walk = (node: AstNodeLike | undefined, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH || visited.has(node)) return
    visited.add(node)
    if (!recordScopeNode(node, locals, globals)) {
      for (const child of getNestedScopeChildren(node)) walk(child, depth + 1)
    }
    visited.delete(node)
  }
  for (const stmt of getBlockStatements(fnNode.body)) walk(stmt, 0)
  return { locals, globals }
}

/**
 * Check whether an alias belongs to `jose.jwt` (directly or via `jose` root alias).
 * @param dotted - Dotted object name on a `MemberAccess` callee.
 * @param snapshot - Call-site snapshot.
 * @returns {boolean} True when verified `jose.jwt`.
 */
function isJoseJwtReceiver(dotted: string, snapshot: CallSiteSnapshot): boolean {
  const root = getRootModule(dotted)
  if (snapshot.shadowedVars.has(root)) return false
  if (snapshot.imports.joseJwtAliases.has(dotted)) return true
  const parts = dotted.split('.')
  return parts.length === 2 && parts[1] === 'jwt' && snapshot.imports.joseRootAliases.has(parts[0])
}

/**
 * Check whether an alias belongs to PyJWT module `jwt`.
 * @param dotted - Dotted object name on a `MemberAccess` callee.
 * @param snapshot - Call-site snapshot.
 * @returns {boolean} True when verified PyJWT module.
 */
function isPyJwtReceiver(dotted: string, snapshot: CallSiteSnapshot): boolean {
  const root = getRootModule(dotted)
  return !snapshot.shadowedVars.has(root) && snapshot.imports.pyjwtAliases.has(dotted)
}

/**
 * Check whether a call expression matches a direct imported JWT function (`from jwt import decode`).
 * @param callee - Callee AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {ResolvedDecodeSink | undefined} Matched sink descriptor.
 */
function matchDirectImportedSink(callee: AstNodeLike, snapshot: CallSiteSnapshot): ResolvedDecodeSink | undefined {
  if (callee.type !== NODE_IDENT || typeof callee.name !== 'string') return undefined
  if (snapshot.shadowedVars.has(callee.name)) return undefined
  if (snapshot.imports.pyjwtDecodeFuncs.has(callee.name)) {
    return { library: LIB_PYJWT, kind: 'decode', apiName: 'jwt.decode', tokenKwNames: PYJWT_DECODE_TOKEN_KW }
  }
  if (snapshot.imports.joseDecodeFuncs.has(callee.name)) {
    return { library: LIB_JOSE, kind: 'decode', apiName: 'jose.jwt.decode', tokenKwNames: JOSE_DECODE_TOKEN_KW }
  }
  if (snapshot.imports.joseUnverifiedClaimsFuncs.has(callee.name)) {
    return {
      library: LIB_JOSE,
      kind: 'unverified_claims',
      apiName: 'jose.jwt.get_unverified_claims',
      tokenKwNames: JOSE_DECODE_TOKEN_KW,
    }
  }
  return undefined
}

/**
 * Check whether a call expression matches an Authlib `JsonWebToken(...).decode(...)` call.
 * @param callee - `MemberAccess` callee AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {ResolvedDecodeSink | undefined} Matched sink descriptor.
 */
function matchAuthlibDecodeSink(callee: AstNodeLike, snapshot: CallSiteSnapshot): ResolvedDecodeSink | undefined {
  if (callee.property?.name !== 'decode') return undefined
  const obj = callee.object
  if (!obj) return undefined
  if (obj.type === NODE_CALL && isAuthlibJsonWebTokenCtorCall(obj, snapshot)) {
    return {
      library: LIB_AUTHLIB,
      kind: 'authlib_decode',
      apiName: 'authlib.jose.JsonWebToken.decode',
      tokenKwNames: AUTHLIB_DECODE_TOKEN_KW,
      inlineAuthlibHasNone: authlibCtorHasNoneAlg(obj, snapshot),
    }
  }
  if (obj.type === NODE_IDENT && typeof obj.name === 'string') {
    const inst = snapshot.authlibInstances.get(obj.name)
    if (inst) {
      return {
        library: LIB_AUTHLIB,
        kind: 'authlib_decode',
        apiName: 'authlib.jose.JsonWebToken.decode',
        tokenKwNames: AUTHLIB_DECODE_TOKEN_KW,
        inlineAuthlibHasNone: inst.hasNoneAlg,
      }
    }
  }
  return undefined
}

/**
 * Resolve a call expression against verified PyJWT, python-jose, and authlib.jose sinks.
 * @param node - `CallExpression` AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {ResolvedDecodeSink | undefined} Matched sink descriptor or undefined.
 */
function resolveJwtSink(node: AstNodeLike, snapshot: CallSiteSnapshot | undefined): ResolvedDecodeSink | undefined {
  const { callee } = node
  if (!callee || !snapshot) return undefined
  const direct = matchDirectImportedSink(callee, snapshot)
  if (direct) return direct
  if (callee.type !== NODE_MEMBER) return undefined
  const authlibMatch = matchAuthlibDecodeSink(callee, snapshot)
  if (authlibMatch) return authlibMatch
  const method = callee.property?.name
  const dotted = getDottedAstName(callee.object)
  if (!dotted || !method) return undefined
  if (method === 'decode' && isPyJwtReceiver(dotted, snapshot)) {
    return { library: LIB_PYJWT, kind: 'decode', apiName: 'jwt.decode', tokenKwNames: PYJWT_DECODE_TOKEN_KW }
  }
  if (method === 'decode' && isJoseJwtReceiver(dotted, snapshot)) {
    return { library: LIB_JOSE, kind: 'decode', apiName: 'jose.jwt.decode', tokenKwNames: JOSE_DECODE_TOKEN_KW }
  }
  if (method === 'get_unverified_claims' && isJoseJwtReceiver(dotted, snapshot)) {
    return {
      library: LIB_JOSE,
      kind: 'unverified_claims',
      apiName: 'jose.jwt.get_unverified_claims',
      tokenKwNames: JOSE_DECODE_TOKEN_KW,
    }
  }
  return undefined
}

/**
 * Reject symbolic callees explicitly marked as local project code (`node_module === false`).
 * @param fclos - Symbolic callee value.
 * @returns {boolean} True when not marked as local project code.
 */
function isNotLocalJwtSymbol(fclos: SymbolicValueLike | undefined): boolean {
  return !fclos || fclos.node_module !== false
}

/**
 * Apply a single keyword-value pair (`options`, `verify`, `algorithms`) to `cfg`.
 * @param cfg - Target decode config updated in place.
 * @param kwName - Keyword parameter name.
 * @param val - Evaluated `ConfigValue`.
 * @param snapshot - Call-site snapshot for dereferencing object IDs.
 * @returns {void}
 */
function applyKwConfig(cfg: ResolvedDecodeConfig, kwName: string, val: ConfigValue, snapshot: CallSiteSnapshot): void {
  if (kwName === 'options') {
    const entries = derefDictValue(val, snapshot, 0)
    const sig = entries?.get(KEY_VERIFY_SIG)
    if (sig?.kind === 'bool') cfg.verifySignature = cfg.verifySignature === false ? false : sig.value
    return
  }
  if (kwName === 'verify' && val.kind === 'bool') {
    cfg.verifyLegacy = cfg.verifyLegacy === false ? false : val.value
    return
  }
  if (kwName === 'algorithms' && derefAlgHasNone(val, snapshot, 0)) {
    cfg.algHasNone = true
  }
}

/**
 * Map a positional argument index on `decode(...)` to its config keyword name.
 * @param posIndex - Positional argument index.
 * @returns {string | undefined} Keyword name or undefined.
 */
function positionalDecodeConfigKey(posIndex: number): string | undefined {
  if (posIndex === 2) return 'algorithms'
  if (posIndex === 3) return 'options'
  if (posIndex === 4) return 'verify'
  return undefined
}

/**
 * Map a keyword name to its corresponding positional slot index when applicable.
 * @param kw - Keyword argument name.
 * @param tokenKwNames - Accepted token keyword names.
 * @returns {number | undefined} Positional slot index or undefined.
 */
function kwToPosSlot(kw: string, tokenKwNames: string[]): number | undefined {
  if (tokenKwNames.includes(kw)) return 0
  if (kw === 'key') return 1
  if (kw === 'algorithms') return 2
  if (kw === 'options') return 3
  if (kw === 'verify') return 4
  return undefined
}

/**
 * Check whether a keyword collides with an already-bound explicit/spread keyword or positional slot.
 * @param cfg - Target decode config.
 * @param kw - Keyword name being bound.
 * @param tokenKwNames - Accepted token keyword names.
 * @returns {boolean} True when Python raises `TypeError` for multiple values.
 */
function hasKwConflict(cfg: ResolvedDecodeConfig, kw: string, tokenKwNames: string[]): boolean {
  if (cfg.seenExplicitKw.has(kw) || cfg.seenSpreadKw.has(kw)) return true
  const posSlot = kwToPosSlot(kw, tokenKwNames)
  return posSlot !== undefined && cfg.seenPosSlots.has(posSlot)
}

/**
 * Check whether a positional slot collides with an already-bound keyword argument.
 * @param cfg - Target decode config.
 * @param slot - Positional slot index.
 * @param tokenKwNames - Accepted token keyword names.
 * @returns {boolean} True when conflicting.
 */
function hasPosConflict(cfg: ResolvedDecodeConfig, slot: number, tokenKwNames: string[]): boolean {
  const key = positionalDecodeConfigKey(slot)
  if (key && (cfg.seenExplicitKw.has(key) || cfg.seenSpreadKw.has(key))) return true
  if (slot === 0) return tokenKwNames.some((kw) => cfg.seenExplicitKw.has(kw) || cfg.seenSpreadKw.has(kw))
  if (slot === 1) return cfg.seenExplicitKw.has('key') || cfg.seenSpreadKw.has('key')
  return false
}

/**
 * Extract a single keyed symbolic property from a `**kwargs` symbolic dict value when available.
 * Never returns the whole dict object (preventing unrelated tainted keys from leaking to token slot).
 * @param containerSym - Symbolic container value.
 * @param key - Exact key name to read.
 * @returns {SymbolicValueLike | undefined} Specific member symbolic value or undefined.
 */
function extractSymMember(containerSym: unknown, key: string): SymbolicValueLike | undefined {
  if (!containerSym || typeof containerSym !== 'object') return undefined
  const fields = (containerSym as { value?: unknown }).value
  if (!fields || typeof fields !== 'object') return undefined
  if (!Object.prototype.hasOwnProperty.call(fields, key)) return undefined
  const member = (fields as Record<string, unknown>)[key]
  return member && typeof member === 'object' ? (member as SymbolicValueLike) : undefined
}

/**
 * Group structured symbolic call arguments by their original AST argument index.
 * @param callInfo - Structured call info.
 * @returns {Map<number, CallArgLike[]>} Arguments indexed by AST arg position.
 */
function groupSymArgsByAstIndex(callInfo: CallInfoLike | undefined): Map<number, CallArgLike[]> {
  const map = new Map<number, CallArgLike[]>()
  for (const arg of callInfo?.callArgs?.args ?? []) {
    const bucket = map.get(arg.index) ?? []
    bucket.push(arg)
    map.set(arg.index, bucket)
  }
  return map
}

/**
 * Record token-slot candidates extracted from a `**kwargs` spread entry matching `key`.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param key - Exact dict key matching a token keyword name.
 * @param val - Evaluated config value for the key.
 * @returns {void}
 */
function recordSpreadTokenSlot(st: LogicalSlotState, rawIdx: number, key: string, val: ConfigValue): void {
  st.tokenResolved = true
  if (val.kind === 'str') {
    st.tokenStaticLiteral = true
    return
  }
  for (const symArg of st.symByAstIndex.get(rawIdx) ?? []) {
    const member = extractSymMember(symArg.value, key)
    if (member) st.tokenCandidates.push(member)
  }
}

/**
 * Apply a `**kwargs` spread expression into unified slot state.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param spreadArg - Spread argument AST node (`arg.argument`).
 * @returns {void}
 */
function applySpreadSlot(st: LogicalSlotState, rawIdx: number, spreadArg: AstNodeLike | undefined): void {
  const dict = evaluateDictExpr(spreadArg, st.snapshot)
  if (!dict) return
  for (const [k, v] of dict.entries()) {
    if (hasKwConflict(st.cfg, k, st.kwNames)) st.cfg.hasDuplicateKw = true
    st.cfg.seenSpreadKw.add(k)
    if (st.kwNames.includes(k)) recordSpreadTokenSlot(st, rawIdx, k, v)
    applyKwConfig(st.cfg, k, v, st.snapshot)
  }
}

/**
 * Record token-slot candidates extracted from element `0` of a known-length `*args` spread.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param elemVal - Evaluated config value at slot 0.
 * @param elemCount - Total element count in the unpacked sequence.
 * @returns {void}
 */
function recordDerefTokenSlot(st: LogicalSlotState, rawIdx: number, elemVal: ConfigValue, elemCount: number): void {
  st.tokenResolved = true
  if (elemVal.kind === 'str') {
    st.tokenStaticLiteral = true
    return
  }
  for (const symArg of st.symByAstIndex.get(rawIdx) ?? []) {
    const member = extractSymMember(symArg.value, '0')
    if (member) st.tokenCandidates.push(member)
    else if (elemCount > 0 && symArg.value) st.tokenCandidates.push(symArg.value as SymbolicValueLike)
  }
}

/**
 * Expand a positional `*args` (`DereferenceExpression`) argument into exact logical slots.
 * Empty sequences (`[]`) advance `posIndex` by 0; unknown sequences halt deterministic mapping.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param derefArg - Unpacked sequence AST node (`arg.argument`).
 * @param posIndex - Starting positional slot index.
 * @returns {number | null} Next positional index, or null if length is unknown.
 */
function applyDerefSlot(
  st: LogicalSlotState,
  rawIdx: number,
  derefArg: AstNodeLike | undefined,
  posIndex: number
): number | null {
  let seq = evaluateSeqExpr(derefArg, st.snapshot)
  if (!seq) {
    // In UAST4PY, an empty Python list `[]` parses as an empty ObjectExpression `{}`.
    // In Python, unpacking an empty list OR empty dict with `*empty` contributes 0 positional args.
    const dict = evaluateDictExpr(derefArg, st.snapshot)
    if (dict && dict.size === 0) seq = { kind: 'seq', hasNone: false, elements: [], elementsKnown: true }
  }
  if (!seq || !seq.elementsKnown) return null
  let idx = posIndex
  for (const el of seq.elements) {
    const slot = idx++
    if (hasPosConflict(st.cfg, slot, st.kwNames)) st.cfg.hasDuplicateKw = true
    st.cfg.seenPosSlots.add(slot)
    if (slot === 0) recordDerefTokenSlot(st, rawIdx, el, seq.elements.length)
    const key = positionalDecodeConfigKey(slot)
    if (key) applyKwConfig(st.cfg, key, el, st.snapshot)
  }
  return idx
}

/**
 * Process an explicit keyword argument into unified slot state.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param arg - `VariableDeclaration` keyword arg node.
 * @returns {void}
 */
function applyExplicitKwSlot(st: LogicalSlotState, rawIdx: number, arg: AstNodeLike): void {
  const kw = getAstIdName(arg.id)
  if (!kw) return
  if (hasKwConflict(st.cfg, kw, st.kwNames)) st.cfg.hasDuplicateKw = true
  st.cfg.seenExplicitKw.add(kw)
  const valNode = arg.init ?? undefined
  if (st.kwNames.includes(kw)) {
    st.tokenResolved = true
    if (resolveStrExpr(valNode, st.snapshot.strBindings) !== undefined) {
      st.tokenStaticLiteral = true
    } else {
      for (const symArg of st.symByAstIndex.get(rawIdx) ?? []) {
        if (symArg.value) st.tokenCandidates.push(symArg.value as SymbolicValueLike)
      }
    }
  }
  applyKwConfig(st.cfg, kw, evaluateConfigValue(valNode, st.snapshot, 0), st.snapshot)
}

/**
 * Process a plain positional argument into unified slot state.
 * @param st - Logical slot resolution state.
 * @param rawIdx - Original AST argument index.
 * @param arg - Positional argument AST node.
 * @param posIndex - Current logical positional index.
 * @returns {number} Incremented positional index.
 */
function applyPlainPosSlot(st: LogicalSlotState, rawIdx: number, arg: AstNodeLike, posIndex: number): number {
  if (hasPosConflict(st.cfg, posIndex, st.kwNames)) st.cfg.hasDuplicateKw = true
  st.cfg.seenPosSlots.add(posIndex)
  if (posIndex === 0) {
    st.tokenResolved = true
    if (resolveStrExpr(arg, st.snapshot.strBindings) !== undefined) {
      st.tokenStaticLiteral = true
    } else {
      for (const symArg of st.symByAstIndex.get(rawIdx) ?? []) {
        if (symArg.value) st.tokenCandidates.push(symArg.value as SymbolicValueLike)
      }
    }
  }
  const key = positionalDecodeConfigKey(posIndex)
  if (key) applyKwConfig(st.cfg, key, evaluateConfigValue(arg, st.snapshot, 0), st.snapshot)
  return posIndex + 1
}

/**
 * Unify positional/keyword/`*args`/`**kwargs` slot resolution for config inspection,
 * static-token detection, duplicate-parameter conflict detection, and exact token taint attribution.
 * @param node - `CallExpression` AST node.
 * @param callInfo - Structured symbolic call info.
 * @param kwNames - Accepted token keyword names.
 * @param snapshot - Call-site snapshot.
 * @returns {LogicalSlotResult} Unified resolution result.
 */
function resolveLogicalCallSlots(
  node: AstNodeLike,
  callInfo: CallInfoLike | undefined,
  kwNames: string[],
  snapshot: CallSiteSnapshot
): LogicalSlotResult {
  const st: LogicalSlotState = {
    cfg: {
      verifySignature: undefined,
      verifyLegacy: undefined,
      algHasNone: false,
      hasDuplicateKw: false,
      seenPosSlots: new Set(),
      seenExplicitKw: new Set(),
      seenSpreadKw: new Set(),
    },
    tokenResolved: false,
    tokenStaticLiteral: false,
    tokenCandidates: [],
    symByAstIndex: groupSymArgsByAstIndex(callInfo),
    kwNames,
    snapshot,
  }
  let posIndex: number | null = 0
  const astArgs = node.arguments ?? []
  for (let i = 0; i < astArgs.length; i++) {
    const arg = astArgs[i]
    if (!arg) continue
    if (arg.type === NODE_SPREAD) applySpreadSlot(st, i, arg.argument)
    else if (arg.type === NODE_DEREF)
      posIndex = posIndex === null ? null : applyDerefSlot(st, i, arg.argument, posIndex)
    else if (arg.type === NODE_VAR_DECL) applyExplicitKwSlot(st, i, arg)
    else if (posIndex !== null) posIndex = applyPlainPosSlot(st, i, arg, posIndex)
  }
  return {
    cfg: st.cfg,
    tokenStaticLiteral: st.tokenResolved && st.tokenStaticLiteral,
    tokenCandidates: st.tokenCandidates,
    hasConflict: st.cfg.hasDuplicateKw,
  }
}

/**
 * Build the version-scoped finding description for signature verification bypass.
 * @param sink - Matched decode sink descriptor.
 * @param cfg - Resolved decode configuration.
 * @returns {string} Accurate diagnostic description.
 */
function buildVerifyDisabledDescription(sink: ResolvedDecodeSink, cfg: ResolvedDecodeConfig): string {
  if (cfg.verifySignature === false) {
    return `${sink.apiName} disables JWT signature verification via options['verify_signature']=False (CWE-347).`
  }
  return `${sink.apiName} passes legacy PyJWT 1.x verify=False signature-bypass configuration (deprecated/ignored in PyJWT 2.x) (CWE-347).`
}

/**
 * Evaluate `PyJWT` and `python-jose` `decode(...)` configuration for signature bypass or `'none'` algorithm config.
 * Emits distinct `sinkRule` IDs (`python.jwt.jose.alg_none` separate from `python.jwt.jose.verify_disabled`).
 * @param sink - Matched decode sink descriptor.
 * @param cfg - Resolved decode configuration.
 * @returns {SinkCheckHit[]} List of CWE-347 violations.
 */
function evaluateStandardDecodeViolations(sink: ResolvedDecodeSink, cfg: ResolvedDecodeConfig): SinkCheckHit[] {
  const hits: SinkCheckHit[] = []
  const verifyDisabled = cfg.verifySignature === false || (sink.library === LIB_PYJWT && cfg.verifyLegacy === false)
  if (verifyDisabled) {
    hits.push({
      sinkRule: sink.library === LIB_PYJWT ? SINK_PYJWT_VERIFY_DISABLED : SINK_JOSE_VERIFY_DISABLED,
      description: buildVerifyDisabledDescription(sink, cfg),
    })
  }
  if (cfg.algHasNone) {
    hits.push({
      sinkRule: sink.library === LIB_PYJWT ? SINK_PYJWT_ALG_NONE : SINK_JOSE_ALG_NONE,
      description: `${sink.apiName} configures the insecure 'none' JWT algorithm entry in allowed algorithms (static configuration audit; runtime acceptance depends on library version and key contract) (CWE-347).`,
    })
  }
  return hits
}

/**
 * Evaluate resolved decode configuration and return all violated CWE-347 sink hits.
 * @param sink - Matched JWT sink descriptor.
 * @param cfg - Unified resolved decode configuration.
 * @returns {SinkCheckHit[]} List of CWE-347 violations at this call site.
 */
function evaluateJwtSinkViolations(sink: ResolvedDecodeSink, cfg: ResolvedDecodeConfig): SinkCheckHit[] {
  if (sink.kind === 'unverified_claims') {
    return [
      {
        sinkRule: SINK_JOSE_UNVERIFIED_CLAIMS,
        description: `${sink.apiName} decodes JWT claims without verifying the signature (CWE-347).`,
      },
    ]
  }
  if (sink.kind === 'authlib_decode') {
    if (!sink.inlineAuthlibHasNone) return []
    return [
      {
        sinkRule: SINK_AUTHLIB_ALG_NONE,
        description: `${sink.apiName} configures the insecure 'none' JWT algorithm entry in allowed algorithms (static configuration audit; runtime acceptance depends on library version and key contract) (CWE-347).`,
      },
    ]
  }
  return evaluateStandardDecodeViolations(sink, cfg)
}

/**
 * Append taint source definitions into a rule config object.
 * @param target - Rule config object.
 * @param entries - Taint source entries to append.
 * @returns {void}
 */
function appendTaintSources(target: Record<string, any>, entries: unknown[] | undefined): void {
  if (!Array.isArray(entries) || entries.length === 0) return
  target.sources = target.sources ?? {}
  target.sources.TaintSource = target.sources.TaintSource ?? []
  target.sources.TaintSource.push(...entries)
}

/**
 * Build a stable deduplication key for an entrypoint descriptor.
 * @param ep - Entrypoint descriptor.
 * @returns {string} Deduplication key.
 */
function getEntryPointKey(ep: any): string {
  const filePath = toCanonicalRelativePath(String(ep?.filePath || ''))
  const fnName = ep?.functionName || '<module>'
  const attr = ep?.attribute || ''
  const line = ep?.entryPointSymVal?.ast?.node?.loc?.start?.line ?? ''
  return `${ep?.kind || ''}|${filePath}|${fnName}|${attr}|${line}`
}

/**
 * Check whether an entrypoint list already contains an equivalent entrypoint.
 * @param entryPoints - Existing entrypoints list.
 * @param candidate - Candidate entrypoint.
 * @returns {boolean} True when already present.
 */
function hasEntryPoint(entryPoints: any[], candidate: any): boolean {
  const key = getEntryPointKey(candidate)
  return entryPoints.some((ep) => getEntryPointKey(ep) === key)
}

/**
 * Build a deduplication key for a reported finding site.
 * @param finding - Built finding object.
 * @param node - Sink `CallExpression` AST node.
 * @param sinkRule - Canonical sink rule ID.
 * @returns {string} Deduplication key.
 */
function buildReportedSiteKey(finding: any, node: AstNodeLike, sinkRule: string): string {
  const srcFile = toCanonicalRelativePath(String(finding.sourcefile || node?.loc?.sourcefile || ''))
  const loc = node?.loc
  const sl = loc?.start?.line ?? finding.line ?? 0
  const sc = loc?.start?.column ?? 0
  const el = loc?.end?.line ?? sl
  const ec = loc?.end?.column ?? sc
  const epFile = toCanonicalRelativePath(
    String(finding.entrypointLoc?.sourcefile || finding.entrypoint?.filePath || '')
  )
  const epSl = finding.entrypointLoc?.start?.line ?? 0
  const epSc = finding.entrypointLoc?.start?.column ?? 0
  const epName = finding.entrypoint?.functionName ?? '<module>'
  return `${srcFile}|${sl}|${sc}|${el}|${ec}|${sinkRule}|${epFile}|${epSl}|${epSc}|${epName}`
}

/**
 * Filter candidate function closures by `funcLocStart`/`funcLocEnd` when provided.
 * @param valFuncs - Candidate function closures.
 * @param epDesc - Entrypoint descriptor.
 * @returns {any[]} Filtered closures.
 */
function filterByEntryPointLoc(valFuncs: any[], epDesc: any): any[] {
  if (typeof epDesc?.funcLocStart !== 'number') return valFuncs
  return valFuncs.filter((vf: any) => {
    const start = vf?.ast?.node?.loc?.start?.line
    const end = vf?.ast?.node?.loc?.end?.line
    if (start !== epDesc.funcLocStart) return false
    return typeof epDesc.funcLocEnd !== 'number' || end === epDesc.funcLocEnd
  })
}

/**
 * Pre-shadow every local variable name (and parameter) inherited from an enclosing scope,
 * unless explicitly declared `global`.
 * @param stmt - `FunctionDefinition` AST node.
 * @param nested - Isolated nested scope facts updated in place.
 * @returns {void}
 */
function preShadowFunctionLocals(stmt: AstNodeLike, nested: JwtFacts): void {
  const scopeNames = collectFunctionScopeNames(stmt)
  nested.fnGlobals = scopeNames.globals
  for (const lname of scopeNames.locals) {
    if (scopeNames.globals.has(lname)) continue
    invalidateVarFacts(nested, lname)
    nested.shadowedVars.add(lname)
  }
  for (const param of stmt.parameters ?? []) {
    const pname = getAstIdName(param?.id)
    if (!pname) continue
    invalidateVarFacts(nested, pname)
    nested.shadowedVars.add(pname)
  }
}

/**
 * Standalone Python configuration-aware and context-aware JWT signature verification
 * checker (CWE-347).
 *
 * Detects tainted token inputs flowing into:
 * - PyJWT `decode(...)`: `options={'verify_signature': False}` (PyJWT 2.x), legacy PyJWT 1.x
 *   `verify=False` (deprecated/ignored in PyJWT 2.x; verified on PyJWT 2.15.1), and `'none'`
 *   entries in allowed `algorithms` (case-insensitive static configuration audit).
 * - `python-jose` `jwt.decode(...)` (`options={'verify_signature': False}`, `'none'` in
 *   `algorithms` via distinct `python.jwt.jose.alg_none`) and `jwt.get_unverified_claims(...)`.
 * - `authlib.jose` `JsonWebToken(algorithms=...).decode(...)` with `'none'` in `algorithms`.
 *
 * Tracks statement-ordered lexical imports/re-imports, sibling-module shadowing, mutable
 * config object identity/aliasing (strong vs weak updates), `*args`/`**kwargs` slot expansion,
 * exact token-slot attribution, `try`/`except` intermediate states, and `finally` paths.
 *
 * Scope boundaries:
 * - Directory module shadowing inspects files visible in `analyzer.topScope.context.files`.
 * - Static analysis flags insecure `'none'` algorithm configurations even where runtime
 *   acceptance depends on library version and key contracts (e.g., PyJWT 2.x requires
 *   `key=None` and `verify_signature=False` to accept unsigned tokens).
 */
class PythonJwtTaintChecker extends PythonTaintAbstractChecker {
  static hasStrictFourCoordLoc = hasStrictFourCoordLoc

  static resolveLogicalCallSlots = resolveLogicalCallSlots

  private readonly baseRuleConfigContent: Record<string, any>

  private localShadowedModules: Map<string, Set<string>> = new Map()

  private callSnapshots: WeakMap<AstNodeLike, CallSiteSnapshot> = new WeakMap()

  private reportedSites: Set<string> = new Set()

  private currentCtx: IndexContext = {
    nextObjId: 1,
    shadowedTop: new Set(),
    deferredTopDefs: [],
    snapshotEnabled: true,
    exitCollectors: [],
    throwCollectors: [],
  }

  /**
   * Initialize the standalone CWE-347 Python JWT taint checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'Improper Verification of Cryptographic Signature in JWT (CWE-347).'
  }

  /**
   * Reset per-run state, index imports and config snapshots per file, and prepare entrypoints.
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
    this.callSnapshots = new WeakMap()
    this.currentCtx = {
      nextObjId: 1,
      shadowedTop: new Set(),
      deferredTopDefs: [],
      snapshotEnabled: true,
      exitCollectors: [],
      throwCollectors: [],
    }
    this.localShadowedModules = collectLocalShadowedModules(fileManager)
    this.indexFiles(analyzer, fileManager)
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    for (const ep of this.entryPoints) {
      if (!hasEntryPoint(analyzer.entryPoints, ep)) analyzer.entryPoints.push(ep)
    }
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
  }

  /**
   * Two-pass index a single file's `CompileUnit` body.
   * @param filePath - Source file path.
   * @param body - Top-level statement list.
   * @returns {void}
   */
  private indexSingleFile(filePath: string, body: AstNodeLike[]): void {
    const shadowedTop = new Set<string>()
    for (const modName of SHADOWABLE_TOP_MODULES) {
      if (isModuleShadowed(modName, filePath, this.localShadowedModules)) shadowedTop.add(modName)
    }
    this.currentCtx = {
      nextObjId: 1,
      shadowedTop,
      deferredTopDefs: [],
      snapshotEnabled: true,
      exitCollectors: [],
      throwCollectors: [],
    }
    const moduleFacts = createEmptyJwtFacts()
    this.walkStatements(body, moduleFacts, true, 0, new Set())
    for (const def of this.currentCtx.deferredTopDefs) {
      this.walkDeferredDef(def, moduleFacts)
    }
  }

  /**
   * Two-pass index per file: pass 1 walks module top-level statements to snapshot module calls
   * and compute final module bindings; pass 2 walks deferred top-level functions and class methods
   * against those final module bindings (with local pre-shadowing).
   * @param analyzer - Python analyzer instance.
   * @param fileManager - File manager map.
   * @returns {void}
   */
  private indexFiles(analyzer: any, fileManager: Record<string, any>): void {
    if (!fileManager || !analyzer?.symbolTable) return
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = (unit?.astNode ?? unit?.ast?.node) as AstNodeLike | undefined
      if (compileUnit?.type === 'CompileUnit' && Array.isArray(compileUnit.body)) {
        this.indexSingleFile(filePath, compileUnit.body)
      }
    }
  }

  /**
   * Walk a deferred top-level function or class method body using final module-level facts.
   * Class-body variables are not leaked into method lexical scopes.
   * @param def - Deferred definition descriptor.
   * @param moduleFacts - Final module-level facts after top-level pass.
   * @returns {void}
   */
  private walkDeferredDef(def: DeferredTopDef, moduleFacts: JwtFacts): void {
    if (def.enclosingClass) {
      const clsBody = getBlockStatements(def.stmt.body)
      for (const member of clsBody) {
        if (member?.type === NODE_FUNC_DEF) {
          const methodFacts = cloneJwtFacts(moduleFacts)
          preShadowFunctionLocals(member, methodFacts)
          this.walkStatements(getBlockStatements(member.body), methodFacts, false, 0, new Set())
        }
      }
      return
    }
    const fnFacts = cloneJwtFacts(moduleFacts)
    preShadowFunctionLocals(def.stmt, fnFacts)
    this.walkStatements(getBlockStatements(def.stmt.body), fnFacts, false, 0, new Set())
  }

  /**
   * Snapshot nested call expressions inside non-call expression children.
   * @param expr - Parent expression AST node.
   * @param facts - Active JWT facts.
   * @param depth - Current recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private snapshotSubExprs(expr: AstNodeLike, facts: JwtFacts, depth: number, visited: Set<AstNodeLike>): void {
    const next = depth + 1
    this.snapshotCallsInExpr(expr.left, facts, next, visited)
    this.snapshotCallsInExpr(expr.right, facts, next, visited)
    this.snapshotCallsInExpr(expr.object, facts, next, visited)
    this.snapshotCallsInExpr(expr.argument, facts, next, visited)
    this.snapshotCallsInExpr(expr.init ?? undefined, facts, next, visited)
    for (const el of expr.elements ?? []) this.snapshotCallsInExpr(el, facts, next, visited)
    for (const prop of expr.properties ?? []) {
      this.snapshotCallsInExpr(prop?.value, facts, next, visited)
      this.snapshotCallsInExpr(prop?.argument, facts, next, visited)
    }
  }

  /**
   * Capture immutable snapshots for every `CallExpression` nested inside `expr` and apply mutations.
   * @param expr - AST expression node.
   * @param facts - Active JWT facts.
   * @param depth - Current recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private snapshotCallsInExpr(
    expr: AstNodeLike | undefined,
    facts: JwtFacts,
    depth: number = 0,
    visited: Set<AstNodeLike> = new Set()
  ): void {
    if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH || visited.has(expr)) return
    visited.add(expr)
    if (expr.type === NODE_CALL) {
      this.snapshotCallsInExpr(expr.callee, facts, depth + 1, visited)
      for (const arg of expr.arguments ?? []) {
        const argExpr = arg?.type === NODE_VAR_DECL ? (arg.init ?? undefined) : arg
        this.snapshotCallsInExpr(argExpr, facts, depth + 1, visited)
      }
      if (this.currentCtx.snapshotEnabled) this.callSnapshots.set(expr, snapshotJwtFacts(facts))
      maybeApplyReceiverMutation(expr.callee, expr, facts)
      visited.delete(expr)
      return
    }
    this.snapshotSubExprs(expr, facts, depth, visited)
    visited.delete(expr)
  }

  /**
   * Walk an `IfStatement` with dominating early-exit propagation and conservative merges.
   * @param stmt - `IfStatement` AST node.
   * @param facts - Active facts updated on reconvergence.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkIfStatement(
    stmt: AstNodeLike,
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    this.snapshotCallsInExpr(stmt.test, facts, 0, visited)
    if (!isNonThrowingExpr(stmt.test)) this.recordThrowState(facts)
    const thenFacts = cloneJwtFacts(facts)
    this.walkStatements(getBlockStatements(stmt.consequent), thenFacts, isModuleTop, depth + 1, visited)
    const altBlock = stmt.alternative ?? stmt.alternate
    const elseFacts = cloneJwtFacts(facts)
    if (altBlock) this.walkStatements(getBlockStatements(altBlock), elseFacts, isModuleTop, depth + 1, visited)
    const thenExits = blockAlwaysExits(stmt.consequent)
    const elseExits = Boolean(altBlock && blockAlwaysExits(altBlock))
    let next = mergeJwtFacts(thenFacts, elseFacts)
    if (thenExits && !elseExits) next = elseFacts
    else if (elseExits && !thenExits) next = thenFacts
    assignJwtFacts(facts, next)
  }

  /**
   * Apply a `finally` block over both combined paths (for call snapshots) and continuing
   * normal paths (isolated from early-exit/exception branches).
   * @param finNode - `finalizer` AST block.
   * @param allPaths - Combined normal, exception, and early-exit facts.
   * @param postNormal - Continuing normal facts or undefined if all paths exit.
   * @param facts - Destination facts updated in place.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkTryFinally(
    finNode: AstNodeLike | AstNodeLike[],
    allPaths: JwtFacts,
    postNormal: JwtFacts | undefined,
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const finStmts = getBlockStatements(finNode)
    const finFacts = cloneJwtFacts(allPaths)
    this.walkStatements(finStmts, finFacts, isModuleTop, depth + 1, visited)
    if (!postNormal) {
      assignJwtFacts(facts, finFacts)
      return
    }
    const prevSnap = this.currentCtx.snapshotEnabled
    this.currentCtx.snapshotEnabled = false
    this.walkStatements(finStmts, postNormal, isModuleTop, depth + 1, visited)
    this.currentCtx.snapshotEnabled = prevSnap
    assignJwtFacts(facts, postNormal)
  }

  /**
   * Record a pre-exception snapshot on the active `try` throw collector when applicable.
   * @param facts - Active facts before a potentially throwing statement or expression.
   * @returns {void}
   */
  private recordThrowState(facts: JwtFacts): void {
    const collectors = this.currentCtx.throwCollectors
    if (collectors.length > 0) collectors[collectors.length - 1].push(cloneJwtFacts(facts))
  }

  /**
   * Walk a `try` body collecting pre-exception states for any potentially throwing statement
   * (including inside nested `if`/loop blocks) and nested early-exit (`return`/`throw`) snapshots.
   * @param body - `try` body AST block.
   * @param tryFacts - Mutable `try` state updated in place.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {{ tryMayThrow: JwtFacts | undefined; tryExits: JwtFacts[] }} Collected abnormal states.
   */
  private walkTryBody(
    body: AstNodeLike | AstNodeLike[] | undefined,
    tryFacts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): { tryMayThrow: JwtFacts | undefined; tryExits: JwtFacts[] } {
    const tryExits: JwtFacts[] = []
    const tryThrows: JwtFacts[] = []
    this.currentCtx.exitCollectors.push(tryExits)
    this.currentCtx.throwCollectors.push(tryThrows)
    this.walkStatements(getBlockStatements(body), tryFacts, isModuleTop, depth + 1, visited)
    this.currentCtx.throwCollectors.pop()
    this.currentCtx.exitCollectors.pop()
    let tryMayThrow: JwtFacts | undefined
    for (const snap of tryThrows) tryMayThrow = mergeOptionalFacts(tryMayThrow, snap)
    return { tryMayThrow, tryExits }
  }

  /**
   * Walk a `TryStatement`, recording pre-exception states only for statements that may throw,
   * capturing nested early-exit (`return`/`throw`) snapshots for `finally`, and isolating
   * post-`try` normal continuation from abnormal/exiting paths.
   * @param stmt - `TryStatement` AST node.
   * @param facts - Active facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkTryStatement(
    stmt: AstNodeLike,
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const preTry = cloneJwtFacts(facts)
    const tryFacts = cloneJwtFacts(facts)
    const { tryMayThrow, tryExits } = this.walkTryBody(stmt.body, tryFacts, isModuleTop, depth, visited)
    const bodyExits = blockAlwaysExits(stmt.body)
    const continuing: JwtFacts[] = bodyExits ? [] : [tryFacts]
    let allPaths = buildTryFinallyBaseline(tryFacts, tryMayThrow, tryExits, bodyExits)
    const exceptBase = tryMayThrow ?? preTry
    for (const handler of stmt.handlers ?? []) {
      const hFacts = cloneJwtFacts(exceptBase)
      this.walkStatements(getBlockStatements(handler.body), hFacts, isModuleTop, depth + 1, visited)
      allPaths = mergeJwtFacts(allPaths, hFacts)
      if (!blockAlwaysExits(handler.body)) continuing.push(hFacts)
    }
    let postNormal = continuing.length > 0 ? cloneJwtFacts(continuing[0]) : undefined
    for (let i = 1; i < continuing.length; i++) postNormal = mergeJwtFacts(postNormal as JwtFacts, continuing[i])
    if (stmt.finalizer) {
      this.walkTryFinally(stmt.finalizer, allPaths, postNormal, facts, isModuleTop, depth, visited)
    } else {
      assignJwtFacts(facts, postNormal ?? allPaths)
    }
  }

  /**
   * Walk a statement list in exact program order with unified depth and cycle guards.
   * @param stmts - Statement AST list.
   * @param facts - Active JWT facts.
   * @param isModuleTop - True when walking module top-level statements.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkStatements(
    stmts: AstNodeLike[],
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (stmt) this.walkSingleStatement(stmt, facts, isModuleTop, depth, visited)
    }
  }

  /**
   * Process an `AssignmentExpression` statement for config binding and subscript mutations.
   * @param stmt - `AssignmentExpression` AST node.
   * @param facts - Active facts.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkAssignmentStatement(stmt: AstNodeLike, facts: JwtFacts, visited: Set<AstNodeLike>): void {
    this.snapshotCallsInExpr(stmt.right, facts, 0, visited)
    if (stmt.left?.type === NODE_IDENT && typeof stmt.left.name === 'string') {
      applyBindingFacts(this.currentCtx, facts, stmt.left.name, stmt.right)
    } else if (stmt.left?.type === NODE_MEMBER) {
      applySubscriptMutation(facts, stmt.left, stmt.right)
    }
  }

  /**
   * Process a `VariableDeclaration` statement (import, `global`, or binding).
   * @param stmt - `VariableDeclaration` AST node.
   * @param facts - Active facts.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkVarDeclStatement(stmt: AstNodeLike, facts: JwtFacts, visited: Set<AstNodeLike>): void {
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
    this.snapshotCallsInExpr(stmt.init, facts, 0, visited)
    applyBindingFacts(this.currentCtx, facts, varName, stmt.init)
  }

  /**
   * Process a `FunctionDefinition` or `ClassDefinition`.
   * Top-level definitions are deferred to pass 2 so they observe final module bindings;
   * nested methods inside a class isolate class-body locals from method lexical scope.
   * @param stmt - Definition AST node.
   * @param facts - Enclosing facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkDefStatement(
    stmt: AstNodeLike,
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const defName = getAstIdName(stmt.id)
    if (defName) {
      invalidateVarFacts(facts, defName)
      facts.shadowedVars.add(defName)
    }
    if (isModuleTop) {
      this.currentCtx.deferredTopDefs.push({ stmt, enclosingClass: stmt.type === NODE_CLASS_DEF })
      return
    }
    const prevExits = this.currentCtx.exitCollectors
    const prevThrows = this.currentCtx.throwCollectors
    this.currentCtx.exitCollectors = []
    this.currentCtx.throwCollectors = []
    try {
      if (stmt.type === NODE_CLASS_DEF) {
        const clsFacts = cloneJwtFacts(facts)
        for (const member of getBlockStatements(stmt.body)) {
          if (member?.type === NODE_FUNC_DEF) {
            this.walkDefStatement(member, facts, false, depth + 1, visited)
          } else if (member) {
            this.walkSingleStatement(member, clsFacts, false, depth + 1, visited)
          }
        }
        return
      }
      const nested = cloneJwtFacts(facts)
      preShadowFunctionLocals(stmt, nested)
      this.walkStatements(getBlockStatements(stmt.body), nested, false, depth + 1, visited)
    } finally {
      this.currentCtx.exitCollectors = prevExits
      this.currentCtx.throwCollectors = prevThrows
    }
  }

  /**
   * Record a pre-exception snapshot when `stmt` may throw inside an active `try` body.
   * @param stmt - Statement AST node.
   * @param facts - Active facts before `stmt`.
   * @returns {void}
   */
  private recordThrowIfNeeded(stmt: AstNodeLike, facts: JwtFacts): void {
    if (this.currentCtx.throwCollectors.length > 0 && stmtMayThrow(stmt, facts)) this.recordThrowState(facts)
  }

  /**
   * Dispatch a single AST statement node with unified depth and cycle guards.
   * @param stmt - Statement AST node.
   * @param facts - Active JWT facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkSingleStatement(
    stmt: AstNodeLike,
    facts: JwtFacts,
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
      this.walkAssignmentStatement(stmt, facts, visited)
    } else if (stmt.type === NODE_VAR_DECL) {
      this.recordThrowIfNeeded(stmt, facts)
      this.walkVarDeclStatement(stmt, facts, visited)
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
   * Record an early-exit (`return`/`throw`) snapshot and optional pre/post throw snapshots.
   * @param stmt - `ReturnStatement` or `ThrowStatement` AST node.
   * @param facts - Active facts.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkExitStatement(stmt: AstNodeLike, facts: JwtFacts, visited: Set<AstNodeLike>): void {
    const isThrow = stmt.type === 'ThrowStatement'
    if (isThrow) this.recordThrowState(facts)
    this.snapshotCallsInExpr(stmt.argument, facts, 0, visited)
    if (isThrow) this.recordThrowState(facts)
    const collectors = this.currentCtx.exitCollectors
    if (collectors.length > 0) collectors[collectors.length - 1].push(cloneJwtFacts(facts))
  }

  /**
   * Handle expression, return, throw, and loop statements conservatively.
   * @param stmt - Statement AST node.
   * @param facts - Active facts.
   * @param isModuleTop - True when at module top level.
   * @param depth - Current statement recursion depth.
   * @param visited - Path-level cycle guard set.
   * @returns {void}
   */
  private walkFallbackStatement(
    stmt: AstNodeLike,
    facts: JwtFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (stmt.type === 'ExpressionStatement') {
      this.recordThrowIfNeeded(stmt, facts)
      this.snapshotCallsInExpr(stmt.expression, facts, 0, visited)
    } else if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') {
      this.walkExitStatement(stmt, facts, visited)
    } else if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
      const header = stmt.right ?? stmt.test
      if (!isNonThrowingExpr(header)) this.recordThrowState(facts)
      this.snapshotCallsInExpr(header, facts, 0, visited)
      const loopFacts = cloneJwtFacts(facts)
      this.walkStatements(getBlockStatements(stmt.body), loopFacts, isModuleTop, depth + 1, visited)
      assignJwtFacts(facts, mergeJwtFacts(facts, loopFacts))
    }
  }

  /**
   * Prepare entrypoints and taint sources matching YASA's standalone Python taint model.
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
   * Partition rule-config entrypoints into function-call and file-level descriptors.
   * @param ruleConfigEntryPoints - Entrypoints loaded from rule config.
   * @param funCallEntryPoints - Output function-call descriptors.
   * @param fileEntryPoints - Output file-level descriptors.
   * @returns {void}
   */
  private collectRuleConfigEntryPoints(
    ruleConfigEntryPoints: any[],
    funCallEntryPoints: any[],
    fileEntryPoints: any[]
  ): void {
    for (const entrypoint of ruleConfigEntryPoints) {
      if (entrypoint.functionName) {
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.filePath = entrypoint.filePath
        ep.functionName = entrypoint.functionName
        ep.attribute = entrypoint.attribute
        ep.funcLocStart = entrypoint.funcLocStart
        ep.funcLocEnd = entrypoint.funcLocEnd
        funCallEntryPoints.push(ep)
      } else {
        const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        ep.filePath = entrypoint.filePath
        ep.attribute = entrypoint.attribute
        fileEntryPoints.push(ep)
      }
    }
  }

  /**
   * Resolve function-call entrypoint descriptors to analyzer function closures.
   * @param funCallEntryPoints - Function-call descriptors.
   * @param moduleManager - Module manager.
   * @param dir - Project root directory.
   * @returns {void}
   */
  private resolveFunCallEntryPoints(funCallEntryPoints: any[], moduleManager: any, dir: any): void {
    const fclosIndex = buildFclosIndex(moduleManager, dir, extractRelativePath)
    let unmatched = 0
    for (const epDesc of funCallEntryPoints) {
      let valFuncs = lookupFclos(fclosIndex, epDesc.filePath, epDesc.functionName)
      if (lodash.isEmpty(valFuncs)) {
        unmatched++
        continue
      }
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast?.fdef)
      valFuncs = filterByEntryPointLoc(
        valFuncs.filter((value: any) => value?.ast?.node != null),
        epDesc
      )
      for (const valFunc of valFuncs) {
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.filePath = epDesc.filePath
        ep.functionName = epDesc.functionName
        ep.attribute = epDesc.attribute
        ep.entryPointSymVal = valFunc
        ep.scopeVal = valFunc.parent
        if (!hasEntryPoint(this.entryPoints, ep)) this.entryPoints.push(ep)
      }
    }
    if (unmatched > 0) logger.info(`${unmatched} entrypoints unmatched`)
  }

  /**
   * Resolve file-level entrypoint descriptors to analyzer compile-unit scopes.
   * @param fileEntryPoints - File-level descriptors.
   * @param analyzer - Python analyzer instance.
   * @param fileManager - File manager map.
   * @returns {void}
   */
  private resolveFileEntryPoints(fileEntryPoints: any[], analyzer: any, fileManager: any): void {
    for (const epDesc of fileEntryPoints) {
      const fullPath = `${Config.maindir}${epDesc.filePath}`.replace('//', '/')
      const fileUuid = fileManager[fullPath]
      const file = analyzer.symbolTable.get(fileUuid)
      if (file?.ast?.node?.type === 'CompileUnit') {
        const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        ep.scopeVal = file
        ep.argValues = undefined
        ep.functionName = undefined
        ep.filePath = file?.ast?.node?.sourcefile || file?.ast?.node?.loc?.sourcefile
        ep.attribute = epDesc.attribute
        ep.packageName = undefined
        ep.entryPointSymVal = file
        if (!hasEntryPoint(this.entryPoints, ep)) this.entryPoints.push(ep)
      }
    }
  }

  /**
   * Introduce rule-configured function-argument taint sources and evaluate CWE-347 JWT sinks.
   * @param analyzer - Python analyzer instance.
   * @param scope - Current scope.
   * @param node - `CallExpression` AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload with `fclos` and `callInfo`.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkJwtSink(node, fclos, callInfo, state)
  }

  /**
   * Evaluate a call expression against verified Python JWT decoding APIs.
   * @param node - `CallExpression` AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call info.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkJwtSink(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    if (!hasStrictFourCoordLoc(node?.loc) || !isNotLocalJwtSymbol(fclos)) return
    const snapshot = this.callSnapshots.get(node)
    if (!snapshot) return
    const sink = resolveJwtSink(node, snapshot)
    if (!sink) return
    const slots = resolveLogicalCallSlots(node, callInfo, sink.tokenKwNames, snapshot)
    if (slots.hasConflict || slots.tokenStaticLiteral) return
    const violations = evaluateJwtSinkViolations(sink, slots.cfg)
    if (violations.length === 0 || slots.tokenCandidates.length === 0) return
    for (const hit of violations) {
      this.reportTaintedCandidates(node, fclos, slots.tokenCandidates, hit.sinkRule, hit.description, state)
    }
  }

  /**
   * Emit deduplicated CWE-347 findings for tainted token candidates.
   * @param node - Sink `CallExpression` AST node.
   * @param fclos - Callee symbolic value.
   * @param candidates - Symbolic values representing the JWT token argument.
   * @param sinkRule - Canonical sink rule ID.
   * @param description - Finding description.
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

    const ruleName = `${sinkRule}\nSINK Attribute: ${CWE_347}`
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
      finding.issuecause = sinkRule
      finding.cwe = CWE_347
      const siteKey = buildReportedSiteKey(finding, node, sinkRule)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = PythonJwtTaintChecker

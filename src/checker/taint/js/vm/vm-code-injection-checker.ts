const fs = require('fs')
const lodash = require('lodash')
const TaintChecker = require('../../taint-checker')
const IntroduceTaint = require('../../common-kit/source-util')
const IntroduceTaintForJs = require('../source-util-for-egg')
const SanitizerChecker = require('../../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../../common/output/taint-output-strategy')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../../util/constant')
const commonUtil = require('../../../../util/common-util')
const loader = require('../../../../util/loader')
const config = require('../../../../config')
const { getOrBuildCallInfo } = require('../../common-kit/call-info-util')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const fullCallGraphFileEntryPoint = require('../../../common/full-callgraph-file-entrypoint')

const CHECKER_ID = 'taint_flow_js_vm_code_injection'
const DEFAULT_TAINT_TAG = 'EXPRESS_INPUT'
const SUPPORTED_TAINT_TAGS = ['EXPRESS_INPUT', 'JS_INPUT', 'EGG_INPUT']
const CWE_PRIMARY = 'CWE-94'
const SINK_ATTRIBUTE_STR = 'CWE-94,CWE-95'
const MAX_AST_DEPTH = 32
const MAX_SCAN_DEPTH = 64

const CAT_DIRECT_CODE = 'direct-code' as const
const CAT_DYNAMIC_FUNCTION = 'dynamic-function' as const
const CAT_EVAL_CALL = 'eval-call' as const
const RULE_VM_SCRIPT = 'js.vm.Script'
const API_VM_SCRIPT = 'vm.Script'
const RULE_DYNAMIC_FUNCTION = 'js.dynamic.Function'
const RULE_DYNAMIC_EVAL = 'js.dynamic.eval'

const VM_MODULE_SPECS = new Set(['vm', 'node:vm'])
const VM_CODE_METHODS = new Set(['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction'])
const VM_SCRIPT_CTOR = 'Script'
const GLOBAL_CONTAINERS = new Set(['globalThis', 'global'])
const SAFE_VALUE_BUILTINS = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean'])
const SHADOWABLE_GLOBALS = new Set([
  'Function',
  'eval',
  'require',
  'globalThis',
  'global',
  'Number',
  'parseInt',
  'parseFloat',
  'Boolean',
  'RegExp',
  'Set',
  'Array',
])
const ARRAY_MUTATORS = new Set(['push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin'])
const SET_MUTATORS = new Set(['add', 'delete', 'clear'])
const SKIP_AST_KEYS = new Set(['loc', '_meta', 'parent', 'tokens', 'comments'])
const COPY_CLONE_TAG_REGEX = /<(?:copied|cloned|nested)_[^>]*>/g
const RAW_REGEX_LITERAL_RE = /^\/(.+)\/([a-zA-Z]*)$/
const ALLOWED_REGEX_FLAGS = new Set(['i', 'u'])
const APPROVED_CHAR_RANGES = new Set(['a-z', 'A-Z', '0-9'])
const APPROVED_CLASS_SINGLES = new Set(['_', '-'])
const APPROVED_CLASS_ESCAPES = new Set(['w', 'd', '-'])

const DEFAULT_EXPRESS_SOURCES = [
  'req.query',
  'req.params',
  'req.body',
  'req.headers',
  'req.cookies',
  'req.url',
  'req.path',
  'req.originalUrl',
  'req.get',
  'request.query',
  'request.params',
  'request.body',
  'request.headers',
  'request.cookies',
  'request.url',
]

type VmMethodName = 'runInThisContext' | 'runInNewContext' | 'runInContext' | 'compileFunction'
type CodeCategory =
  | typeof CAT_DIRECT_CODE
  | 'template-literal'
  | 'string-concat'
  | typeof CAT_DYNAMIC_FUNCTION
  | typeof CAT_EVAL_CALL
type AllowlistKind = 'array' | 'set'

interface AstLocPoint {
  line?: number
  column?: number
}

interface AstLocLike {
  sourcefile?: string
  start?: AstLocPoint
  end?: AstLocPoint
}

interface ObjectPropLike {
  type?: string
  key?: AstNodeLike
  value?: AstNodeLike
}

interface SwitchCaseLike {
  test?: AstNodeLike | null
  consequent?: AstNodeLike[]
  body?: AstNodeLike | AstNodeLike[]
}

interface CatchHandlerLike {
  body?: AstNodeLike | AstNodeLike[]
  param?: AstNodeLike
  parameter?: AstNodeLike[]
}

interface AstNodeLike {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  literalType?: string | null
  computed?: boolean
  id?: AstNodeLike | null
  init?: AstNodeLike | null
  update?: AstNodeLike | null
  left?: AstNodeLike
  right?: AstNodeLike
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
  properties?: ObjectPropLike[]
  parameters?: Array<{ id?: AstNodeLike; left?: AstNodeLike }>
  body?: AstNodeLike | AstNodeLike[]
  handlers?: CatchHandlerLike[]
  finalizer?: AstNodeLike | AstNodeLike[]
  cases?: SwitchCaseLike[]
  discriminant?: AstNodeLike
  expression?: AstNodeLike
  from?: AstNodeLike | null
  varType?: AstNodeLike | null
  loc?: AstLocLike
  _meta?: { nodehash?: string }
  [key: string]: unknown
}

interface SymbolicValueLike {
  qid?: string
  sid?: string
  vtype?: string
  taint?: {
    isTaintedRec?: boolean
    getFirstTrace?: () => unknown
  }
}

interface CallArgLike {
  index: number
  value?: unknown
  kind?: string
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

interface FrozenCodeBinding {
  safe: boolean
  category: CodeCategory
  isLiteral: boolean
}

interface AllowlistInfo {
  id: string
  kind: AllowlistKind
  stable: boolean
}

interface ScopeFacts {
  scopeId: number
  vmNamespaces: Set<string>
  vmFuncs: Map<string, VmMethodName>
  vmScriptCtors: Set<string>
  vmTempModules: Set<string>
  shadowedGlobals: Set<string>
  safeValueVars: Set<string>
  frozenBindings: Map<string, FrozenCodeBinding>
  allowlists: Map<string, AllowlistInfo>
  allowlistAliases: Map<string, Set<string>>
  safeRegexVars: Map<string, boolean>
}

interface CallSiteSnapshot {
  vmNamespaces: Set<string>
  vmFuncs: Map<string, VmMethodName>
  vmScriptCtors: Set<string>
  shadowedGlobals: Set<string>
  safeValueVars: Set<string>
  frozenBindings: Map<string, FrozenCodeBinding>
  allowlists: Map<string, AllowlistInfo>
  safeRegexVars: Map<string, boolean>
}

interface GuardEffect {
  posSafe: Set<string>
  negSafe: Set<string>
}

interface SinkMatch {
  sinkRule: string
  apiName: string
  checkAllArgs: boolean
  defaultCategory: CodeCategory
}

interface AllowlistScanState {
  unstable: Set<string>
  truncated: boolean
}

interface FileIndexContext {
  sourcefile: string
  sourceLines: string[] | undefined
  snapshots: WeakMap<AstNodeLike, CallSiteSnapshot>
  unstableIds: Set<string>
  moduleTruncated: boolean
  nextScopeId: number
}

interface EntryPointLike {
  type?: string
  filePath?: string
  functionName?: string
  attribute?: string
}

/**
 * Verify that an AST location has a non-empty sourcefile and four ordered finite integers.
 * Rejects negative lines/columns, fractional coordinates, and inverted end-before-start spans.
 * @param loc - AST location metadata.
 * @returns {boolean} True when all four coordinates and sourcefile are strictly valid.
 */
function hasStrictFourCoordLoc(loc: AstLocLike | undefined): boolean {
  if (!loc || typeof loc.sourcefile !== 'string' || loc.sourcefile.length === 0) return false
  const sLine = loc.start?.line
  const sCol = loc.start?.column
  const eLine = loc.end?.line
  const eCol = loc.end?.column
  if (!Number.isInteger(sLine) || !Number.isInteger(sCol) || !Number.isInteger(eLine) || !Number.isInteger(eCol)) {
    return false
  }
  const sl = sLine as number
  const sc = sCol as number
  const el = eLine as number
  const ec = eCol as number
  if (sl < 1 || el < 1 || sc < 0 || ec < 0) return false
  return el > sl || (el === sl && ec >= sc)
}

/**
 * Build a stable logical deduplication key for an analyzer entrypoint object.
 * @param ep - Entrypoint descriptor.
 * @returns {string} Canonical string key.
 */
function getEntryPointKey(ep: EntryPointLike): string {
  const file = String(ep.filePath ?? '')
    .replace(/\\/g, '/')
    .toLowerCase()
  return `${ep.type ?? ''}|${file}|${ep.functionName ?? ''}|${ep.attribute ?? ''}`
}

/**
 * Create an empty lexical scope fact table.
 * @param scopeId - Unique scope identifier for allowlist isolation.
 * @returns {ScopeFacts} Fresh empty scope state.
 */
function createEmptyScopeFacts(scopeId: number): ScopeFacts {
  return {
    scopeId,
    vmNamespaces: new Set(),
    vmFuncs: new Map(),
    vmScriptCtors: new Set(),
    vmTempModules: new Set(),
    shadowedGlobals: new Set(),
    safeValueVars: new Set(),
    frozenBindings: new Map(),
    allowlists: new Map(),
    allowlistAliases: new Map(),
    safeRegexVars: new Map(),
  }
}

/**
 * Clone a lexical scope fact table for nested block or branch analysis.
 * @param facts - Parent scope state.
 * @param nextScopeId - Optional scope identifier override for a new lexical frame.
 * @returns {ScopeFacts} Cloned scope state.
 */
function cloneScopeFacts(facts: ScopeFacts, nextScopeId?: number): ScopeFacts {
  const aliasCopy = new Map<string, Set<string>>()
  for (const [key, group] of facts.allowlistAliases.entries()) {
    aliasCopy.set(key, new Set(group))
  }
  return {
    scopeId: nextScopeId ?? facts.scopeId,
    vmNamespaces: new Set(facts.vmNamespaces),
    vmFuncs: new Map(facts.vmFuncs),
    vmScriptCtors: new Set(facts.vmScriptCtors),
    vmTempModules: new Set(facts.vmTempModules),
    shadowedGlobals: new Set(facts.shadowedGlobals),
    safeValueVars: new Set(facts.safeValueVars),
    frozenBindings: new Map(facts.frozenBindings),
    allowlists: new Map(facts.allowlists),
    allowlistAliases: aliasCopy,
    safeRegexVars: new Map(facts.safeRegexVars),
  }
}

/**
 * Build an immutable call-site snapshot from active lexical scope facts.
 * @param facts - Active lexical scope state.
 * @returns {CallSiteSnapshot} Frozen call-site snapshot.
 */
function snapshotFacts(facts: ScopeFacts): CallSiteSnapshot {
  return {
    vmNamespaces: new Set(facts.vmNamespaces),
    vmFuncs: new Map(facts.vmFuncs),
    vmScriptCtors: new Set(facts.vmScriptCtors),
    shadowedGlobals: new Set(facts.shadowedGlobals),
    safeValueVars: new Set(facts.safeValueVars),
    frozenBindings: new Map(facts.frozenBindings),
    allowlists: new Map(facts.allowlists),
    safeRegexVars: new Map(facts.safeRegexVars),
  }
}

/**
 * Intersect two boolean maps, retaining entries that are true in both maps.
 * @param left - Left branch boolean map.
 * @param right - Right branch boolean map.
 * @returns {Map<string, boolean>} Conservative intersection map.
 */
function intersectTrueMaps(left: Map<string, boolean>, right: Map<string, boolean>): Map<string, boolean> {
  const out = new Map<string, boolean>()
  for (const [name, lSafe] of left.entries()) {
    if (lSafe && right.get(name) === true) out.set(name, true)
  }
  return out
}

/**
 * Merge two branch maps of frozen code bindings conservatively.
 * @param left - Left branch bindings.
 * @param right - Right branch bindings.
 * @returns {Map<string, FrozenCodeBinding>} Merged binding map.
 */
function mergeFrozenBindings(
  left: Map<string, FrozenCodeBinding>,
  right: Map<string, FrozenCodeBinding>
): Map<string, FrozenCodeBinding> {
  const merged = new Map<string, FrozenCodeBinding>()
  for (const [name, lVal] of left.entries()) {
    const rVal = right.get(name)
    if (!rVal) continue
    if (lVal.safe && rVal.safe) {
      merged.set(name, lVal)
    } else {
      merged.set(name, {
        safe: false,
        category: lVal.safe ? rVal.category : lVal.category,
        isLiteral: lVal.isLiteral && rVal.isLiteral,
      })
    }
  }
  return merged
}

/**
 * Union alias target sets from two branches so conditional aliases invalidate all candidates.
 * @param left - Left branch alias map.
 * @param right - Right branch alias map.
 * @returns {Map<string, Set<string>>} Merged alias graph map.
 */
function mergeAllowlistAliases(
  left: Map<string, Set<string>>,
  right: Map<string, Set<string>>
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  const keys = new Set([...left.keys(), ...right.keys()])
  for (const key of keys) {
    const union = new Set<string>([key])
    for (const item of left.get(key) ?? []) union.add(item)
    for (const item of right.get(key) ?? []) union.add(item)
    out.set(key, union)
  }
  return out
}

/**
 * Merge two branch maps of allowlist stability conservatively.
 * @param base - Pre-branch allowlist map.
 * @param left - Left branch allowlist map.
 * @param right - Right branch allowlist map.
 * @returns {Map<string, AllowlistInfo>} Merged allowlist map.
 */
function mergeAllowlistStates(
  base: Map<string, AllowlistInfo>,
  left: Map<string, AllowlistInfo>,
  right: Map<string, AllowlistInfo>
): Map<string, AllowlistInfo> {
  const out = new Map(base)
  for (const [name, info] of base.entries()) {
    const lInfo = left.get(name)
    const rInfo = right.get(name)
    const sameId = lInfo?.id === info.id && rInfo?.id === info.id
    if (!sameId || lInfo?.stable !== true || rInfo?.stable !== true) {
      out.set(name, { id: info.id, kind: info.kind, stable: false })
    }
  }
  return out
}

/**
 * Intersect two maps of `vm` helper bindings with identical target method names.
 * @param left - Left branch method map.
 * @param right - Right branch method map.
 * @returns {Map<string, VmMethodName>} Common bindings map.
 */
function intersectVmFuncMaps(
  left: Map<string, VmMethodName>,
  right: Map<string, VmMethodName>
): Map<string, VmMethodName> {
  const out = new Map<string, VmMethodName>()
  for (const [name, method] of left.entries()) {
    if (right.get(name) === method) out.set(name, method)
  }
  return out
}

/**
 * Merge two branch scope states conservatively (union shadows/mutations/aliases, intersect safety).
 * @param base - Scope before branching.
 * @param left - Scope after first branch.
 * @param right - Scope after second branch.
 * @returns {ScopeFacts} Merged post-branch scope state.
 */
function mergeBranchFacts(base: ScopeFacts, left: ScopeFacts, right: ScopeFacts): ScopeFacts {
  const merged = cloneScopeFacts(base)
  merged.shadowedGlobals = new Set([...merged.shadowedGlobals, ...left.shadowedGlobals, ...right.shadowedGlobals])
  merged.safeValueVars = new Set([...left.safeValueVars].filter((name) => right.safeValueVars.has(name)))
  merged.frozenBindings = mergeFrozenBindings(left.frozenBindings, right.frozenBindings)
  merged.allowlists = mergeAllowlistStates(merged.allowlists, left.allowlists, right.allowlists)
  merged.allowlistAliases = mergeAllowlistAliases(left.allowlistAliases, right.allowlistAliases)
  merged.safeRegexVars = intersectTrueMaps(left.safeRegexVars, right.safeRegexVars)
  merged.vmNamespaces = new Set([...left.vmNamespaces].filter((n) => right.vmNamespaces.has(n)))
  merged.vmScriptCtors = new Set([...left.vmScriptCtors].filter((n) => right.vmScriptCtors.has(n)))
  merged.vmFuncs = intersectVmFuncMaps(left.vmFuncs, right.vmFuncs)
  return merged
}

/**
 * Invalidate an allowlist variable and every alias sharing its underlying collection.
 * @param facts - Active lexical scope state.
 * @param name - Identifier being mutated or reassigned.
 * @returns {void}
 */
function invalidateAllowlistAliasGroup(facts: ScopeFacts, name: string): void {
  const group = facts.allowlistAliases.get(name)
  const targets = group ? [...group] : [name]
  for (const target of targets) {
    const info = facts.allowlists.get(target)
    if (info) facts.allowlists.set(target, { id: info.id, kind: info.kind, stable: false })
  }
}

/**
 * Detach an identifier from its current allowlist alias group without invalidating the old target.
 * @param facts - Active lexical scope state.
 * @param name - Identifier being unconditionally rebound to a new value.
 * @returns {void}
 */
function detachAllowlistAlias(facts: ScopeFacts, name: string): void {
  const group = facts.allowlistAliases.get(name)
  if (!group) return
  group.delete(name)
  facts.allowlistAliases.delete(name)
}

/**
 * Link two allowlist variable names into the same alias invalidation group.
 * @param facts - Active lexical scope state.
 * @param source - Source allowlist identifier.
 * @param target - Newly aliased identifier.
 * @returns {void}
 */
function linkAllowlistAlias(facts: ScopeFacts, source: string, target: string): void {
  const existing = facts.allowlistAliases.get(source) ?? new Set<string>([source])
  existing.add(target)
  for (const member of existing) {
    facts.allowlistAliases.set(member, existing)
  }
}

/**
 * Remove any existing provenance or safety facts when an identifier is rebound or shadowed.
 * @param facts - Active lexical scope state.
 * @param name - Identifier being declared or reassigned.
 * @param isShadowingDecl - True for declarations or parameters that shadow outer globals.
 * @param detachAliasOnly - True for unconditional rebinding that detaches rather than mutates.
 * @returns {void}
 */
function clearIdentifierFacts(
  facts: ScopeFacts,
  name: string,
  isShadowingDecl: boolean,
  detachAliasOnly = false
): void {
  facts.vmNamespaces.delete(name)
  facts.vmFuncs.delete(name)
  facts.vmScriptCtors.delete(name)
  facts.vmTempModules.delete(name)
  facts.safeValueVars.delete(name)
  facts.frozenBindings.delete(name)
  facts.safeRegexVars.delete(name)
  if (detachAliasOnly) {
    detachAllowlistAlias(facts, name)
    facts.allowlists.delete(name)
  } else {
    invalidateAllowlistAliasGroup(facts, name)
  }
  if (isShadowingDecl && SHADOWABLE_GLOBALS.has(name)) {
    facts.shadowedGlobals.add(name)
  }
}

/**
 * Extract the string value of a string Literal node.
 * @param node - AST node.
 * @returns {string | undefined} String literal value or undefined.
 */
function getStringLiteral(node: AstNodeLike | undefined | null): string | undefined {
  if (!node || node.type !== 'Literal' || typeof node.value !== 'string') return undefined
  return node.value
}

/**
 * Check whether an AST node is a primitive literal (string, number, boolean, null).
 * @param node - AST node.
 * @returns {boolean} True for primitive literals.
 */
function isPrimitiveLiteral(node: AstNodeLike | undefined | null): boolean {
  if (!node || node.type !== 'Literal') return false
  return (
    typeof node.value === 'string' ||
    typeof node.value === 'number' ||
    typeof node.value === 'boolean' ||
    node.value === null
  )
}

/**
 * Extract the property name from a MemberAccess property node.
 * @param node - MemberAccess AST node.
 * @returns {string | undefined} Property name when statically known.
 */
function getMemberPropertyName(node: AstNodeLike | undefined | null): string | undefined {
  if (!node || node.type !== 'MemberAccess' || !node.property) return undefined
  if (node.computed) return getStringLiteral(node.property)
  if (node.property.type === 'Identifier' && typeof node.property.name === 'string') {
    return node.property.name
  }
  return undefined
}

/**
 * Check whether a CallExpression is unshadowed `require('vm')` or `require('node:vm')`.
 * @param node - AST node.
 * @param shadowedGlobals - Shadowed global identifier set.
 * @returns {boolean} True for genuine Node.js `vm` CommonJS require calls.
 */
function isVmRequireCall(node: AstNodeLike | undefined | null, shadowedGlobals: Set<string>): boolean {
  if (!node || node.type !== 'CallExpression') return false
  if (node.callee?.type !== 'Identifier' || node.callee.name !== 'require') return false
  if (shadowedGlobals.has('require')) return false
  const spec = getStringLiteral(node.arguments?.[0])
  return Boolean(spec && VM_MODULE_SPECS.has(spec))
}

/**
 * Check whether an ImportExpression targets `vm` or `node:vm`.
 * @param node - AST node.
 * @returns {boolean} True for Node.js `vm` ESM imports.
 */
function isVmImportExpr(node: AstNodeLike | undefined | null): boolean {
  if (!node || node.type !== 'ImportExpression') return false
  const spec = getStringLiteral(node.from)
  return Boolean(spec && VM_MODULE_SPECS.has(spec))
}

/**
 * Determine whether an AST node is a direct static reference to the `vm` module object.
 * @param node - AST node.
 * @param facts - Active lexical scope state.
 * @returns {boolean} True when the expression resolves to the `vm` module namespace.
 */
function isVmNamespaceRef(node: AstNodeLike | undefined | null, facts: ScopeFacts): boolean {
  if (!node) return false
  if (isVmRequireCall(node, facts.shadowedGlobals) || isVmImportExpr(node)) return true
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return facts.vmNamespaces.has(node.name) || facts.vmTempModules.has(node.name)
  }
  return false
}

/**
 * Extract string value from an object literal property key when static.
 * @param key - ObjectProperty key node.
 * @returns {string | undefined} Key string value.
 */
function getStaticPropKey(key: AstNodeLike | undefined): string | undefined {
  if (!key) return undefined
  if (key.type === 'Identifier' && typeof key.name === 'string') return key.name
  if (key.type === 'Literal' && (typeof key.value === 'string' || typeof key.value === 'number')) {
    return String(key.value)
  }
  return undefined
}

/**
 * Extract ordered elements from a static array literal (supporting YASA's ArrayType ObjectExpression).
 * @param node - ArrayExpression or ObjectExpression AST node.
 * @returns {AstNodeLike[] | undefined} Contiguous positional element list or undefined.
 */
function extractStaticArrayElements(node: AstNodeLike | undefined | null): AstNodeLike[] | undefined {
  if (!node) return undefined
  if (node.type === 'ArrayExpression' && Array.isArray(node.elements)) return node.elements
  if (node.type === 'ObjectExpression' && Array.isArray(node.properties)) {
    const out: AstNodeLike[] = []
    for (let i = 0; i < node.properties.length; i++) {
      const prop = node.properties[i]
      if (getStaticPropKey(prop.key) !== String(i) || !prop.value) return undefined
      out.push(prop.value)
    }
    return out
  }
  return undefined
}

/**
 * Expand static inline SpreadElement arguments into positional AST argument slots.
 * Returns `hasDynamicSpread: true` when any spread argument cannot be expanded statically.
 * @param astArgs - Raw AST argument nodes from a CallExpression or NewExpression.
 * @returns {{ args: AstNodeLike[]; hasDynamicSpread: boolean }} Expanded positional args and status.
 */
function expandStaticSpreadArgs(astArgs: AstNodeLike[]): { args: AstNodeLike[]; hasDynamicSpread: boolean } {
  const expanded: AstNodeLike[] = []
  for (const arg of astArgs) {
    if (arg?.type !== 'SpreadElement') {
      expanded.push(arg)
      continue
    }
    const items = extractStaticArrayElements(arg.argument)
    if (!items) return { args: expanded, hasDynamicSpread: true }
    expanded.push(...items)
  }
  return { args: expanded, hasDynamicSpread: false }
}

/**
 * Check whether an AST node represents a static array literal of string literals.
 * @param node - AST node.
 * @param varType - Optional VariableDeclaration varType annotation.
 * @returns {boolean} True when node is an array literal whose elements are all string literals.
 */
function isStaticStringArray(node: AstNodeLike | undefined | null, varType?: AstNodeLike | null): boolean {
  if (!node) return false
  if (node.type === 'ObjectExpression' && varType?.type !== 'ArrayType') return false
  const elems = extractStaticArrayElements(node)
  return Boolean(elems && elems.length > 0 && elems.every((el) => typeof getStringLiteral(el) === 'string'))
}

/**
 * Check whether an AST node is `new Set(['a', 'b'])` with unshadowed `Set`.
 * @param node - AST node.
 * @param facts - Active lexical scope state.
 * @returns {boolean} True when node creates a Set strictly from static string literals.
 */
function isStaticStringSet(node: AstNodeLike | undefined | null, facts: ScopeFacts): boolean {
  if (!node || node.type !== 'NewExpression') return false
  if (node.callee?.type !== 'Identifier' || node.callee.name !== 'Set') return false
  if (facts.shadowedGlobals.has('Set')) return false
  const elems = extractStaticArrayElements(node.arguments?.[0])
  return Boolean(elems && elems.length > 0 && elems.every((el) => typeof getStringLiteral(el) === 'string'))
}

/**
 * Slice the raw source text for a single-line AST node.
 * @param sourceLines - Cached lines of the source file (1-indexed via loc.start.line).
 * @param loc - Node location.
 * @returns {string | undefined} Raw source substring or undefined when unavailable.
 */
function getRawSourceSlice(sourceLines: string[] | undefined, loc: AstLocLike | undefined): string | undefined {
  if (!sourceLines || !hasStrictFourCoordLoc(loc)) return undefined
  const sLine = (loc?.start?.line ?? 1) - 1
  const eLine = (loc?.end?.line ?? 1) - 1
  const sCol = (loc?.start?.column ?? 1) - 1
  const eCol = (loc?.end?.column ?? 1) - 1
  if (sLine < 0 || eLine >= sourceLines.length || sLine !== eLine) return undefined
  const lineText = sourceLines[sLine]
  if (typeof lineText !== 'string') return undefined
  const slice = lineText.slice(Math.max(0, sCol), Math.min(lineText.length, eCol))
  return slice.length > 0 ? slice : undefined
}

/**
 * Detect whether a variable declaration starts with `var` in source text.
 * @param sourceLines - Cached lines of the source file.
 * @param decl - VariableDeclaration AST node.
 * @returns {boolean} True when source text confirms a `var` declaration.
 */
function isSourceVarDeclaration(sourceLines: string[] | undefined, decl: AstNodeLike): boolean {
  if (!sourceLines || !hasStrictFourCoordLoc(decl.loc)) return false
  const lineIdx = (decl.loc?.start?.line ?? 1) - 1
  if (lineIdx < 0 || lineIdx >= sourceLines.length) return false
  const prefix = sourceLines[lineIdx].slice(0, Math.max(0, (decl.loc?.start?.column ?? 1) - 1))
  return /\bvar\s+$/.test(prefix)
}

/**
 * Consume a single token inside a regex character class `[...]`, rejecting unapproved ranges.
 * @param body - Character class inner text (excluding outer brackets).
 * @param pos - Current parse index inside `body`.
 * @returns {number} Next index after the token, or -1 if disallowed.
 */
function consumeCharClassToken(body: string, pos: number): number {
  if (body[pos] === '\\') {
    return pos + 1 < body.length && APPROVED_CLASS_ESCAPES.has(body[pos + 1]) ? pos + 2 : -1
  }
  if (pos + 2 < body.length && body[pos + 1] === '-') {
    const range = body.slice(pos, pos + 3)
    return APPROVED_CHAR_RANGES.has(range) ? pos + 3 : -1
  }
  return APPROVED_CLASS_SINGLES.has(body[pos]) ? pos + 1 : -1
}

/**
 * Validate the body of a regex character class `[...]` token by token.
 * Rejects negated classes, unapproved ASCII ranges (such as `A-z` or `0-z`), and arbitrary chars.
 * @param inner - Text strictly between `[` and `]`.
 * @returns {boolean} True only when every token is an approved safe range or single character.
 */
function isApprovedCharClass(inner: string): boolean {
  if (!inner || inner.startsWith('^')) return false
  let pos = 0
  while (pos < inner.length) {
    const next = consumeCharClassToken(inner, pos)
    if (next < 0) return false
    pos = next
  }
  return true
}

/**
 * Check whether an optional regex quantifier suffix is a simple bounded quantifier (`+`, `*`, `{n,m}`).
 * @param suffix - Trailing substring between the atom and `$`.
 * @returns {boolean} True when empty or a valid simple quantifier.
 */
function isSimpleQuantifier(suffix: string): boolean {
  if (suffix === '' || suffix === '+' || suffix === '*') return true
  const brace = /^\{(\d+)(?:,(\d*))?\}$/.exec(suffix)
  if (!brace) return false
  const minVal = parseInt(brace[1], 10)
  if (brace[2] === undefined || brace[2] === '') return true
  const maxVal = parseInt(brace[2], 10)
  return maxVal >= minVal
}

/**
 * Validate whether a regex pattern body strictly matches an anchored safe identifier or numeric grammar.
 * Note: character-set validation is a context-dependent sanitization heuristic; allowing identifier tokens
 * still permits referencing in-scope names in JS expression contexts.
 * @param pattern - Regex pattern string without surrounding slashes.
 * @returns {boolean} True when pattern uses only approved anchored safe atoms and quantifiers.
 */
function isStrictSafeRegexPattern(pattern: string): boolean {
  if (!pattern || !pattern.startsWith('^') || !pattern.endsWith('$')) return false
  const core = pattern.slice(1, -1)
  if (core.startsWith('[')) {
    const closeIdx = core.indexOf(']')
    if (closeIdx < 0) return false
    return isApprovedCharClass(core.slice(1, closeIdx)) && isSimpleQuantifier(core.slice(closeIdx + 1))
  }
  if (core.startsWith('\\w') || core.startsWith('\\d')) {
    return isSimpleQuantifier(core.slice(2))
  }
  return false
}

/**
 * Check that every regex flag belongs strictly to the approved stateless flag set (`i`, `u`).
 * Rejects `g`, `y`, `m`, and any unknown flags.
 * @param flags - Regex flags string.
 * @returns {boolean} True when every flag is approved and stateless.
 */
function areRegexFlagsApproved(flags: string): boolean {
  for (const ch of flags) {
    if (!ALLOWED_REGEX_FLAGS.has(ch)) return false
  }
  return true
}

/**
 * Verify a regex literal's raw source text lacks unsafe flags and uses a strictly approved pattern.
 * @param node - Literal AST node representing a regex literal.
 * @param sourceLines - Cached source file lines.
 * @returns {boolean} True when verified safe and stateless.
 */
function isSafeRegexLiteral(node: AstNodeLike, sourceLines: string[] | undefined): boolean {
  const raw = getRawSourceSlice(sourceLines, node.loc)
  if (!raw) return false
  const match = RAW_REGEX_LITERAL_RE.exec(raw.trim())
  if (!match) return false
  const [, body, flags] = match
  return areRegexFlagsApproved(flags) && isStrictSafeRegexPattern(body)
}

/**
 * Verify an unshadowed `new RegExp(pattern, flags?)` constructor uses a safe pattern and stateless flags.
 * @param node - NewExpression AST node.
 * @param facts - Active lexical scope state.
 * @returns {boolean} True when verified safe and stateless.
 */
function isSafeRegExpCtor(node: AstNodeLike, facts: ScopeFacts): boolean {
  if (facts.shadowedGlobals.has('RegExp')) return false
  const pattern = getStringLiteral(node.arguments?.[0])
  if (!pattern || !isStrictSafeRegexPattern(pattern)) return false
  const flagsArg = node.arguments?.[1]
  if (!flagsArg) return true
  const flags = getStringLiteral(flagsArg)
  return typeof flags === 'string' && areRegexFlagsApproved(flags)
}

/**
 * Verify that an AST node represents a safe, non-stateful anchored RegExp literal or constructor.
 * Fails closed when raw source flags cannot be verified or contain disallowed flags.
 * @param node - AST node for regex literal or `new RegExp(...)`.
 * @param facts - Active lexical scope state.
 * @param sourceLines - Cached lines for recovering regex literal flags stripped by UAST.
 * @returns {boolean} True only when pattern and flags are provably safe and stateless.
 */
function isSafeRegexNode(
  node: AstNodeLike | undefined | null,
  facts: ScopeFacts,
  sourceLines: string[] | undefined
): boolean {
  if (!node) return false
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return isSafeRegexLiteral(node, sourceLines)
  }
  if (node.type === 'NewExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'RegExp') {
    return isSafeRegExpCtor(node, facts)
  }
  return false
}

/**
 * Check whether a CallExpression invokes an unshadowed primitive value coercion builtin.
 * @param node - AST node.
 * @param shadowedGlobals - Shadowed global identifier set.
 * @returns {boolean} True for unshadowed `Number`, `parseInt`, `parseFloat`, or `Boolean`.
 */
function isSafeBuiltinCoercionCall(node: AstNodeLike | undefined | null, shadowedGlobals: Set<string>): boolean {
  if (!node || node.type !== 'CallExpression') return false
  const { callee } = node
  if (callee?.type === 'Identifier' && typeof callee.name === 'string') {
    return SAFE_VALUE_BUILTINS.has(callee.name) && !shadowedGlobals.has(callee.name)
  }
  if (callee?.type === 'MemberAccess' && callee.object?.type === 'Identifier') {
    const root = callee.object.name
    const prop = getMemberPropertyName(callee)
    if (typeof root === 'string' && GLOBAL_CONTAINERS.has(root) && !shadowedGlobals.has(root)) {
      return Boolean(prop && SAFE_VALUE_BUILTINS.has(prop))
    }
  }
  return false
}

/**
 * Check whether an expression is provably safe against code injection given scope facts.
 * Fails closed on recursion depth limit or AST cycles.
 * @param node - AST expression node.
 * @param safeValueVars - Identifiers guaranteed to hold safe primitives or guarded strings.
 * @param frozenBindings - Binding-time expression snapshots.
 * @param shadowedGlobals - Locally shadowed global names.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {boolean} True when every operand is provably safe.
 */
function isExpressionSafe(
  node: AstNodeLike | undefined | null,
  safeValueVars: Set<string>,
  frozenBindings: Map<string, FrozenCodeBinding>,
  shadowedGlobals: Set<string>,
  depth = 0,
  visited: Set<AstNodeLike> = new Set()
): boolean {
  if (!node || depth > MAX_AST_DEPTH || visited.has(node)) return false
  if (isPrimitiveLiteral(node)) return true
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return safeValueVars.has(node.name) || frozenBindings.get(node.name)?.safe === true
  }
  if (isSafeBuiltinCoercionCall(node, shadowedGlobals)) return true
  visited.add(node)
  let safe = false
  if (node.type === 'UnaryExpression') {
    safe = isExpressionSafe(node.argument, safeValueVars, frozenBindings, shadowedGlobals, depth + 1, visited)
  } else if (node.type === 'BinaryExpression') {
    safe =
      isExpressionSafe(node.left, safeValueVars, frozenBindings, shadowedGlobals, depth + 1, visited) &&
      isExpressionSafe(node.right, safeValueVars, frozenBindings, shadowedGlobals, depth + 1, visited)
  } else if (node.type === 'ConditionalExpression') {
    safe =
      isExpressionSafe(
        node.consequent as AstNodeLike,
        safeValueVars,
        frozenBindings,
        shadowedGlobals,
        depth + 1,
        visited
      ) &&
      isExpressionSafe(
        node.alternative as AstNodeLike,
        safeValueVars,
        frozenBindings,
        shadowedGlobals,
        depth + 1,
        visited
      )
  }
  visited.delete(node)
  return safe
}

/**
 * Detect the code construction category for diagnostic descriptions.
 * @param node - AST expression node.
 * @param defaultCategory - Fallback category for the sink API.
 * @returns {CodeCategory} Descriptive construction category.
 */
function detectCodeCategory(node: AstNodeLike | undefined | null, defaultCategory: CodeCategory): CodeCategory {
  if (!node) return defaultCategory
  if (node.type === 'BinaryExpression' && node.operator === '+') return 'string-concat'
  if (node.type === 'TemplateLiteral') return 'template-literal'
  return defaultCategory
}

/**
 * Check whether an expression is a single variable guarded by an unmutated allowlist check.
 * @param call - CallExpression AST node.
 * @param facts - Active lexical scope state.
 * @returns {string | undefined} Guarded identifier name when proven safe.
 */
function extractAllowlistGuardVar(call: AstNodeLike, facts: ScopeFacts): string | undefined {
  if (call.type !== 'CallExpression' || call.callee?.type !== 'MemberAccess') return undefined
  const receiver = call.callee.object
  const method = getMemberPropertyName(call.callee)
  const arg0 = call.arguments?.[0]
  if (receiver?.type !== 'Identifier' || typeof receiver.name !== 'string') return undefined
  if (arg0?.type !== 'Identifier' || typeof arg0.name !== 'string') return undefined
  const info = facts.allowlists.get(receiver.name)
  if (!info || !info.stable) return undefined
  if (info.kind === 'array' && method === 'includes') return arg0.name
  if (info.kind === 'set' && method === 'has') return arg0.name
  return undefined
}

/**
 * Check whether an expression is a `regex.test(ident)` guard with a verified safe stateless regex.
 * @param call - CallExpression AST node.
 * @param facts - Active lexical scope state.
 * @param sourceLines - Cached source lines for regex literal flag inspection.
 * @returns {string | undefined} Guarded identifier name when proven safe.
 */
function extractRegexGuardVar(
  call: AstNodeLike,
  facts: ScopeFacts,
  sourceLines: string[] | undefined
): string | undefined {
  if (call.type !== 'CallExpression' || call.callee?.type !== 'MemberAccess') return undefined
  if (getMemberPropertyName(call.callee) !== 'test') return undefined
  const arg0 = call.arguments?.[0]
  if (arg0?.type !== 'Identifier' || typeof arg0.name !== 'string') return undefined
  const receiver = call.callee.object
  if (!receiver) return undefined
  if (receiver.type === 'Identifier' && typeof receiver.name === 'string') {
    return facts.safeRegexVars.get(receiver.name) === true ? arg0.name : undefined
  }
  return isSafeRegexNode(receiver, facts, sourceLines) ? arg0.name : undefined
}

/**
 * Extract strict equality guard (`x === 'lit'` or `'lit' === x` or `x !== 'lit'`).
 * @param expr - BinaryExpression AST node.
 * @returns {GuardEffect} Narrowed safe variables for positive and negative branches.
 */
function extractEqualityGuard(expr: AstNodeLike): GuardEffect {
  const posSafe = new Set<string>()
  const negSafe = new Set<string>()
  const op = expr.operator
  if (op !== '===' && op !== '!==') return { posSafe, negSafe }
  let identName: string | undefined
  if (
    expr.left?.type === 'Identifier' &&
    typeof expr.left.name === 'string' &&
    getStringLiteral(expr.right) !== undefined
  ) {
    identName = expr.left.name
  } else if (
    expr.right?.type === 'Identifier' &&
    typeof expr.right.name === 'string' &&
    getStringLiteral(expr.left) !== undefined
  ) {
    identName = expr.right.name
  }
  if (!identName) return { posSafe, negSafe }
  if (op === '===') posSafe.add(identName)
  else negSafe.add(identName)
  return { posSafe, negSafe }
}

/**
 * Extract branch-narrowing safe variable guards from a conditional test expression.
 * Protected against cyclic ASTs and excessive recursion depth.
 * @param test - Condition AST node.
 * @param facts - Active lexical scope state.
 * @param sourceLines - Cached source lines for regex literal verification.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {GuardEffect} Sets of identifiers narrowed safe in positive/negative branches.
 */
function extractGuardEffect(
  test: AstNodeLike | undefined | null,
  facts: ScopeFacts,
  sourceLines: string[] | undefined,
  depth = 0,
  visited: Set<AstNodeLike> = new Set()
): GuardEffect {
  const empty: GuardEffect = { posSafe: new Set(), negSafe: new Set() }
  if (!test || depth > MAX_AST_DEPTH || visited.has(test)) return empty
  visited.add(test)
  let effect = empty
  const next = depth + 1
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    const inner = extractGuardEffect(test.argument, facts, sourceLines, next, visited)
    effect = { posSafe: inner.negSafe, negSafe: inner.posSafe }
  } else if (test.type === 'BinaryExpression' && test.operator === '&&') {
    const left = extractGuardEffect(test.left, facts, sourceLines, next, visited)
    const right = extractGuardEffect(test.right, facts, sourceLines, next, visited)
    effect = { posSafe: new Set([...left.posSafe, ...right.posSafe]), negSafe: new Set() }
  } else if (test.type === 'BinaryExpression' && test.operator === '||') {
    const left = extractGuardEffect(test.left, facts, sourceLines, next, visited)
    const right = extractGuardEffect(test.right, facts, sourceLines, next, visited)
    effect = {
      posSafe: new Set([...left.posSafe].filter((n) => right.posSafe.has(n))),
      negSafe: new Set([...left.negSafe, ...right.negSafe]),
    }
  } else if (test.type === 'BinaryExpression') {
    effect = extractEqualityGuard(test)
  } else if (test.type === 'CallExpression') {
    const allowVar = extractAllowlistGuardVar(test, facts) ?? extractRegexGuardVar(test, facts, sourceLines)
    if (allowVar) effect = { posSafe: new Set([allowVar]), negSafe: new Set() }
  }
  visited.delete(test)
  return effect
}

/**
 * Check whether a statement list unconditionally terminates control flow.
 * @param stmts - Statements inside a branch.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {boolean} True when control cannot fall through past the branch.
 */
function branchAlwaysTerminates(stmts: AstNodeLike[], depth = 0, visited: Set<AstNodeLike> = new Set()): boolean {
  if (stmts.length === 0 || depth > MAX_AST_DEPTH) return false
  const last = stmts[stmts.length - 1]
  if (!last || visited.has(last)) return false
  if (last.type === 'ReturnStatement' || last.type === 'ThrowStatement') return true
  if (last.type === 'ScopedStatement' && Array.isArray(last.body)) {
    visited.add(last)
    const res = branchAlwaysTerminates(last.body, depth + 1, visited)
    visited.delete(last)
    return res
  }
  return false
}

/**
 * Check whether a switch case clause ends with break, return, or throw.
 * @param stmts - Statements inside the switch case body.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {boolean} True when control cannot fall through to the next case.
 */
function caseTerminatesSwitch(stmts: AstNodeLike[], depth = 0, visited: Set<AstNodeLike> = new Set()): boolean {
  if (stmts.length === 0 || depth > MAX_AST_DEPTH) return false
  const last = stmts[stmts.length - 1]
  if (!last || visited.has(last)) return false
  if (last.type === 'BreakStatement' || last.type === 'ReturnStatement' || last.type === 'ThrowStatement') return true
  if (last.type === 'ScopedStatement' && Array.isArray(last.body)) {
    visited.add(last)
    const res = caseTerminatesSwitch(last.body, depth + 1, visited)
    visited.delete(last)
    return res
  }
  return false
}

/**
 * Convert a statement node or block node into a flat statement array.
 * @param node - Statement or ScopedStatement AST node.
 * @returns {AstNodeLike[]} List of statements.
 */
function toStatementList(node: AstNodeLike | AstNodeLike[] | undefined | null): AstNodeLike[] {
  if (!node) return []
  if (Array.isArray(node)) return node
  if (node.type === 'ScopedStatement' && Array.isArray(node.body)) return node.body
  return [node]
}

/**
 * Extract identifier names declared as catch handler parameters.
 * @param handler - CatchClause AST node.
 * @returns {string[]} Declared catch parameter names.
 */
function getCatchParamNames(handler: CatchHandlerLike): string[] {
  const names: string[] = []
  if (handler.param?.type === 'Identifier' && typeof handler.param.name === 'string') {
    names.push(handler.param.name)
  }
  for (const paramDecl of handler.parameter ?? []) {
    if (paramDecl?.id?.type === 'Identifier' && typeof paramDecl.id.name === 'string') {
      names.push(paramDecl.id.name)
    }
  }
  return names
}

/**
 * Clone a variable-to-allowlist-roots map for branch-sensitive alias tracking.
 * @param src - Source alias root map.
 * @returns {Map<string, Set<string>>} Deep-cloned alias root map.
 */
function cloneAliasRoots(src: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  for (const [name, roots] of src.entries()) out.set(name, new Set(roots))
  return out
}

/**
 * Union two variable-to-allowlist-roots maps conservatively after branches merge.
 * @param left - First branch root map.
 * @param right - Second branch root map.
 * @returns {Map<string, Set<string>>} Merged possible-root map.
 */
function unionAliasRoots(left: Map<string, Set<string>>, right: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  const keys = new Set([...left.keys(), ...right.keys()])
  for (const key of keys) {
    const merged = new Set<string>([...(left.get(key) ?? []), ...(right.get(key) ?? [])])
    if (merged.size > 0) out.set(key, merged)
  }
  return out
}

/**
 * Mark every tracked allowlist root currently reachable through `name` as permanently unstable.
 * @param name - Identifier being mutated or escaping.
 * @param aliasRoots - Current flow-sensitive possible-root map.
 * @param trackedNames - Allowlist root names owned by the current analysis scope.
 * @param unstable - Permanently revoked root set.
 * @returns {void}
 */
function revokeAliasRoots(
  name: string,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  unstable: Set<string>
): void {
  const roots = aliasRoots.get(name)
  if (roots) {
    for (const root of roots) unstable.add(root)
    return
  }
  if (trackedNames.has(name)) unstable.add(name)
}

/**
 * Update possible-root alias mapping for an unconditional identifier rebinding.
 * Detaches `target` from any prior root set when `rhs` is not an alias to a tracked root.
 * @param target - Variable being declared or assigned.
 * @param rhs - Initializer or assignment RHS AST node.
 * @param aliasRoots - Current flow-sensitive possible-root map.
 * @param trackedNames - Tracked root names for the owning scope.
 * @param isFreshLocal - True when declaring a new local binding inside an inner scope.
 * @returns {void}
 */
function updateAliasRootsOnBind(
  target: string,
  rhs: AstNodeLike | null | undefined,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  isFreshLocal: boolean
): void {
  if (rhs?.type === 'Identifier' && typeof rhs.name === 'string' && aliasRoots.has(rhs.name)) {
    aliasRoots.set(target, new Set(aliasRoots.get(rhs.name) as Set<string>))
    return
  }
  if (!isFreshLocal && trackedNames.has(target)) {
    aliasRoots.set(target, new Set([target]))
    return
  }
  aliasRoots.delete(target)
}

/**
 * Apply flow-sensitive allowlist mutation and escaping-argument checks for one CallExpression.
 * @param call - CallExpression AST node.
 * @param aliasRoots - Active possible-root map.
 * @param trackedNames - Tracked root names for the owning scope.
 * @param state - Allowlist scan accumulator.
 * @returns {void}
 */
function checkCallForFlowAllowlistMutation(
  call: AstNodeLike,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState
): void {
  if (call.callee?.type === 'MemberAccess') {
    const objName = call.callee.object?.type === 'Identifier' ? call.callee.object.name : undefined
    const method = getMemberPropertyName(call.callee)
    if (objName && method && (ARRAY_MUTATORS.has(method) || SET_MUTATORS.has(method))) {
      revokeAliasRoots(objName, aliasRoots, trackedNames, state.unstable)
    }
  }
  for (const arg of call.arguments ?? []) {
    if (arg?.type === 'Identifier' && typeof arg.name === 'string') {
      revokeAliasRoots(arg.name, aliasRoots, trackedNames, state.unstable)
    }
  }
}

/**
 * Collect parameter identifier names declared by a FunctionDefinition node.
 * @param fnNode - FunctionDefinition AST node.
 * @returns {Set<string>} Parameter names shadowing outer scope bindings.
 */
function getFunctionParamNames(fnNode: AstNodeLike): Set<string> {
  const names = new Set<string>()
  for (const param of fnNode.parameters ?? []) {
    const pId = param.id ?? param.left
    if (pId?.type === 'Identifier' && typeof pId.name === 'string') names.add(pId.name)
  }
  return names
}

/**
 * Unwrap a single outer ScopedStatement wrapper commonly produced around function bodies.
 * @param body - Raw body node or array.
 * @returns {AstNodeLike[]} Direct body statements.
 */
function unwrapBodyStatements(body: AstNodeLike | AstNodeLike[] | undefined | null): AstNodeLike[] {
  const list = toStatementList(body)
  return list.length === 1 && list[0].type === 'ScopedStatement' ? toStatementList(list[0].body) : list
}

/**
 * Collect direct variable names declared in a statement list.
 * @param stmts - Statement nodes belonging to a single scope.
 * @returns {Set<string>} Variable names declared in that scope.
 */
function collectDirectAllowlistDeclNames(stmts: AstNodeLike[]): Set<string> {
  const names = new Set<string>()
  for (const stmt of stmts) {
    const inner = stmt.type === 'ScopedStatement' && Array.isArray(stmt.body) ? stmt.body : [stmt]
    for (const item of inner) {
      if (item.type === 'VariableDeclaration' && item.id?.type === 'Identifier' && item.id.name) {
        names.add(item.id.name)
      }
    }
  }
  return names
}

/**
 * Collect direct child AST nodes to recurse into during allowlist mutation scanning.
 * @param node - Parent AST node.
 * @returns {AstNodeLike[]} Child AST node list.
 */
function collectAllowlistChildNodes(node: AstNodeLike): AstNodeLike[] {
  const children: AstNodeLike[] = []
  for (const [key, value] of Object.entries(node)) {
    if (SKIP_AST_KEYS.has(key) || !value || typeof value !== 'object') continue
    if (Array.isArray(value)) {
      for (const item of value) children.push(item as AstNodeLike)
    } else {
      children.push(value as AstNodeLike)
    }
  }
  return children
}

/**
 * Replace entries in `target` with the merged result from `merged`.
 * @param target - Mutable alias root map to update in place.
 * @param merged - Merged alias root map.
 * @returns {void}
 */
function replaceAliasRootsInPlace(target: Map<string, Set<string>>, merged: Map<string, Set<string>>): void {
  target.clear()
  for (const [k, v] of merged.entries()) target.set(k, v)
}

/**
 * Handle flow-sensitive allowlist side effects for an AssignmentExpression node.
 * @param node - AssignmentExpression AST node.
 * @param aliasRoots - Current flow-sensitive possible-root map.
 * @param trackedNames - Tracked allowlist roots.
 * @param state - Mutable allowlist scan state.
 * @param visitRhs - Callback scanning the RHS expression under current roots.
 * @returns {void}
 */
function processAllowlistAssignment(
  node: AstNodeLike,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  visitRhs: (rhs: AstNodeLike) => void
): void {
  if (node.left?.type === 'MemberAccess' && node.left.object?.type === 'Identifier' && node.left.object.name) {
    revokeAliasRoots(node.left.object.name, aliasRoots, trackedNames, state.unstable)
  }
  if (node.right) visitRhs(node.right)
  if (node.left?.type !== 'Identifier' || typeof node.left.name !== 'string') return
  const target = node.left.name
  if (node.operator && node.operator !== '=') {
    revokeAliasRoots(target, aliasRoots, trackedNames, state.unstable)
    return
  }
  if (trackedNames.has(target) && aliasRoots.get(target)?.has(target)) {
    state.unstable.add(target)
  }
  updateAliasRootsOnBind(target, node.right, aliasRoots, trackedNames, true)
}

/**
 * Scan a FunctionDefinition (declaration, expression, or arrow) under an isolated visible root set.
 * Removes parameters and direct local declarations from both `innerRoots` and `innerTracked` so
 * same-named local collections can never revoke outer module-level allowlists.
 * @param fnNode - FunctionDefinition AST node.
 * @param aliasRoots - Enclosing possible-root map.
 * @param trackedNames - Enclosing tracked allowlist root names.
 * @param state - Mutable allowlist scan state.
 * @param next - Next recursion depth.
 * @param visited - Active ancestor nodes.
 * @param scanSeq - Recursive statement-list scanner callback.
 * @returns {void}
 */
function scanAllowlistFunctionDef(
  fnNode: AstNodeLike,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  next: number,
  visited: Set<AstNodeLike>,
  scanSeq: (list: AstNodeLike[], roots: Map<string, Set<string>>, tracked: Set<string>, nextDepth: number) => void
): void {
  const innerRoots = cloneAliasRoots(aliasRoots)
  const innerTracked = new Set(trackedNames)
  const shadowed = getFunctionParamNames(fnNode)
  const unwrapped = unwrapBodyStatements(fnNode.body)
  for (const localName of collectDirectAllowlistDeclNames(unwrapped)) shadowed.add(localName)
  for (const sName of shadowed) {
    innerRoots.delete(sName)
    innerTracked.delete(sName)
  }
  scanSeq(unwrapped, innerRoots, innerTracked, next)
}

/**
 * Scan an expression subtree for allowlist mutations and escaping arguments under current roots.
 * Routes embedded FunctionDefinitions (function expressions / arrows) through the unified flow scanner.
 * @param node - Expression AST node.
 * @param aliasRoots - Current flow-sensitive possible-root map.
 * @param trackedNames - Tracked allowlist roots visible in the current scope.
 * @param state - Mutable allowlist scan state.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes.
 * @param scanSeq - Recursive statement-list scanner callback.
 * @returns {void}
 */
function scanExprAllowlistMutations(
  node: AstNodeLike | undefined | null,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  depth: number,
  visited: Set<AstNodeLike>,
  scanSeq: (list: AstNodeLike[], roots: Map<string, Set<string>>, tracked: Set<string>, nextDepth: number) => void
): void {
  if (!node || typeof node !== 'object') return
  if (depth > MAX_SCAN_DEPTH || visited.has(node)) {
    state.truncated = true
    return
  }
  visited.add(node)
  if (node.type === 'FunctionDefinition') {
    scanAllowlistFunctionDef(node, aliasRoots, trackedNames, state, depth + 1, visited, scanSeq)
    visited.delete(node)
    return
  }
  if (node.type === 'CallExpression') {
    checkCallForFlowAllowlistMutation(node, aliasRoots, trackedNames, state)
  } else if (node.type === 'AssignmentExpression') {
    processAllowlistAssignment(node, aliasRoots, trackedNames, state, (rhs) => {
      scanExprAllowlistMutations(rhs, aliasRoots, trackedNames, state, depth + 1, visited, scanSeq)
    })
    visited.delete(node)
    return
  }
  for (const child of collectAllowlistChildNodes(node)) {
    scanExprAllowlistMutations(child, aliasRoots, trackedNames, state, depth + 1, visited, scanSeq)
  }
  visited.delete(node)
}

/**
 * Scan a FunctionDefinition or IfStatement inside a flow-sensitive allowlist pass.
 * @param stmt - FunctionDefinition or IfStatement AST node.
 * @param aliasRoots - Active possible-root map.
 * @param trackedNames - Tracked allowlist root names visible in the enclosing scope.
 * @param state - Mutable scan state.
 * @param next - Next recursion depth.
 * @param visited - Active ancestor nodes.
 * @param scanSeq - Recursive statement-list scanner callback.
 * @returns {boolean} True when handled.
 */
function scanFnOrIfAllowlistStmt(
  stmt: AstNodeLike,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  next: number,
  visited: Set<AstNodeLike>,
  scanSeq: (list: AstNodeLike[], roots: Map<string, Set<string>>, tracked: Set<string>, nextDepth: number) => void
): boolean {
  if (stmt.type === 'FunctionDefinition') {
    scanAllowlistFunctionDef(stmt, aliasRoots, trackedNames, state, next, visited, scanSeq)
    return true
  }
  if (stmt.type === 'IfStatement') {
    scanExprAllowlistMutations(stmt.test, aliasRoots, trackedNames, state, next, visited, scanSeq)
    const consRoots = cloneAliasRoots(aliasRoots)
    const altRoots = cloneAliasRoots(aliasRoots)
    scanSeq(toStatementList(stmt.consequent), consRoots, trackedNames, next)
    scanSeq(toStatementList(stmt.alternative ?? stmt.alternate), altRoots, trackedNames, next)
    replaceAliasRootsInPlace(aliasRoots, unionAliasRoots(consRoots, altRoots))
    return true
  }
  return false
}

/**
 * Scan one statement inside a flow-sensitive allowlist pass, updating `aliasRoots` in order.
 * @param stmt - Statement AST node.
 * @param aliasRoots - Active possible-root map.
 * @param trackedNames - Tracked allowlist root names visible in the enclosing scope.
 * @param state - Mutable scan state accumulating revoked roots and truncation flag.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes.
 * @param scanSeq - Recursive statement-list scanner callback.
 * @returns {void}
 */
function scanSingleStmtAllowlistFlow(
  stmt: AstNodeLike,
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  depth: number,
  visited: Set<AstNodeLike>,
  scanSeq: (list: AstNodeLike[], roots: Map<string, Set<string>>, tracked: Set<string>, nextDepth: number) => void
): void {
  const next = depth + 1
  if (scanFnOrIfAllowlistStmt(stmt, aliasRoots, trackedNames, state, next, visited, scanSeq)) return
  if (stmt.type === 'VariableDeclaration') {
    if (stmt.init) scanExprAllowlistMutations(stmt.init, aliasRoots, trackedNames, state, next, visited, scanSeq)
    if (stmt.id?.type === 'Identifier' && typeof stmt.id.name === 'string') {
      const isRootDecl = depth === 0 && trackedNames.has(stmt.id.name)
      updateAliasRootsOnBind(stmt.id.name, stmt.init, aliasRoots, trackedNames, !isRootDecl)
    }
    return
  }
  if (stmt.type === 'Sequence' && Array.isArray(stmt.expressions)) {
    scanSeq(stmt.expressions, aliasRoots, trackedNames, next)
    return
  }
  if (stmt.type === 'ScopedStatement') {
    const blockRoots = cloneAliasRoots(aliasRoots)
    scanSeq(toStatementList(stmt.body), blockRoots, trackedNames, next)
    replaceAliasRootsInPlace(aliasRoots, unionAliasRoots(aliasRoots, blockRoots))
    return
  }
  if (stmt.type === 'ExpressionStatement') {
    scanExprAllowlistMutations(stmt.expression, aliasRoots, trackedNames, state, next, visited, scanSeq)
    return
  }
  for (const child of collectAllowlistChildNodes(stmt)) {
    scanExprAllowlistMutations(child, aliasRoots, trackedNames, state, next, visited, scanSeq)
  }
}

/**
 * Flow-sensitively scan an ordered statement list for allowlist alias updates and mutations.
 * Preserves mutation order: mutate-then-detach revokes the root; detach-then-mutate keeps it safe.
 * @param stmts - Statements to scan in order.
 * @param aliasRoots - Active flow-sensitive possible-root map.
 * @param trackedNames - Tracked allowlist root names visible in the enclosing scope.
 * @param state - Mutable scan state accumulating revoked roots and truncation flag.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {void}
 */
function scanStmtsAllowlistFlow(
  stmts: AstNodeLike[],
  aliasRoots: Map<string, Set<string>>,
  trackedNames: Set<string>,
  state: AllowlistScanState,
  depth: number,
  visited: Set<AstNodeLike>
): void {
  if (depth > MAX_SCAN_DEPTH) {
    state.truncated = true
    return
  }
  const scanSeq = (list: AstNodeLike[], roots: Map<string, Set<string>>, tracked: Set<string>, nextDepth: number) =>
    scanStmtsAllowlistFlow(list, roots, tracked, state, nextDepth, visited)
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object') continue
    if (visited.has(stmt)) {
      state.truncated = true
      return
    }
    visited.add(stmt)
    scanSingleStmtAllowlistFlow(stmt, aliasRoots, trackedNames, state, depth, visited, scanSeq)
    visited.delete(stmt)
  }
}

/**
 * Scan one lexical scope body for allowlist mutations and alias propagation, scoped by `scopeId`.
 * @param stmts - Statements inside the scope (module or function body).
 * @param scopeId - Unique owning scope identifier.
 * @returns {{ unstableIds: Set<string>; truncated: boolean }} Unstable scope-qualified IDs and truncation flag.
 */
function analyzeScopeAllowlists(
  stmts: AstNodeLike[],
  scopeId: number
): { unstableIds: Set<string>; truncated: boolean } {
  const trackedNames = collectDirectAllowlistDeclNames(stmts)
  const aliasRoots = new Map<string, Set<string>>()
  const state: AllowlistScanState = { unstable: new Set(), truncated: false }
  const visited = new Set<AstNodeLike>()
  scanStmtsAllowlistFlow(stmts, aliasRoots, trackedNames, state, 0, visited)
  const unstableIds = new Set<string>()
  for (const name of state.unstable) unstableIds.add(`${scopeId}:${name}`)
  return { unstableIds, truncated: state.truncated }
}

/**
 * Record mutating allowlist method calls targeting an identifier receiver.
 * @param call - CallExpression AST node.
 * @param targets - Output set of mutated variable names.
 * @returns {void}
 */
function recordMutatingMethodTarget(call: AstNodeLike, targets: Set<string>): void {
  if (call.callee?.type !== 'MemberAccess') return
  const objName = call.callee.object?.type === 'Identifier' ? call.callee.object.name : undefined
  const method = getMemberPropertyName(call.callee)
  if (objName && method && (ARRAY_MUTATORS.has(method) || SET_MUTATORS.has(method))) targets.add(objName)
}

/**
 * Record direct assignment, increment/decrement, or mutating call targets on one AST node.
 * @param node - AST node to inspect.
 * @param targets - Output set of mutated variable names.
 * @returns {void}
 */
function recordDirectMutationTarget(node: AstNodeLike, targets: Set<string>): void {
  if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier' && node.left.name) {
    targets.add(node.left.name)
  } else if (
    node.type === 'UnaryExpression' &&
    (node.operator === '++' || node.operator === '--') &&
    node.argument?.type === 'Identifier' &&
    node.argument.name
  ) {
    targets.add(node.argument.name)
  } else if (node.type === 'CallExpression') {
    recordMutatingMethodTarget(node, targets)
  }
}

/**
 * Collect identifiers reassigned or allowlist-mutated inside a statement subtree (for loop pre-invalidation).
 * @param node - AST node to scan.
 * @param targets - Output set of reassigned variable names.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes for cycle detection.
 * @returns {void}
 */
function collectAssignedVars(
  node: AstNodeLike | undefined | null,
  targets: Set<string>,
  depth = 0,
  visited: Set<AstNodeLike> = new Set()
): void {
  if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH || visited.has(node)) return
  if (node.type === 'FunctionDefinition') return
  visited.add(node)
  recordDirectMutationTarget(node, targets)
  const next = depth + 1
  for (const [key, value] of Object.entries(node)) {
    if (SKIP_AST_KEYS.has(key) || !value || typeof value !== 'object') continue
    if (Array.isArray(value)) {
      for (const item of value) collectAssignedVars(item as AstNodeLike, targets, next, visited)
    } else {
      collectAssignedVars(value as AstNodeLike, targets, next, visited)
    }
  }
  visited.delete(node)
}

/**
 * Apply a `vm` member-access binding (`vm.runInNewContext`, `vm.Script`, `default`, etc.).
 * @param facts - Active lexical scope state.
 * @param name - Local binding identifier.
 * @param member - MemberAccess initializer AST node.
 * @returns {boolean} True when a `vm` member binding was recorded.
 */
function applyVmMemberBinding(facts: ScopeFacts, name: string, member: AstNodeLike): boolean {
  if (!isVmNamespaceRef(member.object, facts)) return false
  const prop = getMemberPropertyName(member)
  if (!prop) return false
  if (prop === 'default') {
    facts.vmNamespaces.add(name)
    return true
  }
  if (VM_CODE_METHODS.has(prop)) {
    facts.vmFuncs.set(name, prop as VmMethodName)
    return true
  }
  if (prop === VM_SCRIPT_CTOR) {
    facts.vmScriptCtors.add(name)
    return true
  }
  return false
}

/**
 * Apply a `vm` import or assignment binding when initializing a variable.
 * @param facts - Active lexical scope state.
 * @param name - Variable name being declared.
 * @param init - Initializer expression AST node.
 * @returns {boolean} True when a `vm` provenance binding was recorded.
 */
function applyVmBinding(facts: ScopeFacts, name: string, init: AstNodeLike): boolean {
  if (isVmImportExpr(init) || isVmRequireCall(init, facts.shadowedGlobals)) {
    if (name.startsWith('__tmp')) facts.vmTempModules.add(name)
    else facts.vmNamespaces.add(name)
    return true
  }
  if (init.type === 'Identifier' && typeof init.name === 'string') {
    if (facts.vmNamespaces.has(init.name) || facts.vmTempModules.has(init.name)) {
      facts.vmNamespaces.add(name)
      return true
    }
    const fnMethod = facts.vmFuncs.get(init.name)
    if (fnMethod) {
      facts.vmFuncs.set(name, fnMethod)
      return true
    }
    if (facts.vmScriptCtors.has(init.name)) {
      facts.vmScriptCtors.add(name)
      return true
    }
  }
  if (init.type === 'MemberAccess') {
    return applyVmMemberBinding(facts, name, init)
  }
  return false
}

/**
 * Check whether a MemberAccess receiver proves Node.js `vm` module provenance.
 * @param obj - Receiver AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {boolean} True when receiver is proven to be the `vm` module.
 */
function isVmMemberObjectProven(obj: AstNodeLike | undefined | null, snapshot: CallSiteSnapshot): boolean {
  if (!obj) return false
  if (isVmRequireCall(obj, snapshot.shadowedGlobals) || isVmImportExpr(obj)) return true
  return obj.type === 'Identifier' && typeof obj.name === 'string' && snapshot.vmNamespaces.has(obj.name)
}

/**
 * Check whether a MemberAccess receiver is an unshadowed `globalThis` or `global`.
 * @param obj - Receiver AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {boolean} True for unshadowed global container objects.
 */
function isUnshadowedGlobalContainer(obj: AstNodeLike | undefined | null, snapshot: CallSiteSnapshot): boolean {
  if (!obj || obj.type !== 'Identifier' || typeof obj.name !== 'string') return false
  return GLOBAL_CONTAINERS.has(obj.name) && !snapshot.shadowedGlobals.has(obj.name)
}

/**
 * Match a `new` expression against `vm.Script`, imported `Script`, or unshadowed `Function`.
 * @param node - NewExpression AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | undefined} Sink metadata if matched.
 */
function resolveNewExprSink(node: AstNodeLike, snapshot: CallSiteSnapshot): SinkMatch | undefined {
  const { callee } = node
  if (!callee) return undefined
  if (callee.type === 'Identifier' && typeof callee.name === 'string') {
    if (snapshot.vmScriptCtors.has(callee.name)) {
      return { sinkRule: RULE_VM_SCRIPT, apiName: API_VM_SCRIPT, checkAllArgs: false, defaultCategory: CAT_DIRECT_CODE }
    }
    if (callee.name === 'Function' && !snapshot.shadowedGlobals.has('Function')) {
      return {
        sinkRule: RULE_DYNAMIC_FUNCTION,
        apiName: 'new Function',
        checkAllArgs: true,
        defaultCategory: CAT_DYNAMIC_FUNCTION,
      }
    }
  }
  if (callee.type === 'MemberAccess') {
    const prop = getMemberPropertyName(callee)
    if (prop === VM_SCRIPT_CTOR && isVmMemberObjectProven(callee.object, snapshot)) {
      return { sinkRule: RULE_VM_SCRIPT, apiName: API_VM_SCRIPT, checkAllArgs: false, defaultCategory: CAT_DIRECT_CODE }
    }
    if (prop === 'Function' && isUnshadowedGlobalContainer(callee.object, snapshot)) {
      return {
        sinkRule: RULE_DYNAMIC_FUNCTION,
        apiName: 'globalThis.Function',
        checkAllArgs: true,
        defaultCategory: CAT_DYNAMIC_FUNCTION,
      }
    }
  }
  return undefined
}

/**
 * Match a MemberAccess CallExpression against `vm.*`, `globalThis.eval`, or `globalThis.Function`.
 * @param callee - MemberAccess callee AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | undefined} Sink metadata if matched.
 */
function resolveMemberCallSink(callee: AstNodeLike, snapshot: CallSiteSnapshot): SinkMatch | undefined {
  const prop = getMemberPropertyName(callee)
  if (!prop) return undefined
  if (VM_CODE_METHODS.has(prop) && isVmMemberObjectProven(callee.object, snapshot)) {
    return {
      sinkRule: `js.vm.${prop}`,
      apiName: `vm.${prop}`,
      checkAllArgs: false,
      defaultCategory: CAT_DIRECT_CODE,
    }
  }
  if (prop === 'eval' && isUnshadowedGlobalContainer(callee.object, snapshot)) {
    return {
      sinkRule: RULE_DYNAMIC_EVAL,
      apiName: 'globalThis.eval',
      checkAllArgs: false,
      defaultCategory: CAT_EVAL_CALL,
    }
  }
  if (prop === 'Function' && isUnshadowedGlobalContainer(callee.object, snapshot)) {
    return {
      sinkRule: RULE_DYNAMIC_FUNCTION,
      apiName: 'globalThis.Function',
      checkAllArgs: true,
      defaultCategory: CAT_DYNAMIC_FUNCTION,
    }
  }
  return undefined
}

/**
 * Match a CallExpression against verified `vm.*`, unshadowed `eval`, or unshadowed `Function`.
 * @param node - CallExpression AST node.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | undefined} Sink metadata if matched.
 */
function resolveCallExprSink(node: AstNodeLike, snapshot: CallSiteSnapshot): SinkMatch | undefined {
  const { callee } = node
  if (!callee) return undefined
  if (callee.type === 'Identifier' && typeof callee.name === 'string') {
    const vmMethod = snapshot.vmFuncs.get(callee.name)
    if (vmMethod) {
      return {
        sinkRule: `js.vm.${vmMethod}`,
        apiName: `vm.${vmMethod}`,
        checkAllArgs: false,
        defaultCategory: CAT_DIRECT_CODE,
      }
    }
    if (callee.name === 'eval' && !snapshot.shadowedGlobals.has('eval')) {
      return { sinkRule: RULE_DYNAMIC_EVAL, apiName: 'eval', checkAllArgs: false, defaultCategory: CAT_EVAL_CALL }
    }
    if (callee.name === 'Function' && !snapshot.shadowedGlobals.has('Function')) {
      return {
        sinkRule: RULE_DYNAMIC_FUNCTION,
        apiName: 'Function',
        checkAllArgs: true,
        defaultCategory: CAT_DYNAMIC_FUNCTION,
      }
    }
  }
  if (callee.type === 'MemberAccess') {
    return resolveMemberCallSink(callee, snapshot)
  }
  return undefined
}

/**
 * Check whether an expression references any identifier in `unsafeNames`.
 * @param node - Expression AST node.
 * @param unsafeNames - Identifiers already tainted/invalidated along some try path.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor nodes.
 * @returns {boolean} True when any referenced identifier is in `unsafeNames`.
 */
function exprReadsUnsafeName(
  node: AstNodeLike | undefined | null,
  unsafeNames: Set<string>,
  depth = 0,
  visited: Set<AstNodeLike> = new Set()
): boolean {
  if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH || visited.has(node)) return false
  if (node.type === 'Identifier' && typeof node.name === 'string') return unsafeNames.has(node.name)
  visited.add(node)
  let hit = false
  for (const child of collectAllowlistChildNodes(node)) {
    if (exprReadsUnsafeName(child, unsafeNames, depth + 1, visited)) {
      hit = true
      break
    }
  }
  visited.delete(node)
  return hit
}

/**
 * Evaluate one assignment or mutating call inside a `try` body against evolving safety state.
 * Clears `lhs` from active safety once marked unsafe so subsequent indirect assignments
 * (`x = tmp` after `tmp = q`) never reuse stale pre-`try` safety facts.
 * @param node - AST node inside a `try` body.
 * @param activeFacts - Mutable flow-sensitive safety state within the `try` block.
 * @param unsafe - Permanently accumulated unsafe target set for exception entry.
 * @returns {boolean} True when `unsafe` gained a new identifier.
 */
function markUnsafeTryNode(node: AstNodeLike, activeFacts: ScopeFacts, unsafe: Set<string>): boolean {
  if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier' && node.left.name) {
    const target = node.left.name
    const beforeSize = unsafe.size
    const readsUnsafe = exprReadsUnsafeName(node.right, unsafe)
    const rhsSafe =
      !readsUnsafe &&
      (!node.operator || node.operator === '=') &&
      isExpressionSafe(node.right, activeFacts.safeValueVars, activeFacts.frozenBindings, activeFacts.shadowedGlobals)
    if (!rhsSafe) {
      unsafe.add(target)
      activeFacts.safeValueVars.delete(target)
      activeFacts.frozenBindings.delete(target)
    }
    return unsafe.size > beforeSize
  }
  if (node.type === 'CallExpression') {
    const beforeSize = unsafe.size
    recordMutatingMethodTarget(node, unsafe)
    return unsafe.size > beforeSize
  }
  return false
}

/**
 * Recursively walk one `try`-body AST subtree to record unsafe targets monotonically.
 * @param node - Current AST node inside a `try` body.
 * @param activeFacts - Mutable flow-sensitive safety state within the `try` block.
 * @param unsafe - Permanently accumulated unsafe target set for exception entry.
 * @param depth - Current recursion depth.
 * @param visited - Active ancestor set for cycle protection.
 * @returns {boolean} True when `unsafe` gained a new identifier in this subtree.
 */
function visitUnsafeTryNode(
  node: AstNodeLike | undefined | null,
  activeFacts: ScopeFacts,
  unsafe: Set<string>,
  depth: number,
  visited: Set<AstNodeLike>
): boolean {
  if (!node || typeof node !== 'object' || depth > MAX_AST_DEPTH || visited.has(node)) return false
  if (node.type === 'FunctionDefinition') return false
  visited.add(node)
  let changed = markUnsafeTryNode(node, activeFacts, unsafe)
  for (const child of collectAllowlistChildNodes(node)) {
    if (visitUnsafeTryNode(child, activeFacts, unsafe, depth + 1, visited)) changed = true
  }
  visited.delete(node)
  return changed
}

/**
 * Collect identifiers assigned a non-provably-safe RHS (directly or indirectly) or mutated inside a `try` body.
 * Iterates monotonically to a fixed point so indirect chains (`tmp = q; x = tmp`) and loops inside `try`
 * never rely on stale `preFacts` safety snapshots.
 * @param stmts - Statement list of the `try` body.
 * @param preFacts - Scope state on entry to the `try` block.
 * @returns {Set<string>} Variables that must be conservatively cleared on exception entry.
 */
function collectPotentiallyUnsafeTryTargets(stmts: AstNodeLike[], preFacts: ScopeFacts): Set<string> {
  const unsafe = new Set<string>()
  const activeFacts = cloneScopeFacts(preFacts)
  let changed = true
  let rounds = 0
  while (changed && rounds < MAX_AST_DEPTH) {
    changed = false
    rounds++
    const visited = new Set<AstNodeLike>()
    for (const stmt of stmts) {
      if (visitUnsafeTryNode(stmt, activeFacts, unsafe, 0, visited)) changed = true
    }
  }
  return unsafe
}

/**
 * Resolve a call or `new` expression against verified Node.js `vm` and dynamic code APIs.
 * @param node - CallExpression or NewExpression AST node.
 * @param snapshot - Lexical provenance snapshot for this call site.
 * @returns {SinkMatch | undefined} Sink specification when the callee is a verified sink.
 */
function resolveSinkMatch(node: AstNodeLike, snapshot: CallSiteSnapshot): SinkMatch | undefined {
  if (node.type === 'NewExpression') return resolveNewExprSink(node, snapshot)
  if (node.type === 'CallExpression') return resolveCallExprSink(node, snapshot)
  return undefined
}

/**
 * Build a deduplication key for a finding site so duplicate hook firings collapse cleanly.
 * @param node - Sink CallExpression or NewExpression AST node.
 * @param sinkRule - Canonical sink rule ID.
 * @param argIndex - Checked argument slot index.
 * @param epKey - Entrypoint key so shared helpers remain reported per distinct entrypoint.
 * @returns {string} Deduplication key.
 */
function buildSiteKey(node: AstNodeLike, sinkRule: string, argIndex: number, epKey: string): string {
  const file = String(node.loc?.sourcefile ?? '')
    .replace(/\\/g, '/')
    .toLowerCase()
  const sLine = node.loc?.start?.line ?? -1
  const sCol = node.loc?.start?.column ?? -1
  return `${epKey}|${file}:${sLine}:${sCol}:${sinkRule}:arg${argIndex}`
}

/**
 * Hoist direct FunctionDefinition declarations inside a scope body before walking statements.
 * @param stmts - Direct statements of a module or function body.
 * @param facts - Mutable lexical scope state.
 * @returns {void}
 */
function hoistFunctionDeclarations(stmts: AstNodeLike[], facts: ScopeFacts): void {
  for (const stmt of stmts) {
    if (stmt?.type === 'FunctionDefinition' && stmt.id?.type === 'Identifier' && typeof stmt.id.name === 'string') {
      clearIdentifierFacts(facts, stmt.id.name, true)
    }
  }
}

/**
 * Synchronize an outer provenance set with block exit state (removing invalidated entries and propagating new ones).
 * @param outerSet - Outer provenance set.
 * @param blockSet - Block-exit provenance set.
 * @param localDecls - Names shadowed by block-local declarations.
 * @returns {void}
 */
function syncOuterSet(outerSet: Set<string>, blockSet: Set<string>, localDecls: Set<string>): void {
  for (const name of [...outerSet]) {
    if (!localDecls.has(name) && !blockSet.has(name)) outerSet.delete(name)
  }
  for (const name of blockSet) {
    if (!localDecls.has(name)) outerSet.add(name)
  }
}

/**
 * Synchronize an outer map of value bindings with block-exit state for non-shadowed names.
 * @param outerMap - Outer binding map.
 * @param blockMap - Block-exit binding map.
 * @param localDecls - Names shadowed by block-local declarations.
 * @param predicate - Optional filter deciding whether a block entry should be copied out.
 * @returns {void}
 */
function syncOuterMap<T>(
  outerMap: Map<string, T>,
  blockMap: Map<string, T>,
  localDecls: Set<string>,
  predicate: (val: T) => boolean = () => true
): void {
  for (const name of [...outerMap.keys()]) {
    if (localDecls.has(name)) continue
    const next = blockMap.get(name)
    if (next === undefined || !predicate(next)) outerMap.delete(name)
  }
  for (const [name, val] of blockMap.entries()) {
    if (!localDecls.has(name) && predicate(val)) outerMap.set(name, val)
  }
}

/**
 * Sync outer `safeRegexVars`, `vm*` provenance, and `allowlistAliases` after exiting a bare block.
 * Propagates newly acquired and replaced outer bindings while restoring block-local declarations.
 * @param outerFacts - Enclosing scope state before entering the block.
 * @param blockFacts - Scope state after walking the block body.
 * @param localDecls - Names declared with block-local bindings.
 * @returns {void}
 */
function syncOuterIdentityAndAliasesAfterBlock(
  outerFacts: ScopeFacts,
  blockFacts: ScopeFacts,
  localDecls: Set<string>
): void {
  syncOuterMap(outerFacts.safeRegexVars, blockFacts.safeRegexVars, localDecls, (v) => v === true)
  syncOuterSet(outerFacts.vmNamespaces, blockFacts.vmNamespaces, localDecls)
  syncOuterSet(outerFacts.vmScriptCtors, blockFacts.vmScriptCtors, localDecls)
  syncOuterSet(outerFacts.vmTempModules, blockFacts.vmTempModules, localDecls)
  syncOuterMap(outerFacts.vmFuncs, blockFacts.vmFuncs, localDecls)
  for (const [name, group] of blockFacts.allowlistAliases.entries()) {
    if (localDecls.has(name)) continue
    const filtered = new Set([...group].filter((member) => !localDecls.has(member)))
    if (filtered.size > 0) outerFacts.allowlistAliases.set(name, filtered)
  }
}

/**
 * Restore outer allowlist and frozen-binding mutations made inside a bare block.
 * @param outerFacts - Enclosing scope state before entering the block.
 * @param blockFacts - Scope state after walking the block body.
 * @param localDecls - Names declared with block-local bindings.
 * @returns {void}
 */
function syncOuterMapsAfterBlock(outerFacts: ScopeFacts, blockFacts: ScopeFacts, localDecls: Set<string>): void {
  for (const [name, outerInfo] of outerFacts.allowlists.entries()) {
    if (localDecls.has(name)) continue
    const blockInfo = blockFacts.allowlists.get(name)
    if (!blockInfo || blockInfo.id !== outerInfo.id || !blockInfo.stable) {
      outerFacts.allowlists.set(name, { id: outerInfo.id, kind: outerInfo.kind, stable: false })
    }
  }
  for (const [name, binding] of outerFacts.frozenBindings.entries()) {
    if (localDecls.has(name)) continue
    const next = blockFacts.frozenBindings.get(name)
    if (!next || !next.safe) {
      outerFacts.frozenBindings.set(name, {
        safe: false,
        category: next?.category ?? binding.category,
        isLiteral: false,
      })
    }
  }
  syncOuterIdentityAndAliasesAfterBlock(outerFacts, blockFacts, localDecls)
}

/**
 * Restore block-local bindings after exiting a bare block while preserving outer mutations.
 * @param outerFacts - Enclosing scope state before entering the block.
 * @param blockFacts - Scope state after walking the block body.
 * @param localDecls - Names declared with block-local `let`/`const`/class/function bindings.
 * @returns {void}
 */
function restoreOuterAfterBlock(outerFacts: ScopeFacts, blockFacts: ScopeFacts, localDecls: Set<string>): void {
  for (const g of blockFacts.shadowedGlobals) {
    if (!localDecls.has(g)) outerFacts.shadowedGlobals.add(g)
  }
  for (const name of outerFacts.safeValueVars) {
    if (!localDecls.has(name) && !blockFacts.safeValueVars.has(name)) {
      outerFacts.safeValueVars.delete(name)
    }
  }
  syncOuterMapsAfterBlock(outerFacts, blockFacts, localDecls)
}

/**
 * Context-aware Node.js `vm` and dynamic code execution injection checker (CWE-94/CWE-95).
 */
class VmCodeInjectionChecker extends TaintChecker {
  static hasStrictFourCoordLoc = hasStrictFourCoordLoc

  static guardHelpers = {
    isStrictSafeRegexPattern,
    areRegexFlagsApproved,
    isExpressionSafe,
    extractGuardEffect: (node: AstNodeLike | undefined) =>
      extractGuardEffect(node, createEmptyScopeFacts(0), undefined),
    branchAlwaysTerminates,
    analyzeScopeAllowlists,
    collectPotentiallyUnsafeTryTargets: (stmts: AstNodeLike[], safeVars: string[] = []) => {
      const facts = createEmptyScopeFacts(0)
      for (const name of safeVars) {
        facts.safeValueVars.add(name)
        facts.frozenBindings.set(name, { safe: true, category: CAT_DIRECT_CODE, isLiteral: false })
      }
      return collectPotentiallyUnsafeTryTargets(stmts, facts)
    },
  }

  private readonly baseRuleConfigContent: Record<string, any>

  private callGuardSnapshots: WeakMap<AstNodeLike, CallSiteSnapshot> = new WeakMap()

  private reportedSites: Set<string> = new Set()

  private sourceCodeCache: Map<string, string[]> = new Map()

  /**
   * Initialize the standalone CWE-94/CWE-95 JS/TS `vm` and dynamic code execution checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'Code Injection via Node.js vm or dynamic code execution (CWE-94/CWE-95).'
  }

  /**
   * Reset per-run state, index lexical provenance/guards, configure sources, and collect entrypoints.
   * Uses logical entrypoint keys to stay idempotent across repeated invocations on the same instance.
   * @param analyzer - JavaScript analyzer instance.
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    this.checkerRuleConfigContent = lodash.cloneDeep(this.baseRuleConfigContent)
    this.sourceScope.value = []
    this.entryPoints = []
    this.callGuardSnapshots = new WeakMap()
    this.reportedSites.clear()
    this.sourceCodeCache = analyzer.sourceCodeCache instanceof Map ? analyzer.sourceCodeCache : new Map()

    this.ensureDefaultExpressSources()
    this.indexAllFiles(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    const existingKeys = new Set<string>((analyzer.entryPoints ?? []).map((ep: EntryPointLike) => getEntryPointKey(ep)))
    for (const ep of this.entryPoints) {
      const key = getEntryPointKey(ep)
      if (!existingKeys.has(key)) {
        existingKeys.add(key)
        analyzer.entryPoints.push(ep)
      }
    }
    this.addSourceTagForSourceScope(DEFAULT_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(DEFAULT_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Populate default Express HTTP sources when running standalone without external rule config.
   * @returns {void}
   */
  private ensureDefaultExpressSources(): void {
    if (!this.checkerRuleConfigContent.sources) this.checkerRuleConfigContent.sources = {}
    if (!Array.isArray(this.checkerRuleConfigContent.sources.TaintSource)) {
      this.checkerRuleConfigContent.sources.TaintSource = []
    }
    if (this.checkerRuleConfigContent.sources.TaintSource.length === 0) {
      for (const srcPath of DEFAULT_EXPRESS_SOURCES) {
        this.checkerRuleConfigContent.sources.TaintSource.push({
          path: srcPath,
          scopeFile: 'all',
          scopeFunc: 'all',
          kind: DEFAULT_TAINT_TAG,
        })
      }
      commonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources.TaintSource)
    }
  }

  /**
   * Introduce configured taint sources at identifier access.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - Identifier AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload.
   * @returns {void}
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
  }

  /**
   * Introduce configured taint sources at member access.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - MemberAccess AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload.
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
  }

  /**
   * Track function definitions in the checker's source scope.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - FunctionDefinition AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload.
   * @returns {void}
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    commonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   * Collect custom and callgraph/file entrypoints for JavaScript and TypeScript analysis.
   * @param analyzer - JavaScript analyzer instance.
   * @param topScope - Top scope object.
   * @returns {void}
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const ruleConfigEntryPoints = this.checkerRuleConfigContent.entrypoints
    if (config.entryPointMode !== 'SELF_COLLECT' && !lodash.isEmpty(ruleConfigEntryPoints)) {
      for (const entrypoint of ruleConfigEntryPoints) {
        this.addCustomEntryPoint(topScope, entrypoint)
      }
    }
    if (config.entryPointMode !== 'ONLY_CUSTOM') {
      fullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      const cgEps = fullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(analyzer.ainfo?.callgraph, analyzer)
      const fileEps = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...cgEps, ...fileEps)
    }
  }

  /**
   * Resolve and register one custom entrypoint entry from rule configuration.
   * @param topScope - Top scope object.
   * @param entrypoint - Entrypoint rule specification.
   * @returns {void}
   */
  private addCustomEntryPoint(topScope: any, entrypoint: any): void {
    try {
      const normalized = String(entrypoint.filePath ?? '').replace(/^\//, '')
      const arr = loader.getFilePathProperties(normalized, { caseStyle: 'lower' })
      let fieldT = topScope
      arr.forEach((segment: string) => {
        fieldT = fieldT?.members?.get(segment)
      })
      if (!fieldT || fieldT.vtype === 'undefine') {
        fieldT = this.findModuleByPath(topScope, entrypoint.filePath)
      }
      if (!fieldT || fieldT.vtype === 'undefine') return
      if (entrypoint.functionName) {
        const symVal = commonUtil.getFclosFromScope(fieldT, entrypoint.functionName)
        if (symVal?.vtype !== 'fclos') return
        const ep = new EntryPoint(constValue.ENGIN_START_FUNCALL)
        ep.scopeVal = fieldT
        ep.functionName = entrypoint.functionName
        ep.filePath = entrypoint.filePath
        ep.attribute = entrypoint.attribute
        ep.entryPointSymVal = symVal
        this.entryPoints.push(ep)
      } else if (fieldT.ast?.node?.type === 'CompileUnit') {
        const ep = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
        ep.scopeVal = fieldT
        ep.filePath = fieldT.ast.node.loc?.sourcefile
        ep.attribute = entrypoint.attribute
        ep.entryPointSymVal = fieldT
        this.entryPoints.push(ep)
      }
    } catch (e) {
      handleException(
        e,
        '[vm-code-injection-checker] Error resolving custom entrypoint',
        '[vm-code-injection-checker] Error resolving custom entrypoint'
      )
    }
  }

  /**
   * Locate a module symbol in `topScope.context.modules` by substring path match.
   * @param topScope - Top scope object.
   * @param targetPath - File path substring.
   * @returns {any} Matching module symbol value or undefined.
   */
  private findModuleByPath(topScope: any, targetPath: string): any {
    const members = topScope?.context?.modules?.members
    if (!members) return undefined
    for (const modKey of members.keys()) {
      const mod = members.get(modKey)
      if (modKey.includes(targetPath) && mod?.ast?.node?.type === 'CompileUnit') return mod
    }
    return undefined
  }

  /**
   * Index all parsed CompileUnits in `fileManager` and `topScope.context.modules`.
   * @param analyzer - JavaScript analyzer instance.
   * @returns {void}
   */
  private indexAllFiles(analyzer: any): void {
    const seen = new Set<AstNodeLike>()
    const fileManager = analyzer?.fileManager ?? {}
    for (const [filePath, entry] of Object.entries(fileManager)) {
      const record = entry as { astNode?: AstNodeLike; uuid?: string } | string
      const astNode =
        typeof record === 'string'
          ? (analyzer?.symbolTable?.get(record)?.ast?.node as AstNodeLike | undefined)
          : record?.astNode
      if (astNode && astNode.type === 'CompileUnit' && !seen.has(astNode)) {
        seen.add(astNode)
        this.indexCompileUnit(filePath, astNode)
      }
    }
    const modMembers = analyzer?.topScope?.context?.modules?.members
    if (modMembers) {
      for (const [modKey, modVal] of modMembers.entries()) {
        const astNode = modVal?.ast?.node as AstNodeLike | undefined
        if (astNode && astNode.type === 'CompileUnit' && !seen.has(astNode)) {
          seen.add(astNode)
          this.indexCompileUnit(modKey, astNode)
        }
      }
    }
  }

  /**
   * Retrieve cached source lines for a file, falling back to reading from disk when absent.
   * @param filePath - File path from fileManager or AST location.
   * @returns {string[] | undefined} Array of file lines or undefined.
   */
  private getSourceLines(filePath: string): string[] | undefined {
    const cached = this.sourceCodeCache.get(filePath)
    if (Array.isArray(cached)) return cached
    if (filePath && fs.existsSync(filePath)) {
      try {
        const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/)
        this.sourceCodeCache.set(filePath, lines)
        return lines
      } catch {
        return undefined
      }
    }
    return undefined
  }

  /**
   * Index a single CompileUnit in statement order with lexical scope isolation and hoisting.
   * @param filePath - Source file path.
   * @param compileUnit - CompileUnit AST node.
   * @returns {void}
   */
  private indexCompileUnit(filePath: string, compileUnit: AstNodeLike): void {
    const { body } = compileUnit
    if (!Array.isArray(body)) return
    const modScan = analyzeScopeAllowlists(body, 0)
    const ctx: FileIndexContext = {
      sourcefile: filePath,
      sourceLines: this.getSourceLines(filePath),
      snapshots: this.callGuardSnapshots,
      unstableIds: modScan.unstableIds,
      moduleTruncated: modScan.truncated,
      nextScopeId: 1,
    }
    const moduleFacts = createEmptyScopeFacts(0)
    hoistFunctionDeclarations(body, moduleFacts)
    this.walkStatements(body, moduleFacts, ctx, 0, new Set([compileUnit]))
  }

  /**
   * Walk a sequence of statements with cumulative depth and cycle protection.
   * @param stmts - Ordered statement nodes.
   * @param facts - Mutable lexical scope state for the current block.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes for cycle detection.
   * @returns {void}
   */
  private walkStatements(
    stmts: AstNodeLike[],
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (!stmt || typeof stmt !== 'object' || visited.has(stmt)) continue
      visited.add(stmt)
      this.walkStatement(stmt, facts, ctx, depth + 1, visited)
      visited.delete(stmt)
    }
  }

  /**
   * Walk a bare block (`ScopedStatement`) in a cloned scope, restoring block-local declarations on exit.
   * @param block - ScopedStatement AST node.
   * @param facts - Enclosing lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private walkBareBlock(
    block: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const bodyStmts = toStatementList(block.body)
    const blockFacts = cloneScopeFacts(facts)
    const localDecls = new Set<string>()
    for (const stmt of bodyStmts) {
      if (
        stmt?.type === 'VariableDeclaration' &&
        stmt.id?.type === 'Identifier' &&
        stmt.id.name &&
        !isSourceVarDeclaration(ctx.sourceLines, stmt)
      ) {
        localDecls.add(stmt.id.name)
      }
      if (stmt?.type === 'FunctionDefinition' && stmt.id?.type === 'Identifier' && stmt.id.name) {
        localDecls.add(stmt.id.name)
      }
    }
    hoistFunctionDeclarations(bodyStmts, blockFacts)
    this.walkStatements(bodyStmts, blockFacts, ctx, depth, visited)
    restoreOuterAfterBlock(facts, blockFacts, localDecls)
  }

  /**
   * Dispatch compound control-flow statements to dedicated lexical handlers.
   * @param stmt - Compound statement AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {boolean} True when the statement was handled as a compound construct.
   */
  private walkCompoundStatement(
    stmt: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): boolean {
    if (stmt.type === 'IfStatement') {
      this.processIfStatement(stmt, facts, ctx, depth, visited)
      return true
    }
    if (stmt.type === 'SwitchStatement') {
      this.processSwitchStatement(stmt, facts, ctx, depth, visited)
      return true
    }
    if (stmt.type === 'TryStatement') {
      this.processTryStatement(stmt, facts, ctx, depth, visited)
      return true
    }
    if (
      stmt.type === 'ForStatement' ||
      stmt.type === 'WhileStatement' ||
      stmt.type === 'DoWhileStatement' ||
      stmt.type === 'RangeStatement'
    ) {
      this.processLoopStatement(stmt, facts, ctx, depth, visited)
      return true
    }
    return false
  }

  /**
   * Process a single AST statement node in lexical statement order.
   * @param stmt - Statement AST node.
   * @param facts - Mutable lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private walkStatement(
    stmt: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    if (this.walkCompoundStatement(stmt, facts, ctx, depth, visited)) return
    switch (stmt.type) {
      case 'Sequence':
        if (Array.isArray(stmt.expressions)) this.walkStatements(stmt.expressions, facts, ctx, depth, visited)
        return
      case 'ScopedStatement':
        this.walkBareBlock(stmt, facts, ctx, depth, visited)
        return
      case 'VariableDeclaration':
        this.processVarDecl(stmt, facts, ctx, depth, visited)
        return
      case 'FunctionDefinition':
        this.processFunctionDef(stmt, facts, ctx, depth, visited)
        return
      case 'ClassDefinition':
        this.processClassDef(stmt, facts, ctx, depth, visited)
        return
      case 'ExpressionStatement':
        this.snapshotExpr(stmt.expression, facts, ctx, depth, visited)
        this.processAssignmentSideEffect(stmt.expression, facts, ctx)
        return
      case 'ReturnStatement':
      case 'ThrowStatement':
        this.snapshotExpr(stmt.argument, facts, ctx, depth, visited)
        return
      default:
        this.snapshotExpr(stmt, facts, ctx, depth, visited)
    }
  }

  /**
   * Process a VariableDeclaration, recording `vm` provenance, allowlists, regexes, and frozen safety.
   * @param decl - VariableDeclaration AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processVarDecl(
    decl: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const { id: idNode, init } = decl
    const name = idNode?.type === 'Identifier' && typeof idNode.name === 'string' ? idNode.name : undefined
    if (init?.type === 'FunctionDefinition') {
      if (name) clearIdentifierFacts(facts, name, true, true)
      this.processFunctionDef(init, facts, ctx, depth, visited)
      return
    }
    if (init) this.snapshotExpr(init, facts, ctx, depth, visited)
    if (!name) return
    clearIdentifierFacts(facts, name, true, true)
    if (!init) return
    if (applyVmBinding(facts, name, init)) return
    this.recordVarSafetyAndGuards(name, init, decl.varType, facts, ctx, true)
  }

  /**
   * Record allowlist, regex, safe-value, and frozen binding metadata for a declared or assigned variable.
   * @param name - Identifier name.
   * @param init - Initializer or RHS AST node.
   * @param varType - Optional declared type node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param isDecl - True for a fresh declaration, false for reassignment.
   * @returns {void}
   */
  private recordVarSafetyAndGuards(
    name: string,
    init: AstNodeLike,
    varType: AstNodeLike | null | undefined,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    isDecl: boolean
  ): void {
    if (isStaticStringArray(init, varType)) {
      const id = `${facts.scopeId}:${name}`
      facts.allowlists.set(name, { id, kind: 'array', stable: !ctx.moduleTruncated && !ctx.unstableIds.has(id) })
      return
    }
    if (isStaticStringSet(init, facts)) {
      const id = `${facts.scopeId}:${name}`
      facts.allowlists.set(name, { id, kind: 'set', stable: !ctx.moduleTruncated && !ctx.unstableIds.has(id) })
      return
    }
    if (init.type === 'Identifier' && typeof init.name === 'string' && facts.allowlists.has(init.name)) {
      const srcInfo = facts.allowlists.get(init.name) as AllowlistInfo
      const aliasId = `${facts.scopeId}:${name}`
      const stable = srcInfo.stable && !ctx.moduleTruncated && !ctx.unstableIds.has(aliasId)
      facts.allowlists.set(name, { id: srcInfo.id, kind: srcInfo.kind, stable })
      linkAllowlistAlias(facts, init.name, name)
      if (!srcInfo.stable) invalidateAllowlistAliasGroup(facts, init.name)
      return
    }
    if (isSafeRegexNode(init, facts, ctx.sourceLines)) {
      facts.safeRegexVars.set(name, true)
      return
    }
    const safe = isExpressionSafe(init, facts.safeValueVars, facts.frozenBindings, facts.shadowedGlobals)
    facts.frozenBindings.set(name, {
      safe,
      category: detectCodeCategory(init, CAT_DIRECT_CODE),
      isLiteral: isPrimitiveLiteral(init),
    })
    if (safe) facts.safeValueVars.add(name)
    else if (!isDecl) facts.safeValueVars.delete(name)
  }

  /**
   * Invalidate allowlist tracking when a call expression invokes a mutating method.
   * @param expr - CallExpression AST node.
   * @param facts - Active lexical scope state.
   * @returns {void}
   */
  private invalidateMutatingCall(expr: AstNodeLike, facts: ScopeFacts): void {
    if (expr.callee?.type !== 'MemberAccess') return
    const obj = expr.callee.object
    const method = getMemberPropertyName(expr.callee)
    if (obj?.type !== 'Identifier' || !obj.name || !method) return
    if (ARRAY_MUTATORS.has(method) || SET_MUTATORS.has(method)) {
      invalidateAllowlistAliasGroup(facts, obj.name)
    }
  }

  /**
   * Apply side effects from assignment expressions and mutating calls on scope facts.
   * Unconditional rebinding detaches old allowlist aliases cleanly before assigning new facts.
   * @param expr - Statement expression AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @returns {void}
   */
  private processAssignmentSideEffect(
    expr: AstNodeLike | undefined | null,
    facts: ScopeFacts,
    ctx: FileIndexContext
  ): void {
    if (!expr) return
    if (expr.type === 'CallExpression') {
      this.invalidateMutatingCall(expr, facts)
      return
    }
    if (expr.type !== 'AssignmentExpression') return
    if (expr.left?.type === 'MemberAccess' && expr.left.object?.type === 'Identifier' && expr.left.object.name) {
      invalidateAllowlistAliasGroup(facts, expr.left.object.name)
      return
    }
    if (expr.left?.type !== 'Identifier') return
    const { name } = expr.left
    if (typeof name !== 'string') return
    const rhs = expr.right
    const isCompound = Boolean(expr.operator && expr.operator !== '=')
    clearIdentifierFacts(facts, name, false, !isCompound)
    if (!rhs || isCompound) return
    if (applyVmBinding(facts, name, rhs)) return
    this.recordVarSafetyAndGuards(name, rhs, undefined, facts, ctx, false)
  }

  /**
   * Walk a FunctionDefinition in an isolated child scope with hoisted declarations and local allowlist scan.
   * @param fnNode - FunctionDefinition AST node.
   * @param parentFacts - Enclosing scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processFunctionDef(
    fnNode: AstNodeLike,
    parentFacts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    const fnName = fnNode.id?.type === 'Identifier' ? fnNode.id.name : undefined
    if (fnName) clearIdentifierFacts(parentFacts, fnName, true, true)
    const fnScopeId = ctx.nextScopeId++
    const bodyStmts = toStatementList(fnNode.body)
    const unwrappedBody =
      bodyStmts.length === 1 && bodyStmts[0].type === 'ScopedStatement' ? toStatementList(bodyStmts[0].body) : bodyStmts
    const fnAllowScan = analyzeScopeAllowlists(unwrappedBody, fnScopeId)
    for (const id of fnAllowScan.unstableIds) ctx.unstableIds.add(id)
    const prevTruncated = ctx.moduleTruncated
    ctx.moduleTruncated = prevTruncated || fnAllowScan.truncated

    const childFacts = cloneScopeFacts(parentFacts, fnScopeId)
    for (const param of fnNode.parameters ?? []) {
      const pId = param.id ?? param.left
      if (pId?.type === 'Identifier' && typeof pId.name === 'string') {
        clearIdentifierFacts(childFacts, pId.name, true, true)
      }
    }
    hoistFunctionDeclarations(unwrappedBody, childFacts)
    this.walkStatements(unwrappedBody, childFacts, ctx, depth + 1, visited)
    ctx.moduleTruncated = prevTruncated
  }

  /**
   * Walk methods inside a ClassDefinition with isolated child scope facts.
   * @param classNode - ClassDefinition AST node.
   * @param parentFacts - Enclosing scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processClassDef(
    classNode: AstNodeLike,
    parentFacts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    for (const member of toStatementList(classNode.body)) {
      if (member.type === 'FunctionDefinition') {
        this.processFunctionDef(member, parentFacts, ctx, depth + 1, visited)
      } else {
        this.walkStatement(member, cloneScopeFacts(parentFacts), ctx, depth + 1, visited)
      }
    }
  }

  /**
   * Process an IfStatement with guard narrowing and conservative branch merging.
   * @param ifNode - IfStatement AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processIfStatement(
    ifNode: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    this.snapshotExpr(ifNode.test, facts, ctx, depth, visited)
    const guard = extractGuardEffect(ifNode.test, facts, ctx.sourceLines)
    const consStmts = toStatementList(ifNode.consequent)
    const altStmts = toStatementList(ifNode.alternative ?? ifNode.alternate)

    const consFacts = cloneScopeFacts(facts)
    for (const safeVar of guard.posSafe) consFacts.safeValueVars.add(safeVar)
    this.walkStatements(consStmts, consFacts, ctx, depth, visited)

    const altFacts = cloneScopeFacts(facts)
    for (const safeVar of guard.negSafe) altFacts.safeValueVars.add(safeVar)
    if (altStmts.length > 0) this.walkStatements(altStmts, altFacts, ctx, depth, visited)

    const consTerm = branchAlwaysTerminates(consStmts)
    const altTerm = altStmts.length > 0 && branchAlwaysTerminates(altStmts)
    if (consTerm && !altTerm) {
      this.replaceFactsInPlace(facts, altFacts)
    } else if (!consTerm && altTerm) {
      this.replaceFactsInPlace(facts, consFacts)
    } else if (!consTerm && !altTerm) {
      this.replaceFactsInPlace(facts, mergeBranchFacts(facts, consFacts, altFacts))
    }
  }

  /**
   * Copy merged branch facts into the active mutable scope object.
   * @param target - Mutable scope object to update.
   * @param source - Source scope state to copy from.
   * @returns {void}
   */
  private replaceFactsInPlace(target: ScopeFacts, source: ScopeFacts): void {
    target.vmNamespaces = source.vmNamespaces
    target.vmFuncs = source.vmFuncs
    target.vmScriptCtors = source.vmScriptCtors
    target.vmTempModules = source.vmTempModules
    target.shadowedGlobals = source.shadowedGlobals
    target.safeValueVars = source.safeValueVars
    target.frozenBindings = source.frozenBindings
    target.allowlists = source.allowlists
    target.allowlistAliases = source.allowlistAliases
    target.safeRegexVars = source.safeRegexVars
  }

  /**
   * Process a SwitchStatement, walking `clause.body ?? clause.consequent` and merging all exit paths.
   * @param switchNode - SwitchStatement AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  /**
   * Build the entry scope state for one switch case clause, applying fallthrough and literal narrowing.
   * @param baseFacts - Scope state before entering the switch statement.
   * @param fallthrough - Incoming fallthrough state from the previous case, if any.
   * @param discName - Simple identifier discriminant name when available.
   * @param narrowSafe - True when the discriminant can be narrowed safe in this literal case.
   * @returns {ScopeFacts} Entry scope state for the case body.
   */
  private buildCaseEntryFacts(
    baseFacts: ScopeFacts,
    fallthrough: ScopeFacts | null,
    discName: string | undefined,
    narrowSafe: boolean
  ): ScopeFacts {
    const caseFacts: ScopeFacts = fallthrough
      ? mergeBranchFacts(baseFacts, baseFacts, fallthrough)
      : cloneScopeFacts(baseFacts)
    if (discName && narrowSafe && !fallthrough) caseFacts.safeValueVars.add(discName)
    return caseFacts
  }

  /**
   * Process a SwitchStatement, walking `clause.body ?? clause.consequent` and merging all exit paths.
   * @param switchNode - SwitchStatement AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processSwitchStatement(
    switchNode: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    this.snapshotExpr(switchNode.discriminant, facts, ctx, depth, visited)
    const discName =
      switchNode.discriminant?.type === 'Identifier' && typeof switchNode.discriminant.name === 'string'
        ? switchNode.discriminant.name
        : undefined
    const exitStates: ScopeFacts[] = []
    let hasDefault = false
    let fallthrough: ScopeFacts | null = null
    let fallthroughUnsafe = false
    for (const clause of switchNode.cases ?? []) {
      const isLiteralCase = Boolean(clause.test && getStringLiteral(clause.test) !== undefined)
      if (!clause.test) hasDefault = true
      const caseFacts = this.buildCaseEntryFacts(facts, fallthrough, discName, isLiteralCase && !fallthroughUnsafe)
      const stmts = toStatementList(clause.body ?? clause.consequent)
      this.walkStatements(stmts, caseFacts, ctx, depth, visited)
      if (branchAlwaysTerminates(stmts)) {
        fallthrough = null
        fallthroughUnsafe = false
      } else if (caseTerminatesSwitch(stmts)) {
        exitStates.push(caseFacts)
        fallthrough = null
        fallthroughUnsafe = false
      } else {
        fallthrough = caseFacts
        fallthroughUnsafe = !isLiteralCase || fallthroughUnsafe
      }
    }
    this.mergeSwitchExits(facts, exitStates, fallthrough, hasDefault)
  }

  /**
   * Merge all reachable switch exit paths back into the enclosing scope state.
   * @param facts - Enclosing scope state.
   * @param exitStates - Exit states collected from terminating cases.
   * @param fallthrough - Remaining non-terminated fallthrough state if present.
   * @param hasDefault - True when the switch contains an explicit default clause.
   * @returns {void}
   */
  private mergeSwitchExits(
    facts: ScopeFacts,
    exitStates: ScopeFacts[],
    fallthrough: ScopeFacts | null,
    hasDefault: boolean
  ): void {
    if (fallthrough) exitStates.push(fallthrough)
    if (!hasDefault) exitStates.push(cloneScopeFacts(facts))
    if (exitStates.length === 0) return
    let merged = exitStates[0]
    for (let i = 1; i < exitStates.length; i++) merged = mergeBranchFacts(facts, merged, exitStates[i])
    this.replaceFactsInPlace(facts, merged)
  }

  /**
   * Process a TryStatement conservatively across try, catch, and finally blocks.
   * Merges try/catch states before walking finally so post-try mutations are never discarded.
   * @param tryNode - TryStatement AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processTryStatement(
    tryNode: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const preFacts = cloneScopeFacts(facts)
    const tryFacts = cloneScopeFacts(facts)
    const tryStmts = toStatementList(tryNode.body)
    const tryUnsafeAssigned = collectPotentiallyUnsafeTryTargets(tryStmts, preFacts)
    this.walkStatements(tryStmts, tryFacts, ctx, depth, visited)
    const catchBase = mergeBranchFacts(preFacts, preFacts, tryFacts)
    for (const name of tryUnsafeAssigned) clearIdentifierFacts(catchBase, name, false, false)
    const handlers = tryNode.handlers ?? []
    let combined = tryFacts
    for (const handler of handlers) {
      const catchFacts = cloneScopeFacts(catchBase)
      for (const paramName of getCatchParamNames(handler)) {
        clearIdentifierFacts(catchFacts, paramName, true, true)
      }
      this.walkStatements(toStatementList(handler.body), catchFacts, ctx, depth, visited)
      combined = mergeBranchFacts(preFacts, combined, catchFacts)
    }
    if (tryNode.finalizer) {
      const finallyBase = mergeBranchFacts(preFacts, combined, catchBase)
      this.walkStatements(toStatementList(tryNode.finalizer), finallyBase, ctx, depth, visited)
      combined = finallyBase
    }
    this.replaceFactsInPlace(facts, combined)
  }

  /**
   * Process a loop statement, pre-invalidating loop-mutated variables and merging exit state.
   * @param loopNode - Loop AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private processLoopStatement(
    loopNode: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const loopFacts = cloneScopeFacts(facts)
    if (loopNode.init && !Array.isArray(loopNode.init)) {
      this.walkStatement(loopNode.init, loopFacts, ctx, depth, visited)
    }
    const mutated = new Set<string>()
    for (const bodyStmt of toStatementList(loopNode.body)) collectAssignedVars(bodyStmt, mutated)
    collectAssignedVars(loopNode.update, mutated)
    for (const name of mutated) clearIdentifierFacts(loopFacts, name, false, false)
    this.snapshotExpr(loopNode.test, loopFacts, ctx, depth, visited)
    this.walkStatements(toStatementList(loopNode.body), loopFacts, ctx, depth, visited)
    this.snapshotExpr(loopNode.update, loopFacts, ctx, depth, visited)
    this.replaceFactsInPlace(facts, mergeBranchFacts(facts, facts, loopFacts))
  }

  /**
   * Recursively record snapshots for all CallExpression and NewExpression nodes in an expression.
   * @param expr - Expression AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param depth - Current recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private snapshotExpr(
    expr: AstNodeLike | undefined | null,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH || visited.has(expr)) return
    visited.add(expr)
    if (expr.type === 'FunctionDefinition') {
      this.processFunctionDef(expr, facts, ctx, depth, visited)
      visited.delete(expr)
      return
    }
    if (expr.type === 'CallExpression' || expr.type === 'NewExpression') {
      ctx.snapshots.set(expr, snapshotFacts(facts))
    }
    this.snapshotExprChildren(expr, facts, ctx, depth + 1, visited)
    visited.delete(expr)
  }

  /**
   * Visit one AST child value (array or single node) during expression snapshotting.
   * @param value - Property value from parent AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param nextDepth - Next recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private visitExprChild(
    value: unknown,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    nextDepth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (!value || typeof value !== 'object') return
    if (Array.isArray(value)) {
      for (const item of value) this.snapshotExpr(item as AstNodeLike, facts, ctx, nextDepth, visited)
      return
    }
    this.snapshotExpr(value as AstNodeLike, facts, ctx, nextDepth, visited)
  }

  /**
   * Recurse into expression children while skipping AST metadata keys.
   * @param expr - Parent expression AST node.
   * @param facts - Active lexical scope state.
   * @param ctx - File indexing context.
   * @param nextDepth - Next recursion depth.
   * @param visited - Active ancestor nodes.
   * @returns {void}
   */
  private snapshotExprChildren(
    expr: AstNodeLike,
    facts: ScopeFacts,
    ctx: FileIndexContext,
    nextDepth: number,
    visited: Set<AstNodeLike>
  ): void {
    for (const [key, value] of Object.entries(expr)) {
      if (SKIP_AST_KEYS.has(key)) continue
      this.visitExprChild(value, facts, ctx, nextDepth, visited)
    }
  }

  /**
   * Inspect CallExpression nodes against verified `vm.*`, `Function`, and `eval` sinks.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - CallExpression AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload containing `fclos` and `callInfo`.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkCodeInjectionSink(node, fclos, callInfo, state)
  }

  /**
   * Introduce configured return-value taint sources after function calls.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - CallExpression AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload containing `fclos` and `ret`.
   * @returns {void}
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
  }

  /**
   * Inspect `new` expressions against `new vm.Script` and `new Function`.
   * @param analyzer - Analyzer instance.
   * @param scope - Current scope.
   * @param node - NewExpression AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload containing `fclos` and constructor arguments.
   * @returns {void}
   */
  triggerAtNewExprAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    const { fclos } = info
    const callInfo = getOrBuildCallInfo(info)
    this.checkCodeInjectionSink(node, fclos, callInfo, state)
  }

  /**
   * Evaluate a call or `new` site for context-aware code injection findings.
   * Expands static inline spreads while failing closed on dynamic spread elements.
   * @param node - CallExpression or NewExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call argument metadata.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkCodeInjectionSink(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    if (!hasStrictFourCoordLoc(node?.loc)) return
    const snapshot = this.callGuardSnapshots.get(node)
    if (!snapshot) return
    const sinkMatch = resolveSinkMatch(node, snapshot)
    if (!sinkMatch) return

    const rawAstArgs = Array.isArray(node.arguments) ? node.arguments : []
    const expanded = expandStaticSpreadArgs(rawAstArgs)
    const symArgs = callInfo?.callArgs?.args ?? []
    const maxArgIdx = sinkMatch.checkAllArgs ? Math.max(expanded.args.length, symArgs.length) - 1 : 0
    for (let idx = 0; idx <= maxArgIdx; idx++) {
      const astArg = expanded.hasDynamicSpread ? undefined : expanded.args[idx]
      this.checkSingleArgSlot(node, fclos, astArg, symArgs, idx, sinkMatch, snapshot, state)
    }
  }

  /**
   * Check a single code argument slot for safety guards and tainted symbolic flow.
   * @param node - Sink AST node.
   * @param fclos - Callee symbolic value.
   * @param astArg - AST node for the argument slot.
   * @param symArgs - Symbolic argument entries.
   * @param argIndex - Argument index being evaluated.
   * @param sinkMatch - Matched sink specification.
   * @param snapshot - Call-site provenance and guard snapshot.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkSingleArgSlot(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    astArg: AstNodeLike | undefined,
    symArgs: CallArgLike[],
    argIndex: number,
    sinkMatch: SinkMatch,
    snapshot: CallSiteSnapshot,
    state: any
  ): void {
    if (astArg && isExpressionSafe(astArg, snapshot.safeValueVars, snapshot.frozenBindings, snapshot.shadowedGlobals)) {
      return
    }
    const candidates = symArgs
      .filter((entry) => entry.index === argIndex && entry.value)
      .map((entry) => entry.value as SymbolicValueLike)
    if (candidates.length === 0) return

    const frozenCat =
      astArg?.type === 'Identifier' && astArg.name ? snapshot.frozenBindings.get(astArg.name)?.category : undefined
    const category =
      frozenCat && frozenCat !== CAT_DIRECT_CODE ? frozenCat : detectCodeCategory(astArg, sinkMatch.defaultCategory)
    const desc = `[${category}] ${sinkMatch.apiName} evaluates dynamically constructed or untrusted code (CWE-94/CWE-95).`
    this.reportTaintedCandidates(node, fclos, candidates, sinkMatch.sinkRule, argIndex, desc, state)
  }

  /**
   * Report deduplicated CWE-94/CWE-95 findings for tainted argument candidates across active JS taint tags.
   * @param node - Sink AST node.
   * @param fclos - Callee symbolic value.
   * @param candidates - Symbolic values for the target code argument slot.
   * @param sinkRule - Distinct canonical sink rule ID.
   * @param argIndex - Argument slot index.
   * @param description - Human-readable diagnostic description.
   * @param state - Symbolic state with callstack and callsites.
   * @returns {void}
   */
  private reportTaintedCandidates(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    candidates: SymbolicValueLike[],
    sinkRule: string,
    argIndex: number,
    description: string,
    state: any
  ): void {
    const cleanFclos =
      fclos && typeof fclos.qid === 'string' ? { ...fclos, qid: fclos.qid.replace(COPY_CLONE_TAG_REGEX, '') } : fclos
    const ruleName = `${sinkRule}\nSINK Attribute: ${SINK_ATTRIBUTE_STR}`
    for (const tag of SUPPORTED_TAINT_TAGS) {
      const matched = SanitizerChecker.findTagAndMatchedSanitizer(node, cleanFclos, candidates, null, tag, true, []) as
        | TaintMatchResult[]
        | undefined
      if (!Array.isArray(matched) || matched.length === 0) continue
      this.emitFindingsForMatches(node, cleanFclos, matched, tag, sinkRule, argIndex, ruleName, description, state)
      return
    }
  }

  /**
   * Build, deduplicate, and register findings for matched taint results.
   * @param node - Sink AST node.
   * @param fclos - Callee symbolic value.
   * @param matched - Matched sanitizer/taint results.
   * @param tag - Matched taint tag name.
   * @param sinkRule - Canonical sink rule ID.
   * @param argIndex - Argument slot index.
   * @param ruleName - Formatted ruleName carrying sink attribute metadata.
   * @param description - Diagnostic finding description.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private emitFindingsForMatches(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    matched: TaintMatchResult[],
    tag: string,
    sinkRule: string,
    argIndex: number,
    ruleName: string,
    description: string,
    state: any
  ): void {
    for (const item of matched) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        description,
        node,
        item.nd,
        fclos,
        tag,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!finding) continue
      finding.ruleId = sinkRule
      finding.cwe = CWE_PRIMARY
      const epKey = String(finding.entrypoint?.functionName ?? finding.entrypoint?.filePath ?? '')
      const siteKey = buildSiteKey(node, sinkRule, argIndex, epKey)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = VmCodeInjectionChecker

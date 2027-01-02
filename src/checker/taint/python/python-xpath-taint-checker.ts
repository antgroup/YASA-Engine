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

const CHECKER_ID = 'taint_flow_python_xpath'
const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const CWE_643 = 'CWE-643'
const MAX_AST_DEPTH = 32

const COPY_CLONE_TAG_REGEX = /<(?:copied|cloned|nested)_[^>]*>/g
const SYMUUID_PREFIX_REGEX = /^symuuid_[0-9a-f]+\.([A-Za-z_][A-Za-z0-9_]*)$/

const XPATH_METHODS = new Set(['xpath', 'find', 'findall', 'findtext', 'iterfind'])
const LXML_XPATH_METHODS = new Set(['xpath', 'find', 'findall', 'findtext', 'iterfind'])
const ELEMENTTREE_METHODS = new Set(['find', 'findall', 'findtext', 'iterfind'])
const LXML_CTORS = new Set(['XPath', 'ETXPath'])
const LXML_FACTORY_FUNCS = new Set([
  'parse',
  'fromstring',
  'XML',
  'HTML',
  'Element',
  'SubElement',
  'ElementTree',
  'document_fromstring',
  'fragment_fromstring',
])
const ET_FACTORY_FUNCS = new Set(['parse', 'fromstring', 'XML', 'Element', 'SubElement', 'ElementTree'])
const CHAIN_XML_ELEMENT_METHODS = new Set(['getroot', 'getparent', 'find'])
const SELECTOR_CHAIN_METHODS = new Set(['xpath', 'css'])
const NON_XML_RETURN_METHODS = new Set(['findtext', 'findall', 'iterfind'])
const SAFE_VALUE_BUILTINS = new Set(['int', 'float', 'bool'])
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
const SHADOWABLE_TOP_MODULES = new Set(['lxml', 'xml', 'defusedxml', 'parsel', 'scrapy', 're'])
const LIB_LXML_ETREE = 'lxml.etree' as const
const LIB_LXML_HTML = 'lxml.html' as const
const LIB_ET = 'xml.etree.ElementTree' as const
const LIB_ET_C = 'xml.etree.cElementTree' as const
const LIB_DEFUSED_ET = 'defusedxml.ElementTree' as const
const LIB_DEFUSED_ET_C = 'defusedxml.cElementTree' as const
const LIB_DEFUSED_LXML = 'defusedxml.lxml' as const
const LIB_PARSEL_SELECTOR = 'parsel.Selector' as const
const LIB_SCRAPY_SELECTOR = 'scrapy.Selector' as const
const LIB_SCRAPY_RESPONSE = 'scrapy.Response' as const
const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_IDENT = 'Identifier'
const NODE_CALL = 'CallExpression'
const NODE_MEMBER = 'MemberAccess'
const NODE_BIN = 'BinaryExpression'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IMPORT = 'ImportExpression'
const NODE_SPREAD = 'SpreadElement'
const NODE_DEREF = 'DereferenceExpression'
const CAT_DIRECT_XPATH = 'direct-xpath' as const
const CAT_STRING_CONCAT = 'string-concat' as const
const CAT_PERCENT_FORMAT = 'percent-format' as const
const CAT_STR_FORMAT = 'str-format' as const
const KW_FULLMATCH_ALLOWED = new Set(['pattern', 'string'])
const KW_RESUB_ALLOWED = new Set(['pattern', 'repl', 'string', 'count'])

const SCRAPY_SPIDER_BASES = new Set(['Spider', 'CrawlSpider', 'XMLFeedSpider', 'CSVFeedSpider', 'SitemapSpider'])
const SCRAPY_RESPONSE_METHODS = new Set(['parse', 'parse_item', 'parse_start_url'])
const SAFE_RESULT: XpathClassification = { safe: true, category: CAT_DIRECT_XPATH, reason: '' }

const XML_FACTORY_GROUP =
  '(?:parse|fromstring|XML|HTML|Element|SubElement|ElementTree|document_fromstring|fragment_fromstring)'
const XML_ELEM_CHAIN_SUFFIX = '(?:\\.(?:getroot|getparent|find)\\([^)]*\\))*$'
const LXML_MOD_PREFIX_REGEX = new RegExp(
  `^<global>\\.(?:syslib_from\\.)?(?:[A-Za-z0-9_.]+\\.)?lxml\\.(etree|html)\\.${XML_FACTORY_GROUP}\\([^)]*\\)${XML_ELEM_CHAIN_SUFFIX}`
)
const ET_MOD_PREFIX_REGEX = new RegExp(
  `^<global>\\.(?:syslib_from\\.)?(?:[A-Za-z0-9_.]+\\.)?xml\\.(?:etree\\.)?(?:ElementTree|cElementTree)\\.(?:parse|fromstring|XML|Element|SubElement|ElementTree)\\([^)]*\\)${XML_ELEM_CHAIN_SUFFIX}`
)
const DEFUSED_ET_PREFIX_REGEX = new RegExp(
  `^<global>\\.(?:syslib_from\\.)?(?:[A-Za-z0-9_.]+\\.)?defusedxml\\.(ElementTree|cElementTree|lxml)\\.${XML_FACTORY_GROUP}\\([^)]*\\)${XML_ELEM_CHAIN_SUFFIX}`
)
const PARSEL_SELECTOR_REGEX =
  /^<global>\.(?:syslib_from\.)?(?:[A-Za-z0-9_.]+\.)?(parsel|scrapy)\.(?:selector\.)?Selector\([^)]*\)(?:\.(?:xpath|css)\([^)]*\))*$/
const DIRECT_LXML_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?(?:[A-Za-z0-9_.]+\.)?lxml\.etree\.(XPath|ETXPath)$/
const SAFE_SINGLE_CHAR_REGEX = /^[a-zA-Z0-9_]$/

type XpathCategory =
  | typeof CAT_DIRECT_XPATH
  | typeof CAT_STRING_CONCAT
  | typeof CAT_PERCENT_FORMAT
  | typeof CAT_STR_FORMAT
type XmlLibrary =
  | typeof LIB_LXML_ETREE
  | typeof LIB_LXML_HTML
  | typeof LIB_ET
  | typeof LIB_DEFUSED_ET
  | typeof LIB_DEFUSED_LXML
  | typeof LIB_PARSEL_SELECTOR
  | typeof LIB_SCRAPY_SELECTOR
  | typeof LIB_SCRAPY_RESPONSE

interface AstLocLike {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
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
  properties?: Array<{ key?: AstNodeLike; value?: AstNodeLike }>
  parameters?: Array<{ id?: { name?: string } }>
  supers?: AstNodeLike[]
  body?: AstNodeLike | AstNodeLike[]
  handlers?: Array<{ body?: AstNodeLike | AstNodeLike[] }>
  finalizer?: AstNodeLike | AstNodeLike[]
  expression?: AstNodeLike
  from?: { value?: string } | null
  imported?: { name?: string; value?: string } | null
  local?: { name?: string } | null
  loc?: AstLocLike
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

interface TaintMatchResult {
  nd: SymbolicValueLike
  matchedSanitizerTags: unknown[]
}

interface SinkMatch {
  sinkRule: string
  apiName: string
  kwNames: string[]
}

interface ImportState {
  lxmlEtreeAliases: Set<string>
  lxmlHtmlAliases: Set<string>
  lxmlXpathCtors: Map<string, string>
  lxmlFactories: Set<string>
  etAliases: Set<string>
  etFactories: Set<string>
  defusedEtAliases: Set<string>
  defusedEtFactories: Set<string>
  defusedLxmlAliases: Set<string>
  parselAliases: Set<string>
  parselSelectorCtors: Set<string>
  scrapyAliases: Set<string>
  scrapySelectorCtors: Set<string>
  scrapySpiderBases: Set<string>
  reAliases: Set<string>
  reFullmatchNames: Set<string>
  reSubNames: Set<string>
}

interface FrozenSpreadElem {
  safe: boolean
  isLiteral: boolean
  category: XpathCategory
  astExpr: AstNodeLike
}

interface FrozenExprBinding {
  safe: boolean
  category: XpathCategory
  isLiteral: boolean
  isMutableSequence?: boolean
  spreadElems?: FrozenSpreadElem[]
  defExpr: AstNodeLike
}

interface GuardFacts {
  imports: ImportState
  allowlistAliases: Map<string, Set<string>>
  mutableSeqAliases: Map<string, Set<string>>
  trustedAllowlists: Set<string>
  moduleUnstableAllowlists: Set<string>
  moduleAllowlistTruncated: boolean
  fnGlobals: Set<string>
  safeExprVars: Set<string>
  xmlReceivers: Map<string, XmlLibrary>
  frozenBindings: Map<string, FrozenExprBinding>
  shadowedVars: Set<string>
}

interface CallSiteSnapshot {
  imports: ImportState
  safeExprVars: Set<string>
  xmlReceivers: Map<string, XmlLibrary>
  frozenBindings: Map<string, FrozenExprBinding>
  shadowedVars: Set<string>
}

interface GuardBranchResult {
  positive: Set<string>
  negative: Set<string>
}

interface XpathClassification {
  safe: boolean
  category: XpathCategory
  reason: string
}

interface ResolvedXpathSlot {
  status: 'resolved' | 'ambiguous' | 'missing'
  astExpr?: AstNodeLike
  frozenElem?: FrozenSpreadElem
  symCandidates: SymbolicValueLike[]
}

interface StabilityScanCtx {
  assignCounts: Map<string, number>
  unstable: Set<string>
  aliasEdges: Map<string, Set<string>>
  isTopLevel: boolean
  fnLocals: Set<string>
  fnGlobals: Set<string>
  localToModule: Map<string, Set<string>>
  isConditional: boolean
  scanTruncated: boolean
}

/**
 * Create an empty statement-ordered `ImportState` container.
 * @returns {ImportState} Empty import bindings.
 */
function createEmptyImportState(): ImportState {
  return {
    lxmlEtreeAliases: new Set(),
    lxmlHtmlAliases: new Set(),
    lxmlXpathCtors: new Map(),
    lxmlFactories: new Set(),
    etAliases: new Set(),
    etFactories: new Set(),
    defusedEtAliases: new Set(),
    defusedEtFactories: new Set(),
    defusedLxmlAliases: new Set(),
    parselAliases: new Set(),
    parselSelectorCtors: new Set(),
    scrapyAliases: new Set(),
    scrapySelectorCtors: new Set(),
    scrapySpiderBases: new Set(),
    reAliases: new Set(),
    reFullmatchNames: new Set(),
    reSubNames: new Set(),
  }
}

/**
 * Clone an `ImportState` so nested scopes or branches stay isolated.
 * @param src - Source import state.
 * @returns {ImportState} Independent cloned import state.
 */
function cloneImportState(src: ImportState): ImportState {
  return {
    lxmlEtreeAliases: new Set(src.lxmlEtreeAliases),
    lxmlHtmlAliases: new Set(src.lxmlHtmlAliases),
    lxmlXpathCtors: new Map(src.lxmlXpathCtors),
    lxmlFactories: new Set(src.lxmlFactories),
    etAliases: new Set(src.etAliases),
    etFactories: new Set(src.etFactories),
    defusedEtAliases: new Set(src.defusedEtAliases),
    defusedEtFactories: new Set(src.defusedEtFactories),
    defusedLxmlAliases: new Set(src.defusedLxmlAliases),
    parselAliases: new Set(src.parselAliases),
    parselSelectorCtors: new Set(src.parselSelectorCtors),
    scrapyAliases: new Set(src.scrapyAliases),
    scrapySelectorCtors: new Set(src.scrapySelectorCtors),
    scrapySpiderBases: new Set(src.scrapySpiderBases),
    reAliases: new Set(src.reAliases),
    reFullmatchNames: new Set(src.reFullmatchNames),
    reSubNames: new Set(src.reSubNames),
  }
}

/**
 * Remove any tracked XML/Selector/regex import binding for `name`.
 * @param state - Mutable import state.
 * @param name - Local identifier being rebound or shadowed.
 * @returns {void}
 */
function revokeImportBinding(state: ImportState, name: string): void {
  state.lxmlEtreeAliases.delete(name)
  state.lxmlHtmlAliases.delete(name)
  state.lxmlXpathCtors.delete(name)
  state.lxmlFactories.delete(name)
  state.etAliases.delete(name)
  state.etFactories.delete(name)
  state.defusedEtAliases.delete(name)
  state.defusedEtFactories.delete(name)
  state.defusedLxmlAliases.delete(name)
  state.parselAliases.delete(name)
  state.parselSelectorCtors.delete(name)
  state.scrapyAliases.delete(name)
  state.scrapySelectorCtors.delete(name)
  state.scrapySpiderBases.delete(name)
  state.reAliases.delete(name)
  state.reFullmatchNames.delete(name)
  state.reSubNames.delete(name)
}

/**
 * Clear all tracked `re` module bindings (used when local `re.py` shadows stdlib `re`).
 * @param state - Mutable import state.
 * @returns {void}
 */
function clearReImports(state: ImportState): void {
  state.reAliases.clear()
  state.reFullmatchNames.clear()
  state.reSubNames.clear()
}

/**
 * Intersect two string sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Common elements.
 */
function intersectSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>()
  for (const item of a) {
    if (b.has(item)) out.add(item)
  }
  return out
}

/**
 * Union two string sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<string>} Union set.
 */
function unionSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set(a)
  for (const item of b) out.add(item)
  return out
}

/**
 * Intersect two maps retaining identical key/value pairs.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<K, V>} Common map entries.
 */
function intersectMaps<K, V>(a: Map<K, V>, b: Map<K, V>): Map<K, V> {
  const out = new Map<K, V>()
  for (const [k, v] of a) {
    if (b.get(k) === v) out.set(k, v)
  }
  return out
}

/**
 * Conservatively intersect two `ImportState` objects after branching control flow.
 * @param a - First import state.
 * @param b - Second import state.
 * @returns {ImportState} Common verified import bindings.
 */
function intersectImportStates(a: ImportState, b: ImportState): ImportState {
  return {
    lxmlEtreeAliases: intersectSets(a.lxmlEtreeAliases, b.lxmlEtreeAliases),
    lxmlHtmlAliases: intersectSets(a.lxmlHtmlAliases, b.lxmlHtmlAliases),
    lxmlXpathCtors: intersectMaps(a.lxmlXpathCtors, b.lxmlXpathCtors),
    lxmlFactories: intersectSets(a.lxmlFactories, b.lxmlFactories),
    etAliases: intersectSets(a.etAliases, b.etAliases),
    etFactories: intersectSets(a.etFactories, b.etFactories),
    defusedEtAliases: intersectSets(a.defusedEtAliases, b.defusedEtAliases),
    defusedEtFactories: intersectSets(a.defusedEtFactories, b.defusedEtFactories),
    defusedLxmlAliases: intersectSets(a.defusedLxmlAliases, b.defusedLxmlAliases),
    parselAliases: intersectSets(a.parselAliases, b.parselAliases),
    parselSelectorCtors: intersectSets(a.parselSelectorCtors, b.parselSelectorCtors),
    scrapyAliases: intersectSets(a.scrapyAliases, b.scrapyAliases),
    scrapySelectorCtors: intersectSets(a.scrapySelectorCtors, b.scrapySelectorCtors),
    scrapySpiderBases: intersectSets(a.scrapySpiderBases, b.scrapySpiderBases),
    reAliases: intersectSets(a.reAliases, b.reAliases),
    reFullmatchNames: intersectSets(a.reFullmatchNames, b.reFullmatchNames),
    reSubNames: intersectSets(a.reSubNames, b.reSubNames),
  }
}

/**
 * Deep-clone a map of alias names to root identifier sets.
 * @param src - Source alias map.
 * @returns {Map<string, Set<string>>} Cloned alias map.
 */
function cloneRootMap(src: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  for (const [k, v] of src) out.set(k, new Set(v))
  return out
}

/**
 * Union two alias maps so conditional branches preserve all possible target roots.
 * @param a - First branch alias map.
 * @param b - Second branch alias map.
 * @returns {Map<string, Set<string>>} Merged possible-root alias map.
 */
function unionRootMaps(a: Map<string, Set<string>>, b: Map<string, Set<string>>): Map<string, Set<string>> {
  const out = cloneRootMap(a)
  for (const [k, v] of b) {
    const existing = out.get(k) ?? new Set<string>()
    for (const root of v) existing.add(root)
    out.set(k, existing)
  }
  return out
}

/**
 * Create an empty flow-sensitive `GuardFacts` state.
 * @returns {GuardFacts} Empty guard facts state.
 */
function createEmptyGuardFacts(): GuardFacts {
  return {
    imports: createEmptyImportState(),
    allowlistAliases: new Map(),
    mutableSeqAliases: new Map(),
    trustedAllowlists: new Set(),
    moduleUnstableAllowlists: new Set(),
    moduleAllowlistTruncated: false,
    fnGlobals: new Set(),
    safeExprVars: new Set(),
    xmlReceivers: new Map(),
    frozenBindings: new Map(),
    shadowedVars: new Set(),
  }
}

/**
 * Clone a `GuardFacts` state for isolated branch traversal.
 * @param facts - Source guard facts.
 * @returns {GuardFacts} Independent cloned state.
 */
function cloneGuardFacts(facts: GuardFacts): GuardFacts {
  return {
    imports: cloneImportState(facts.imports),
    allowlistAliases: cloneRootMap(facts.allowlistAliases),
    mutableSeqAliases: cloneRootMap(facts.mutableSeqAliases),
    trustedAllowlists: new Set(facts.trustedAllowlists),
    moduleUnstableAllowlists: new Set(facts.moduleUnstableAllowlists),
    moduleAllowlistTruncated: facts.moduleAllowlistTruncated,
    fnGlobals: new Set(facts.fnGlobals),
    safeExprVars: new Set(facts.safeExprVars),
    xmlReceivers: new Map(facts.xmlReceivers),
    frozenBindings: new Map(facts.frozenBindings),
    shadowedVars: new Set(facts.shadowedVars),
  }
}

/**
 * Capture an immutable snapshot of live `GuardFacts` at a call expression.
 * @param facts - Live guard facts.
 * @returns {CallSiteSnapshot} Immutable call-site snapshot.
 */
function snapshotGuardFacts(facts: GuardFacts): CallSiteSnapshot {
  return {
    imports: cloneImportState(facts.imports),
    safeExprVars: new Set(facts.safeExprVars),
    xmlReceivers: new Map(facts.xmlReceivers),
    frozenBindings: new Map(facts.frozenBindings),
    shadowedVars: new Set(facts.shadowedVars),
  }
}

/**
 * Conservatively join two `GuardFacts` states after reconverging control-flow paths.
 * Unions possible alias root sets so conditional aliases cannot lose potential mutation targets.
 * @param a - First exit state.
 * @param b - Second exit state.
 * @returns {GuardFacts} Joined state.
 */
function intersectGuardFacts(a: GuardFacts, b: GuardFacts): GuardFacts {
  return {
    imports: intersectImportStates(a.imports, b.imports),
    allowlistAliases: unionRootMaps(a.allowlistAliases, b.allowlistAliases),
    mutableSeqAliases: unionRootMaps(a.mutableSeqAliases, b.mutableSeqAliases),
    trustedAllowlists: intersectSets(a.trustedAllowlists, b.trustedAllowlists),
    moduleUnstableAllowlists: unionSets(a.moduleUnstableAllowlists, b.moduleUnstableAllowlists),
    moduleAllowlistTruncated: a.moduleAllowlistTruncated || b.moduleAllowlistTruncated,
    fnGlobals: unionSets(a.fnGlobals, b.fnGlobals),
    safeExprVars: intersectSets(a.safeExprVars, b.safeExprVars),
    xmlReceivers: intersectMaps(a.xmlReceivers, b.xmlReceivers),
    frozenBindings: intersectMaps(a.frozenBindings, b.frozenBindings),
    shadowedVars: unionSets(a.shadowedVars, b.shadowedVars),
  }
}

/**
 * Copy all fields from `source` into mutable `target` guard facts.
 * @param target - Target guard facts mutated in place.
 * @param source - Source merged guard facts.
 * @returns {void}
 */
function assignGuardFacts(target: GuardFacts, source: GuardFacts): void {
  target.imports = source.imports
  target.allowlistAliases = source.allowlistAliases
  target.mutableSeqAliases = source.mutableSeqAliases
  target.trustedAllowlists = source.trustedAllowlists
  target.moduleUnstableAllowlists = source.moduleUnstableAllowlists
  target.moduleAllowlistTruncated = source.moduleAllowlistTruncated
  target.fnGlobals = source.fnGlobals
  target.safeExprVars = source.safeExprVars
  target.xmlReceivers = source.xmlReceivers
  target.frozenBindings = source.frozenBindings
  target.shadowedVars = source.shadowedVars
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
 * Return the normalized parent directory for a source file path.
 * @param sourceFile - File path string.
 * @returns {string} Parent directory path.
 */
function getNormalizedDir(sourceFile: string): string {
  const norm = normalizePath(sourceFile)
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(0, idx) : ''
}

/**
 * Convert a file path to a project-relative canonical path for lookup and deduplication.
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
 * Remove YASA copy/clone/nested tags from a qualified ID.
 * @param qid - Raw qualified ID.
 * @returns {string} Cleaned qualified ID.
 */
function stripCopyCloneTags(qid: string): string {
  return qid.replace(COPY_CLONE_TAG_REGEX, '')
}

/**
 * Verify that an AST location has all four finite numeric coordinates (`startLine`, `startCol`, `endLine`, `endCol`).
 * @param loc - AST location metadata.
 * @returns {boolean} True when all four coordinates are finite numbers.
 */
function hasStrictFourCoordLoc(loc: AstLocLike | undefined): boolean {
  return Boolean(
    loc &&
    Number.isFinite(loc.start?.line) &&
    Number.isFinite(loc.start?.column) &&
    Number.isFinite(loc.end?.line) &&
    Number.isFinite(loc.end?.column)
  )
}

/**
 * Extract an AST identifier name string when `id` is `{ name }` or a plain string.
 * @param id - AST id field.
 * @returns {string | undefined} Identifier name string.
 */
function getAstIdName(id: AstNodeLike['id']): string | undefined {
  if (typeof id === 'string') return id
  return typeof id?.name === 'string' ? id.name : undefined
}

/**
 * Determine whether a symbolic value is backed by local project AST instead of an external library.
 * @param val - Symbolic value to check.
 * @returns {boolean} True when local project symbol.
 */
function isLocalProjectSymbol(val: SymbolicValueLike | undefined): boolean {
  if (!val) return true
  return val.vtype === 'fclos' || Boolean(val.ast?.node) || val.node_module === false
}

/**
 * Determine whether a receiver symbolic value refers to a local class or function definition.
 * @param receiver - Receiver symbolic value.
 * @returns {boolean} True when local definition.
 */
function isLocalReceiver(receiver: SymbolicValueLike | undefined): boolean {
  if (!receiver || receiver.vtype === 'fclos') return true
  const astType = receiver.ast?.node?.type
  return astType === 'ClassDefinition' || astType === 'FunctionDefinition'
}

/**
 * Flatten a MemberAccess chain into a dotted identifier name with cycle and depth guards.
 * @param node - AST expression node.
 * @param visited - Visited AST nodes on current path.
 * @param depth - Current recursion depth.
 * @returns {string} Dotted name or empty string when non-static or cyclic.
 */
function getDottedAstName(
  node: AstNodeLike | undefined,
  visited: Set<AstNodeLike> = new Set(),
  depth: number = 0
): string {
  if (!node || depth > MAX_AST_DEPTH || visited.has(node)) return ''
  if (node.type === NODE_IDENT && typeof node.name === 'string') return node.name
  if (node.type === NODE_MEMBER && typeof node.property?.name === 'string') {
    visited.add(node)
    const prefix = getDottedAstName(node.object, visited, depth + 1)
    visited.delete(node)
    return prefix ? `${prefix}.${node.property.name}` : ''
  }
  return ''
}

/**
 * Build candidate importing-module prefixes for a source file path.
 * @param sourceFile - Source file path.
 * @returns {Set<string>} Module prefix candidates without `<global>.`.
 */
function getFileModulePrefixes(sourceFile: string | undefined): Set<string> {
  const prefixes = new Set<string>()
  if (!sourceFile) return prefixes
  const rel = toCanonicalRelativePath(sourceFile).replace(/\.py$/, '')
  if (!rel) return prefixes
  const dotted = rel.replace(/\//g, '.')
  prefixes.add(dotted)
  const parts = dotted.split('.')
  const last = parts[parts.length - 1]
  if (last) prefixes.add(last)
  return prefixes
}

/**
 * Match a qualified ID against `<global>.(syslib_from.|<fileMod>.)?<suffix>`.
 * @param cleanQid - Cleaned qualified ID.
 * @param suffix - Expected module/symbol suffix.
 * @param sourceFile - Source file path.
 * @returns {boolean} True when matched.
 */
function matchesExternalSymbol(cleanQid: string, suffix: string, sourceFile: string | undefined): boolean {
  if (cleanQid === `<global>.${suffix}` || cleanQid === `<global>.syslib_from.${suffix}`) return true
  if (!cleanQid.startsWith('<global>.') || !cleanQid.endsWith(`.${suffix}`)) return false
  const middle = cleanQid.slice('<global>.'.length, cleanQid.length - suffix.length - 1)
  return Boolean(middle && getFileModulePrefixes(sourceFile).has(middle))
}

/**
 * Record a package-level shadow when a directory contains `<pkg>/__init__.py`.
 * @param dir - Normalized parent directory.
 * @param base - File basename.
 * @param addShadow - Callback registering a shadowed module directory.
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
 * Collect local Python files/packages present in `fileManager` that shadow tracked modules
 * in the same directory. Note: single-file scans cannot observe sibling files outside the scan root.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map from module name to shadowed directory paths.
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
 * Check whether a top-level module is shadowed by a local file/package in the same directory.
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
 * Extract the imported symbol name from an `ImportExpression` AST node.
 * @param init - `ImportExpression` AST node.
 * @returns {string | undefined} Imported name if statically known.
 */
function extractImportedName(init: AstNodeLike): string | undefined {
  if (typeof init.imported?.name === 'string') return init.imported.name
  if (typeof init.imported?.value === 'string') return init.imported.value
  return undefined
}

/**
 * Register `from lxml...` imports into `ImportState`.
 * @param info - Import state accumulator.
 * @param fromVal - Module path string.
 * @param importedName - Original imported symbol name.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked binding was recorded.
 */
function recordLxmlFromImport(info: ImportState, fromVal: string, importedName: string, localName: string): boolean {
  if (fromVal === 'lxml') {
    if (importedName === 'etree') {
      info.lxmlEtreeAliases.add(localName)
      return true
    }
    if (importedName === 'html') {
      info.lxmlHtmlAliases.add(localName)
      return true
    }
    return false
  }
  if (fromVal !== LIB_LXML_ETREE && fromVal !== LIB_LXML_HTML) return false
  let matched = false
  if (fromVal === LIB_LXML_ETREE && LXML_CTORS.has(importedName)) {
    info.lxmlXpathCtors.set(localName, importedName)
    matched = true
  }
  if (LXML_FACTORY_FUNCS.has(importedName)) {
    info.lxmlFactories.add(localName)
    matched = true
  }
  return matched
}

/**
 * Register `from xml...` and `from defusedxml...` imports into `ImportState`.
 * @param info - Import state accumulator.
 * @param fromVal - Module path string.
 * @param importedName - Original imported symbol name.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked binding was recorded.
 */
function recordXmlFromImport(info: ImportState, fromVal: string, importedName: string, localName: string): boolean {
  if (fromVal === 'xml.etree' && (importedName === 'ElementTree' || importedName === 'cElementTree')) {
    info.etAliases.add(localName)
    return true
  }
  if ((fromVal === LIB_ET || fromVal === LIB_ET_C) && ET_FACTORY_FUNCS.has(importedName)) {
    info.etFactories.add(localName)
    return true
  }
  if (fromVal === 'defusedxml' && (importedName === 'ElementTree' || importedName === 'cElementTree')) {
    info.defusedEtAliases.add(localName)
    return true
  }
  if (fromVal === 'defusedxml' && importedName === 'lxml') {
    info.defusedLxmlAliases.add(localName)
    return true
  }
  if ((fromVal === LIB_DEFUSED_ET || fromVal === LIB_DEFUSED_ET_C) && ET_FACTORY_FUNCS.has(importedName)) {
    info.defusedEtFactories.add(localName)
    return true
  }
  return false
}

/**
 * Register `from parsel/scrapy/re ...` imports into `ImportState`.
 * @param info - Import state accumulator.
 * @param fromVal - Module path string.
 * @param importedName - Original imported symbol name.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked binding was recorded.
 */
function recordSelectorAndReFromImport(
  info: ImportState,
  fromVal: string,
  importedName: string,
  localName: string
): boolean {
  if ((fromVal === 'parsel' || fromVal === 'parsel.selector') && importedName === 'Selector') {
    info.parselSelectorCtors.add(localName)
    return true
  }
  if ((fromVal === 'scrapy' || fromVal === 'scrapy.selector') && importedName === 'Selector') {
    info.scrapySelectorCtors.add(localName)
    return true
  }
  if ((fromVal === 'scrapy' || fromVal === 'scrapy.spiders') && SCRAPY_SPIDER_BASES.has(importedName)) {
    info.scrapySpiderBases.add(localName)
    return true
  }
  if (fromVal === 're' && importedName === 'fullmatch') {
    info.reFullmatchNames.add(localName)
    return true
  }
  if (fromVal === 're' && importedName === 'sub') {
    info.reSubNames.add(localName)
    return true
  }
  return false
}

/**
 * Register a bare `import <mod> as <local>` binding into `ImportState`.
 * @param info - Import state accumulator.
 * @param modName - Imported module path.
 * @param localName - Local binding name.
 * @returns {boolean} True when a tracked module was recorded.
 */
function recordDirectImport(info: ImportState, modName: string, localName: string): boolean {
  const table: Array<[boolean, () => void]> = [
    [modName === LIB_LXML_ETREE, () => info.lxmlEtreeAliases.add(localName)],
    [modName === LIB_LXML_HTML, () => info.lxmlHtmlAliases.add(localName)],
    [modName === LIB_ET || modName === LIB_ET_C, () => info.etAliases.add(localName)],
    [modName === LIB_DEFUSED_ET || modName === LIB_DEFUSED_ET_C, () => info.defusedEtAliases.add(localName)],
    [modName === LIB_DEFUSED_LXML, () => info.defusedLxmlAliases.add(localName)],
    [modName === 'parsel', () => info.parselAliases.add(localName)],
    [modName === 'scrapy', () => info.scrapyAliases.add(localName)],
    [modName === 're', () => info.reAliases.add(localName)],
  ]
  for (const [cond, apply] of table) {
    if (cond) {
      apply()
      return true
    }
  }
  return false
}

/**
 * Apply an `ImportExpression` binding in exact statement order.
 * Revokes prior bindings for `localName`, restores trusted provenance when importing a known
 * XML/Selector/`re` module, and marks `localName` shadowed when importing an unknown source.
 * @param facts - Active guard facts updated in place.
 * @param localName - Local bound identifier name.
 * @param init - `ImportExpression` AST node.
 * @param reShadowed - True when local `re.py` shadows stdlib `re` in this directory.
 * @returns {void}
 */
function applyImportBinding(facts: GuardFacts, localName: string, init: AstNodeLike, reShadowed: boolean): void {
  revokeImportBinding(facts.imports, localName)
  facts.xmlReceivers.delete(localName)
  facts.frozenBindings.delete(localName)
  facts.safeExprVars.delete(localName)
  const importedName = extractImportedName(init)
  if (!importedName) {
    facts.shadowedVars.add(localName)
    return
  }
  const fromVal = typeof init.from?.value === 'string' ? init.from.value : undefined
  if (reShadowed && (fromVal === 're' || (!fromVal && importedName === 're'))) {
    facts.shadowedVars.add(localName)
    return
  }
  const recorded = fromVal
    ? recordLxmlFromImport(facts.imports, fromVal, importedName, localName) ||
      recordXmlFromImport(facts.imports, fromVal, importedName, localName) ||
      recordSelectorAndReFromImport(facts.imports, fromVal, importedName, localName)
    : recordDirectImport(facts.imports, importedName, localName)
  if (recorded) facts.shadowedVars.delete(localName)
  else facts.shadowedVars.add(localName)
}

/**
 * Check whether a class AST node inherits from a verified Scrapy Spider base class.
 * @param clsNode - `ClassDefinition` AST node.
 * @param info - Active import state.
 * @returns {boolean} True when the class subclasses a Scrapy Spider.
 */
function isScrapySpiderClass(clsNode: AstNodeLike, info: ImportState): boolean {
  for (const sup of clsNode.supers ?? []) {
    const dotted = getDottedAstName(sup)
    if (!dotted) continue
    if (info.scrapySpiderBases.has(dotted)) return true
    const parts = dotted.split('.')
    if (parts.length >= 2 && info.scrapyAliases.has(parts[0]) && SCRAPY_SPIDER_BASES.has(parts[parts.length - 1])) {
      return true
    }
  }
  return false
}

/**
 * Normalize a statement container into a flat statement array (handles `Sequence.expressions`).
 * @param block - Block node or statement array.
 * @returns {AstNodeLike[]} Statement array.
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
 * Check whether an AST callee matches an imported function or module member without shadowing.
 * @param callee - Callee AST node.
 * @param directNames - Direct imported function names.
 * @param moduleAliases - Module alias names.
 * @param memberName - Expected member name on module alias.
 * @param shadowed - Locally shadowed names.
 * @returns {boolean} True when verified.
 */
function isVerifiedImportedCall(
  callee: AstNodeLike | undefined,
  directNames: Set<string>,
  moduleAliases: Set<string>,
  memberName: string,
  shadowed: Set<string>
): boolean {
  if (!callee) return false
  if (callee.type === NODE_IDENT && typeof callee.name === 'string') {
    return directNames.has(callee.name) && !shadowed.has(callee.name)
  }
  if (callee.type === NODE_MEMBER && callee.property?.name === memberName) {
    const dotted = getDottedAstName(callee.object)
    const root = dotted.split('.')[0]
    return Boolean(dotted && moduleAliases.has(dotted) && !shadowed.has(root))
  }
  return false
}

/**
 * Check whether an AST call contains any spread argument (`*args` or `**kwargs`).
 * @param callNode - `CallExpression` AST node.
 * @returns {boolean} True when any spread node is present.
 */
function hasAnyAstSpread(callNode: AstNodeLike): boolean {
  return (callNode.arguments ?? []).some((arg) => arg?.type === NODE_SPREAD || arg?.type === NODE_DEREF)
}

/**
 * Verify that all keyword argument names on a `CallExpression` belong to `allowed`.
 * @param callNode - `CallExpression` AST node.
 * @param allowed - Allowed keyword parameter names.
 * @returns {boolean} True when no unknown keyword arg is present.
 */
function hasOnlyAllowedKwargs(callNode: AstNodeLike, allowed: Set<string>): boolean {
  for (const arg of callNode.arguments ?? []) {
    if (arg?.type === NODE_VAR_DECL) {
      const kw = getAstIdName(arg.id)
      if (!kw || !allowed.has(kw)) return false
    }
  }
  return true
}

/**
 * Extract the AST argument at a given positional index or keyword name (rejecting spreads).
 * @param callNode - `CallExpression` AST node.
 * @param posIndex - Positional argument index.
 * @param kwName - Keyword argument name.
 * @returns {AstNodeLike | undefined} Matching AST argument node.
 */
function getAstArgExpr(callNode: AstNodeLike | undefined, posIndex: number, kwName: string): AstNodeLike | undefined {
  const astArgs = callNode?.arguments
  if (!Array.isArray(astArgs)) return undefined
  let cursor = 0
  for (const arg of astArgs) {
    if (arg?.type === NODE_VAR_DECL) {
      if (getAstIdName(arg.id) === kwName) return arg.init ?? undefined
      continue
    }
    if (arg?.type === NODE_SPREAD || arg?.type === NODE_DEREF) return undefined
    if (cursor === posIndex) return arg
    cursor++
  }
  return undefined
}

/**
 * Strip optional Python full-string anchors (`^`/`\A` and `$`/`\Z`) from a regex pattern.
 * @param pattern - Raw regex pattern string.
 * @returns {string} Unanchored body string.
 */
function stripRegexAnchors(pattern: string): string {
  let body = pattern
  if (body.startsWith('^')) body = body.slice(1)
  else if (body.startsWith('\\A')) body = body.slice(2)
  if (body.endsWith('$')) body = body.slice(0, -1)
  else if (body.endsWith('\\Z')) body = body.slice(0, -2)
  return body
}

/**
 * Strictly parse a regex character class interior, allowing ONLY explicit safe ranges
 * (`a-z`, `A-Z`, `0-9`), `\w`, `\d`, `\_`, `\-`, `[a-zA-Z0-9_]`, and literal `-` strictly
 * at the very start or very end of the class. Rejects `[A-z]`, `[0-z]`, negated `[^...]`,
 * and any ambiguous hyphen range.
 * @param charClass - Character class interior string without enclosing brackets.
 * @returns {boolean} True only when every atom and range is strictly safe.
 */
function areCharClassAtomsSafe(charClass: string): boolean {
  let i = 0
  while (i < charClass.length) {
    const three = charClass.slice(i, i + 3)
    const two = charClass.slice(i, i + 2)
    if (three === 'a-z' || three === 'A-Z' || three === '0-9') {
      i += 3
    } else if (two === '\\w' || two === '\\d' || two === '\\-' || two === '\\_') {
      i += 2
    } else if (charClass[i] === '-' && (i === 0 || i === charClass.length - 1)) {
      i += 1
    } else if (SAFE_SINGLE_CHAR_REGEX.test(charClass[i])) {
      i += 1
    } else {
      return false
    }
  }
  return true
}

/**
 * Verify whether a regex pattern strictly matches only alphanumeric, `_`, or `-` characters.
 * @param pattern - Static regex pattern literal.
 * @returns {boolean} True only when guaranteed safe for XPath string interpolation.
 */
function isSafeAlnumRegexPattern(pattern: string): boolean {
  if (!pattern) return false
  const body = stripRegexAnchors(pattern)
  if (!body.startsWith('[') || !body.includes(']')) return false
  const closeIdx = body.indexOf(']')
  if (closeIdx !== body.lastIndexOf(']')) return false
  const charClass = body.slice(1, closeIdx)
  const quantifier = body.slice(closeIdx + 1)
  if (!charClass || charClass.startsWith('^')) return false
  if (!/^(\+|\*|\{\d+(?:,\d*)?\})$/.test(quantifier)) return false
  return areCharClassAtomsSafe(charClass)
}

/**
 * Check whether an AST `re.sub` call uses a safe negated character-class pattern with empty replacement
 * and no count limit or flags.
 * @param node - `CallExpression` AST node.
 * @returns {boolean} True when arguments strictly match full removal of non-alnum chars.
 */
function hasSafeReSubArgs(node: AstNodeLike): boolean {
  const patternArg = getAstArgExpr(node, 0, 'pattern')
  const replArg = getAstArgExpr(node, 1, 'repl')
  const countArg = getAstArgExpr(node, 3, 'count')
  if (getAstArgExpr(node, 4, 'flags')) return false
  if (patternArg?.type !== 'Literal' || typeof patternArg.value !== 'string') return false
  if (replArg?.type !== 'Literal' || replArg.value !== '') return false
  if (countArg && !(countArg.type === 'Literal' && countArg.value === 0)) return false
  const pat = patternArg.value
  if (!pat.startsWith('[^') || !pat.endsWith(']')) return false
  const inner = pat.slice(2, -1)
  return Boolean(inner) && isSafeAlnumRegexPattern(`[${inner}]+`)
}

/**
 * Check whether an AST node is a verified `re.sub(r'[^a-zA-Z0-9_-]', '', expr)` call
 * with no spreads, no flags/extra kwargs, and full replacement (`count` omitted or `0`).
 * @param node - `CallExpression` AST node.
 * @param imports - Active import state.
 * @param shadowed - Locally shadowed names.
 * @returns {boolean} True when guaranteed to strip all XPath metacharacters.
 */
function isSafeReSubCall(node: AstNodeLike, imports: ImportState, shadowed: Set<string>): boolean {
  if (node.type !== NODE_CALL || hasAnyAstSpread(node) || !hasOnlyAllowedKwargs(node, KW_RESUB_ALLOWED)) {
    return false
  }
  if (!isVerifiedImportedCall(node.callee, imports.reSubNames, imports.reAliases, 'sub', shadowed)) return false
  return hasSafeReSubArgs(node)
}

/**
 * Check whether an AST expression produces a guaranteed XPath-safe value.
 * @param node - AST expression node.
 * @param imports - Active import state.
 * @param safeExprVars - Variables proven safe in current scope.
 * @param shadowed - Locally shadowed names.
 * @param depth - Current recursion depth.
 * @returns {boolean} True when safe to interpolate or pass into XPath.
 */
function isSafeValueExpr(
  node: AstNodeLike | undefined,
  imports: ImportState,
  safeExprVars: Set<string>,
  shadowed: Set<string>,
  depth: number = 0
): boolean {
  if (!node || depth > MAX_AST_DEPTH) return false
  if (node.type === 'Literal') return true
  if (node.type === NODE_IDENT && typeof node.name === 'string') return safeExprVars.has(node.name)
  if (node.type !== NODE_CALL) return false
  if (
    node.callee?.type === NODE_IDENT &&
    typeof node.callee.name === 'string' &&
    SAFE_VALUE_BUILTINS.has(node.callee.name) &&
    !shadowed.has(node.callee.name)
  ) {
    return true
  }
  if (node.callee?.type === NODE_IDENT && node.callee.name === 'str' && !shadowed.has('str')) {
    return isSafeValueExpr(getAstArgExpr(node, 0, 'object'), imports, safeExprVars, shadowed, depth + 1)
  }
  return isSafeReSubCall(node, imports, shadowed)
}

/**
 * Check whether an AST node is a non-empty string literal.
 * @param node - AST node.
 * @returns {boolean} True when non-empty string literal.
 */
function isNonEmptyStringLiteral(node: AstNodeLike | undefined): boolean {
  return node?.type === 'Literal' && typeof node.value === 'string' && node.value.trim().length > 0
}

/**
 * Check whether an `ObjectExpression` represents a non-empty static string set/list/dict.
 * @param expr - `ObjectExpression` AST node.
 * @returns {boolean} True when every key or element is a non-empty string literal.
 */
function isStaticStringObjectExpr(expr: AstNodeLike): boolean {
  const props = expr.properties ?? []
  if (props.length === 0) return false
  const isSeq = props.every((p) => p?.key?.type === 'Literal' && typeof p.key.value === 'number')
  if (isSeq) return props.every((p) => isNonEmptyStringLiteral(p?.value))
  return props.every((p) => isNonEmptyStringLiteral(p?.key))
}

/**
 * Verify whether an AST expression is a provably static non-empty string collection with depth guard.
 * @param expr - AST expression node.
 * @param shadowed - Locally shadowed names.
 * @param depth - Current recursion depth.
 * @returns {boolean} True when static non-empty string collection.
 */
function isStaticStringCollection(expr: AstNodeLike | undefined, shadowed: Set<string>, depth: number = 0): boolean {
  if (!expr || depth > MAX_AST_DEPTH) return false
  if (expr.type === 'TupleExpression' || expr.type === 'ArrayExpression') {
    const elems = expr.elements ?? []
    return elems.length > 0 && elems.every((el) => isNonEmptyStringLiteral(el))
  }
  if (expr.type === 'ObjectExpression') return isStaticStringObjectExpr(expr)
  if (
    expr.type === NODE_CALL &&
    expr.callee?.type === NODE_IDENT &&
    typeof expr.callee.name === 'string' &&
    STATIC_COLLECTION_CTORS.has(expr.callee.name) &&
    !shadowed.has(expr.callee.name)
  ) {
    return isStaticStringCollection(getAstArgExpr(expr, 0, 'iterable'), shadowed, depth + 1)
  }
  return false
}

/**
 * Check whether an allowlist RHS is backed by a trusted static collection.
 * @param rhs - Right-hand side of `in` / `not in`.
 * @param facts - Active guard facts.
 * @returns {boolean} True when trusted allowlist.
 */
function isAllowlistRhs(rhs: AstNodeLike | undefined, facts: GuardFacts): boolean {
  if (!rhs) return false
  if (rhs.type === NODE_IDENT && typeof rhs.name === 'string') {
    return facts.trustedAllowlists.has(rhs.name)
  }
  return isStaticStringCollection(rhs, facts.shadowedVars)
}

/**
 * Record an undirected alias edge between two collection names.
 * @param edges - Undirected alias graph.
 * @param a - First identifier.
 * @param b - Second identifier.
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
 * Check whether a call expression invokes a mutating collection method on an identifier receiver.
 * @param expr - AST expression node.
 * @returns {string | undefined} Mutated identifier name or undefined.
 */
function getMutatedReceiverName(expr: AstNodeLike): string | undefined {
  if (expr.type !== NODE_CALL || expr.callee?.type !== NODE_MEMBER) return undefined
  if (expr.callee.object?.type !== NODE_IDENT) return undefined
  const objName = expr.callee.object.name
  const propName = expr.callee.property?.name
  return typeof objName === 'string' && typeof propName === 'string' && MUTATING_COLLECTION_METHODS.has(propName)
    ? objName
    : undefined
}

/**
 * Collect any variable mutated in-place by a mutating collection method within an expression.
 * @param expr - AST expression node.
 * @param out - Output set of mutated variable names.
 * @param depth - Current recursion depth.
 * @returns {void}
 */
function collectMutatedNamesInExpr(expr: AstNodeLike | undefined, out: Set<string>, depth: number = 0): void {
  if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH) return
  const receiverName = getMutatedReceiverName(expr)
  if (receiverName) out.add(receiverName)
  const next = depth + 1
  for (const child of [expr.left, expr.right, expr.object, expr.argument, expr.init, expr.expression]) {
    collectMutatedNamesInExpr(child ?? undefined, out, next)
  }
  if (expr.type === NODE_CALL) {
    for (const arg of expr.arguments ?? []) {
      collectMutatedNamesInExpr(arg?.type === NODE_VAR_DECL ? (arg.init ?? undefined) : arg, out, next)
    }
  }
}

/**
 * Collect `global` declarations inside a `Sequence` AST node.
 * @param stmt - `Sequence` statement AST node.
 * @param globals - Accumulator for `global` declared names.
 * @returns {void}
 */
function collectGlobalDeclsFromSeq(stmt: AstNodeLike, globals: Set<string>): void {
  for (const expr of stmt.expressions ?? []) {
    if (expr?.type === NODE_VAR_DECL && expr.init === null) {
      const gname = getAstIdName(expr.id)
      if (gname) globals.add(gname)
    }
  }
}

/**
 * Record direct local or global name declarations from a single AST statement.
 * @param stmt - Statement AST node.
 * @param locals - Local variable accumulator.
 * @param globals - Global variable accumulator.
 * @returns {boolean} True when handled as a direct declaration statement.
 */
function recordDirectScopeName(stmt: AstNodeLike, locals: Set<string>, globals: Set<string>): boolean {
  if (stmt.type === 'Sequence') {
    collectGlobalDeclsFromSeq(stmt, globals)
    return true
  }
  if (stmt.type === NODE_ASSIGN && stmt.left?.type === NODE_IDENT && typeof stmt.left.name === 'string') {
    locals.add(stmt.left.name)
    return true
  }
  if (stmt.type === NODE_VAR_DECL && stmt.init !== null) {
    const vname = getAstIdName(stmt.id)
    if (vname) locals.add(vname)
    return true
  }
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    const dname = getAstIdName(stmt.id)
    if (dname) locals.add(dname)
    return true
  }
  return false
}

/**
 * Record local or global scope names declared by a single statement inside a function or class body.
 * @param stmt - Statement AST node.
 * @param locals - Local variable accumulator.
 * @param globals - Global variable accumulator.
 * @param recurse - Callback to traverse nested control-flow blocks.
 * @returns {void}
 */
function recordScopeNameStmt(
  stmt: AstNodeLike,
  locals: Set<string>,
  globals: Set<string>,
  recurse: (stmts: AstNodeLike[]) => void
): void {
  if (recordDirectScopeName(stmt, locals, globals)) return
  if (stmt.type === 'IfStatement') {
    recurse(getBlockStatements(stmt.consequent))
    recurse(getBlockStatements(stmt.alternative ?? stmt.alternate))
  } else if (stmt.type === 'TryStatement') {
    recurse(getBlockStatements(stmt.body))
    for (const h of stmt.handlers ?? []) recurse(getBlockStatements(h.body))
    if (stmt.finalizer) recurse(getBlockStatements(stmt.finalizer))
  } else if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
    recurse(getBlockStatements(stmt.body))
  }
}

/**
 * Collect `global` declarations and local bindings inside a function or class body.
 * @param fnNode - `FunctionDefinition` or `ClassDefinition` AST node.
 * @returns {{ locals: Set<string>; globals: Set<string> }} Local and global variable sets.
 */
function collectFunctionScopeNames(fnNode: AstNodeLike): { locals: Set<string>; globals: Set<string> } {
  const locals = new Set<string>()
  const globals = new Set<string>()
  for (const param of fnNode.parameters ?? []) {
    const pname = getAstIdName(param?.id)
    if (pname) locals.add(pname)
  }
  const visitNames = (stmts: AstNodeLike[], depth: number): void => {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (stmt) recordScopeNameStmt(stmt, locals, globals, (child) => visitNames(child, depth + 1))
    }
  }
  visitNames(getBlockStatements(fnNode.body), 0)
  for (const g of globals) locals.delete(g)
  return { locals, globals }
}

/**
 * Mark module roots referenced by a local alias (or the name itself if visible) unstable.
 * @param name - Mutated identifier or receiver name.
 * @param ctx - Stability scan context.
 * @returns {void}
 */
function markMutatedNameUnstable(name: string, ctx: StabilityScanCtx): void {
  const aliasedRoots = ctx.localToModule.get(name)
  if (aliasedRoots && aliasedRoots.size > 0) {
    for (const root of aliasedRoots) ctx.unstable.add(root)
    return
  }
  if (ctx.isTopLevel || !ctx.fnLocals.has(name) || ctx.fnGlobals.has(name)) {
    ctx.unstable.add(name)
  }
}

/**
 * Merge or replace module root references for a local alias variable.
 * @param lhsName - Local alias variable name.
 * @param roots - Module root names referenced by the RHS.
 * @param ctx - Stability scan context.
 * @returns {void}
 */
function setLocalAliasRoots(lhsName: string, roots: Iterable<string>, ctx: StabilityScanCtx): void {
  const target = ctx.isConditional ? (ctx.localToModule.get(lhsName) ?? new Set<string>()) : new Set<string>()
  for (const r of roots) target.add(r)
  ctx.localToModule.set(lhsName, target)
}

/**
 * Update a local alias mapping to possible module-level allowlist roots.
 * @param lhsName - Local alias variable name.
 * @param rhs - Assigned right-hand side AST node.
 * @param ctx - Stability scan context.
 * @returns {void}
 */
function updateLocalToModuleAlias(lhsName: string, rhs: AstNodeLike | undefined, ctx: StabilityScanCtx): void {
  if (rhs?.type === NODE_IDENT && typeof rhs.name === 'string') {
    const rhsRoots = ctx.localToModule.get(rhs.name)
    if (rhsRoots && rhsRoots.size > 0) {
      setLocalAliasRoots(lhsName, rhsRoots, ctx)
      return
    }
    if (!ctx.fnLocals.has(rhs.name) || ctx.fnGlobals.has(rhs.name)) {
      setLocalAliasRoots(lhsName, [rhs.name], ctx)
      return
    }
  }
  if (!ctx.isConditional) ctx.localToModule.delete(lhsName)
}

/**
 * Record stability impacts of an identifier assignment or non-import variable declaration.
 * @param lhsName - Target variable name.
 * @param rhs - Assigned RHS AST node.
 * @param ctx - Stability scan context.
 * @returns {void}
 */
function recordStabilityBinding(lhsName: string, rhs: AstNodeLike | undefined, ctx: StabilityScanCtx): void {
  if (ctx.isTopLevel) {
    ctx.assignCounts.set(lhsName, (ctx.assignCounts.get(lhsName) ?? 0) + 1)
    if (rhs?.type === NODE_IDENT && typeof rhs.name === 'string') {
      addAliasEdge(ctx.aliasEdges, lhsName, rhs.name)
    }
    return
  }
  if (ctx.fnGlobals.has(lhsName)) ctx.unstable.add(lhsName)
  else updateLocalToModuleAlias(lhsName, rhs, ctx)
}

/**
 * Record mutations visible inside `expr` into `ctx.unstable`.
 * @param expr - AST expression node.
 * @param ctx - Stability scan context.
 * @returns {void}
 */
function recordVisibleMutations(expr: AstNodeLike | undefined, ctx: StabilityScanCtx): void {
  const mutated = new Set<string>()
  collectMutatedNamesInExpr(expr, mutated)
  for (const name of mutated) markMutatedNameUnstable(name, ctx)
}

/**
 * Collect child blocks of an `IfStatement` or `TryStatement` for allowlist stability scanning.
 * @param stmt - Compound AST statement node.
 * @param ctx - Current stability scan context.
 * @returns {Array<{ stmts: AstNodeLike[]; topLevel: boolean }>} Non-top-level child blocks.
 */
function collectControlFlowChildBlocks(
  stmt: AstNodeLike,
  ctx: StabilityScanCtx
): Array<{ stmts: AstNodeLike[]; topLevel: boolean }> {
  if (stmt.type === 'IfStatement') {
    recordVisibleMutations(stmt.test, ctx)
    const blocks = [{ stmts: getBlockStatements(stmt.consequent), topLevel: false }]
    const alt = stmt.alternative ?? stmt.alternate
    if (alt) blocks.push({ stmts: getBlockStatements(alt), topLevel: false })
    return blocks
  }
  const blocks = [{ stmts: getBlockStatements(stmt.body), topLevel: false }]
  for (const h of stmt.handlers ?? []) blocks.push({ stmts: getBlockStatements(h.body), topLevel: false })
  if (stmt.finalizer) blocks.push({ stmts: getBlockStatements(stmt.finalizer), topLevel: false })
  return blocks
}

/**
 * Collect child blocks of a compound statement during module allowlist stability scanning.
 * @param stmt - Compound AST statement node.
 * @param ctx - Current stability scan context.
 * @returns {Array<{ stmts: AstNodeLike[]; topLevel: boolean }>} Child blocks with scope flags.
 */
function getStabilityChildBlocks(
  stmt: AstNodeLike,
  ctx: StabilityScanCtx
): Array<{ stmts: AstNodeLike[]; topLevel: boolean }> {
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    const defName = getAstIdName(stmt.id)
    if (ctx.isTopLevel && defName) ctx.unstable.add(defName)
    return [{ stmts: getBlockStatements(stmt.body), topLevel: false }]
  }
  if (stmt.type === 'Sequence' || stmt.type === 'ScopedStatement') {
    return [{ stmts: getBlockStatements(stmt), topLevel: ctx.isTopLevel }]
  }
  if (stmt.type === 'IfStatement' || stmt.type === 'TryStatement') {
    return collectControlFlowChildBlocks(stmt, ctx)
  }
  if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
    return [{ stmts: getBlockStatements(stmt.body), topLevel: false }]
  }
  return []
}

/**
 * Record stability effects of an `AssignmentExpression` statement.
 * @param stmt - `AssignmentExpression` AST node.
 * @param ctx - Current stability scan context.
 * @returns {void}
 */
function recordStabilityAssignStmt(stmt: AstNodeLike, ctx: StabilityScanCtx): void {
  recordVisibleMutations(stmt.right, ctx)
  if (stmt.left?.type === NODE_IDENT && typeof stmt.left.name === 'string') {
    recordStabilityBinding(stmt.left.name, stmt.right, ctx)
  } else if (stmt.left?.object?.type === NODE_IDENT && typeof stmt.left.object.name === 'string') {
    markMutatedNameUnstable(stmt.left.object.name, ctx)
  }
}

/**
 * Derive child scan context when descending into a nested definition or control-flow block.
 * @param stmt - Compound statement AST node.
 * @param ctx - Current stability scan context.
 * @returns {{ locals: Set<string>; globals: Set<string>; aliasMap: Map<string, Set<string>>; conditional: boolean }} Child scope.
 */
function deriveStabilityChildScope(
  stmt: AstNodeLike,
  ctx: StabilityScanCtx
): { locals: Set<string>; globals: Set<string>; aliasMap: Map<string, Set<string>>; conditional: boolean } {
  if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
    return { ...collectFunctionScopeNames(stmt), aliasMap: new Map<string, Set<string>>(), conditional: false }
  }
  return {
    locals: ctx.fnLocals,
    globals: ctx.fnGlobals,
    aliasMap: ctx.localToModule,
    conditional: ctx.isConditional || stmt.type !== 'Sequence',
  }
}

/**
 * Handle a single statement inside `scanModuleAllowlistStability`.
 * @param stmt - AST statement node.
 * @param ctx - Current stability scan context.
 * @param scanBlock - Recursive callback over child statement lists.
 * @returns {void}
 */
function processStabilityStmt(
  stmt: AstNodeLike,
  ctx: StabilityScanCtx,
  scanBlock: (stmts: AstNodeLike[], nextCtx: StabilityScanCtx) => void
): void {
  if (stmt.type === NODE_ASSIGN) {
    recordStabilityAssignStmt(stmt, ctx)
    return
  }
  if (stmt.type === NODE_VAR_DECL && stmt.init && stmt.init.type !== NODE_IMPORT) {
    const vname = getAstIdName(stmt.id)
    recordVisibleMutations(stmt.init, ctx)
    if (vname) recordStabilityBinding(vname, stmt.init, ctx)
    return
  }
  if (stmt.type === 'ExpressionStatement' || stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') {
    recordVisibleMutations(stmt.expression ?? stmt.argument, ctx)
    return
  }
  const nextScope = deriveStabilityChildScope(stmt, ctx)
  for (const child of getStabilityChildBlocks(stmt, ctx)) {
    scanBlock(child.stmts, {
      assignCounts: ctx.assignCounts,
      unstable: ctx.unstable,
      aliasEdges: ctx.aliasEdges,
      isTopLevel: child.topLevel,
      fnLocals: nextScope.locals,
      fnGlobals: nextScope.globals,
      localToModule: nextScope.aliasMap,
      isConditional: nextScope.conditional,
      scanTruncated: ctx.scanTruncated,
    })
  }
}

/**
 * Recursively scan statements for module-level allowlist reassignment, aliasing, and mutation
 * with a strict depth bound. If truncated, callers withhold module allowlist trust conservatively.
 * @param stmts - Statement array.
 * @param ctx - Stability scan context.
 * @param depth - Current recursion depth.
 * @returns {void}
 */
function scanModuleAllowlistStability(stmts: AstNodeLike[], ctx: StabilityScanCtx, depth: number = 0): void {
  if (depth > MAX_AST_DEPTH) {
    ctx.scanTruncated = true
    return
  }
  const recurse = (childStmts: AstNodeLike[], nextCtx: StabilityScanCtx): void => {
    scanModuleAllowlistStability(childStmts, nextCtx, depth + 1)
    if (nextCtx.scanTruncated) ctx.scanTruncated = true
  }
  for (const stmt of stmts) {
    if (stmt && typeof stmt === 'object') processStabilityStmt(stmt, ctx, recurse)
  }
}

/**
 * Propagate instability across connected collection alias variables.
 * @param unstable - Mutable set of unstable variable names.
 * @param edges - Undirected alias graph.
 * @returns {void}
 */
function propagateUnstableAliases(unstable: Set<string>, edges: Map<string, Set<string>>): void {
  const queue = [...unstable]
  while (queue.length > 0) {
    const cur = queue.pop() as string
    for (const next of edges.get(cur) ?? []) {
      if (!unstable.has(next)) {
        unstable.add(next)
        queue.push(next)
      }
    }
  }
}

/**
 * Extract the binding name and RHS expression from a top-level static allowlist initializer.
 * @param stmt - Top-level statement AST node.
 * @returns {{ name?: string; rhs?: AstNodeLike }} Extracted binding pair.
 */
function extractTopLevelInitBinding(stmt: AstNodeLike | undefined): { name?: string; rhs?: AstNodeLike } {
  if (stmt?.type === NODE_ASSIGN && stmt.left?.type === NODE_IDENT) {
    return { name: stmt.left.name, rhs: stmt.right }
  }
  if (stmt?.type === NODE_VAR_DECL && stmt.init && stmt.init.type !== NODE_IMPORT) {
    return { name: getAstIdName(stmt.id), rhs: stmt.init }
  }
  return {}
}

/**
 * Mark all top-level binding candidates unstable when allowlist scanning hit the depth bound.
 * @param body - Top-level `CompileUnit.body` statements.
 * @param assignCounts - Observed module-level assignment counts.
 * @param unstable - Mutable set of unstable module allowlist names.
 * @returns {void}
 */
function markTruncatedModuleAllowlists(
  body: AstNodeLike[],
  assignCounts: Map<string, number>,
  unstable: Set<string>
): void {
  for (const stmt of body) {
    const { name } = extractTopLevelInitBinding(stmt)
    if (typeof name === 'string') unstable.add(name)
  }
  for (const name of assignCounts.keys()) unstable.add(name)
}

/**
 * Compute module-level allowlist names assigned exactly once to a static non-empty string
 * collection and never reassigned or mutated (directly or via aliases).
 * @param body - Top-level `CompileUnit.body` statements.
 * @returns {{ stable: Set<string>; unstable: Set<string>; truncated: boolean }} Stability result.
 */
function collectStableModuleAllowlists(body: AstNodeLike[]): {
  stable: Set<string>
  unstable: Set<string>
  truncated: boolean
} {
  const assignCounts = new Map<string, number>()
  const unstable = new Set<string>()
  const aliasEdges = new Map<string, Set<string>>()
  const scanCtx: StabilityScanCtx = {
    assignCounts,
    unstable,
    aliasEdges,
    isTopLevel: true,
    fnLocals: new Set(),
    fnGlobals: new Set(),
    localToModule: new Map(),
    isConditional: false,
    scanTruncated: false,
  }
  scanModuleAllowlistStability(body, scanCtx, 0)
  if (scanCtx.scanTruncated) {
    markTruncatedModuleAllowlists(body, assignCounts, unstable)
    propagateUnstableAliases(unstable, aliasEdges)
    return { stable: new Set(), unstable, truncated: true }
  }
  for (const [name, count] of assignCounts) {
    if (count > 1) unstable.add(name)
  }
  propagateUnstableAliases(unstable, aliasEdges)
  const stable = new Set<string>()
  for (const stmt of body) {
    const { name, rhs } = extractTopLevelInitBinding(stmt)
    if (typeof name !== 'string' || assignCounts.get(name) !== 1 || unstable.has(name)) continue
    if (isStaticStringCollection(rhs, new Set())) stable.add(name)
  }
  return { stable, unstable, truncated: false }
}

/**
 * Determine whether a block unconditionally terminates control flow (`return` or `raise`).
 * @param block - AST block or statement list.
 * @returns {boolean} True when every path exits the block.
 */
function blockAlwaysExits(block: AstNodeLike | AstNodeLike[] | undefined): boolean {
  for (const stmt of getBlockStatements(block)) {
    if (!stmt) continue
    if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true
    if (stmt.type === 'IfStatement') {
      const alt = stmt.alternative ?? stmt.alternate
      if (alt && blockAlwaysExits(stmt.consequent) && blockAlwaysExits(alt)) return true
    }
  }
  return false
}

/**
 * Match a bare imported XML/Selector factory call identifier to its library kind.
 * @param name - Callee identifier name.
 * @param shadowed - Locally shadowed names.
 * @param imports - Active import state.
 * @returns {XmlLibrary | undefined} Verified XML library kind or undefined.
 */
function inferDirectFactoryLibrary(name: string, shadowed: Set<string>, imports: ImportState): XmlLibrary | undefined {
  if (shadowed.has(name)) return undefined
  const table: Array<[Set<string>, XmlLibrary]> = [
    [imports.lxmlFactories, LIB_LXML_ETREE],
    [imports.etFactories, LIB_ET],
    [imports.defusedEtFactories, LIB_DEFUSED_ET],
    [imports.parselSelectorCtors, LIB_PARSEL_SELECTOR],
    [imports.scrapySelectorCtors, LIB_SCRAPY_SELECTOR],
  ]
  for (const [names, lib] of table) {
    if (names.has(name)) return lib
  }
  return undefined
}

/**
 * Match a module-qualified XML/Selector factory call to its library kind.
 * @param dotted - Dotted receiver module path.
 * @param prop - Called attribute name.
 * @param shadowed - Locally shadowed names.
 * @param imports - Active import state.
 * @returns {XmlLibrary | undefined} Verified XML library kind or undefined.
 */
function inferMemberFactoryLibrary(
  dotted: string,
  prop: string,
  shadowed: Set<string>,
  imports: ImportState
): XmlLibrary | undefined {
  const root = dotted.split('.')[0]
  if (!dotted || shadowed.has(root)) return undefined
  const table: Array<[Set<string>, (p: string) => boolean, XmlLibrary]> = [
    [imports.lxmlEtreeAliases, (p) => LXML_FACTORY_FUNCS.has(p), LIB_LXML_ETREE],
    [imports.lxmlHtmlAliases, (p) => LXML_FACTORY_FUNCS.has(p), LIB_LXML_HTML],
    [imports.etAliases, (p) => ET_FACTORY_FUNCS.has(p), LIB_ET],
    [imports.defusedEtAliases, (p) => ET_FACTORY_FUNCS.has(p), LIB_DEFUSED_ET],
    [imports.defusedLxmlAliases, (p) => LXML_FACTORY_FUNCS.has(p), LIB_DEFUSED_LXML],
    [imports.parselAliases, (p) => p === 'Selector', LIB_PARSEL_SELECTOR],
    [imports.scrapyAliases, (p) => p === 'Selector', LIB_SCRAPY_SELECTOR],
  ]
  for (const [aliases, matchProp, lib] of table) {
    if (aliases.has(dotted) && matchProp(prop)) return lib
  }
  return undefined
}

/**
 * Match a constructor or parser factory call expression to its XML/Selector library provenance.
 * @param callee - Callee AST node.
 * @param shadowed - Locally shadowed names.
 * @param imports - Active import state.
 * @returns {XmlLibrary | undefined} Verified XML library kind or undefined.
 */
function inferFactoryCallLibrary(
  callee: AstNodeLike,
  shadowed: Set<string>,
  imports: ImportState
): XmlLibrary | undefined {
  if (callee.type === NODE_IDENT && typeof callee.name === 'string') {
    return inferDirectFactoryLibrary(callee.name, shadowed, imports)
  }
  if (callee.type !== NODE_MEMBER || typeof callee.property?.name !== 'string') return undefined
  return inferMemberFactoryLibrary(getDottedAstName(callee.object), callee.property.name, shadowed, imports)
}

/**
 * Propagate XML provenance through a chained method call if its return type remains an XML/Selector node.
 * @param method - Chained method name.
 * @param baseLib - Receiver XML/Selector library provenance.
 * @returns {XmlLibrary | undefined} Propagated library kind or undefined for scalar/list/iterator returns.
 */
function propagateChainedXmlLib(method: string, baseLib: XmlLibrary | undefined): XmlLibrary | undefined {
  if (!baseLib) return undefined
  const isSelector =
    baseLib === LIB_PARSEL_SELECTOR || baseLib === LIB_SCRAPY_SELECTOR || baseLib === LIB_SCRAPY_RESPONSE
  if (isSelector) return SELECTOR_CHAIN_METHODS.has(method) ? baseLib : undefined
  return CHAIN_XML_ELEMENT_METHODS.has(method) ? baseLib : undefined
}

/**
 * Infer XML/ElementTree/Selector library provenance from an AST expression,
 * strictly separating element-returning methods (`getroot`, `getparent`, `find`) from
 * non-XML scalar/list/iterator returns (`findtext`, `findall`, `iterfind`, `lxml.xpath`).
 * @param expr - Initializer or receiver AST node.
 * @param facts - Active guard facts or call-site snapshot.
 * @param imports - Active import state.
 * @param depth - Current recursion depth.
 * @returns {XmlLibrary | undefined} Verified XML library kind or undefined.
 */
function inferXmlReceiverFromExpr(
  expr: AstNodeLike | undefined,
  facts: GuardFacts | CallSiteSnapshot,
  imports: ImportState,
  depth: number = 0
): XmlLibrary | undefined {
  if (!expr || depth > MAX_AST_DEPTH) return undefined
  if (expr.type === NODE_IDENT && typeof expr.name === 'string') return facts.xmlReceivers.get(expr.name)
  if (expr.type !== NODE_CALL || !expr.callee) return undefined
  const directFactory = inferFactoryCallLibrary(expr.callee, facts.shadowedVars, imports)
  if (directFactory) return directFactory
  const method = expr.callee.type === NODE_MEMBER ? expr.callee.property?.name : undefined
  if (typeof method !== 'string' || NON_XML_RETURN_METHODS.has(method)) return undefined
  return propagateChainedXmlLib(method, inferXmlReceiverFromExpr(expr.callee.object, facts, imports, depth + 1))
}

/**
 * Determine the risk category label for a dynamic XPath expression AST node.
 * @param expr - AST expression node.
 * @returns {XpathCategory} Risk category label.
 */
function detectDynamicCategory(expr: AstNodeLike | undefined): XpathCategory {
  if (expr?.type === NODE_BIN) {
    return expr.operator === '%' ? CAT_PERCENT_FORMAT : CAT_STRING_CONCAT
  }
  if (expr?.type === NODE_CALL && expr.callee?.property?.name === 'format') {
    return CAT_STR_FORMAT
  }
  return CAT_DIRECT_XPATH
}

/**
 * Verify all operands of a binary `+` or `%` expression are safe.
 * @param expr - BinaryExpression AST node.
 * @param check - Recursive operand safety predicate.
 * @returns {boolean} True when all operands are safe.
 */
function isBinaryOperandsSafe(expr: AstNodeLike, check: (node: AstNodeLike | undefined) => boolean): boolean {
  if (expr.operator === '+') return check(expr.left) && check(expr.right)
  if (!check(expr.left)) return false
  if (expr.right?.type === 'TupleExpression' || expr.right?.type === 'ArrayExpression') {
    return (expr.right.elements ?? []).every((el) => check(el))
  }
  return check(expr.right)
}

/**
 * Verify a `.format(...)` template and every interpolated argument are safe.
 * @param expr - CallExpression AST node.
 * @param check - Recursive operand safety predicate.
 * @returns {boolean} True when template and all arguments are safe.
 */
function isFormatOperandsSafe(expr: AstNodeLike, check: (node: AstNodeLike | undefined) => boolean): boolean {
  if (!check(expr.callee?.object)) return false
  return (expr.arguments ?? []).every((arg) => check(arg?.type === NODE_VAR_DECL ? (arg.init ?? undefined) : arg))
}

/**
 * Evaluate expression safety purely against **binding-time frozen** facts (`frozenBindings`)
 * and `safeExprVars`, never re-resolving historical `Identifier`s against later reassignments.
 * @param expr - AST expression node.
 * @param facts - Binding-time guard facts or call-site snapshot.
 * @param imports - Active import state.
 * @param depth - Current recursion depth.
 * @returns {boolean} True when every interpolated operand is provably safe.
 */
function isAllOperandsSafe(
  expr: AstNodeLike | undefined,
  facts: GuardFacts | CallSiteSnapshot,
  imports: ImportState,
  depth: number = 0
): boolean {
  if (!expr || depth > MAX_AST_DEPTH) return false
  if (isSafeValueExpr(expr, imports, facts.safeExprVars, facts.shadowedVars)) return true
  if (expr.type === NODE_IDENT && typeof expr.name === 'string') {
    return facts.frozenBindings.get(expr.name)?.safe === true
  }
  const check = (node: AstNodeLike | undefined): boolean => isAllOperandsSafe(node, facts, imports, depth + 1)
  if (expr.type === NODE_BIN && (expr.operator === '+' || expr.operator === '%')) {
    return isBinaryOperandsSafe(expr, check)
  }
  if (expr.type === NODE_CALL && expr.callee?.property?.name === 'format') {
    return isFormatOperandsSafe(expr, check)
  }
  return false
}

/**
 * Extract elements from a concrete static sequence AST node.
 * @param expr - AST node.
 * @returns {AstNodeLike[] | null} Sequence elements or null if non-static.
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
 * Freeze a binding-time `FrozenExprBinding` for `rhs` using the live `facts` right at assignment.
 * Preserves historical classification even if referenced variables are later reassigned.
 * @param facts - Live binding-time guard facts.
 * @param rhs - Right-hand side AST expression.
 * @returns {FrozenExprBinding} Frozen expression binding record.
 */
function freezeExprAtBindingTime(facts: GuardFacts, rhs: AstNodeLike): FrozenExprBinding {
  if (rhs.type === NODE_IDENT && typeof rhs.name === 'string') {
    const existing = facts.frozenBindings.get(rhs.name)
    if (existing) return { ...existing }
    const safe = facts.safeExprVars.has(rhs.name)
    return { safe, category: CAT_DIRECT_XPATH, isLiteral: false, defExpr: rhs }
  }
  const isLit = rhs.type === 'Literal' && typeof rhs.value === 'string'
  const safe = isLit || isAllOperandsSafe(rhs, facts, facts.imports, 0)
  const category = detectDynamicCategory(rhs)
  const isMutableSequence = rhs.type === 'ArrayExpression' || rhs.type === 'ObjectExpression'
  const seqElems = extractSequenceElements(rhs)
  const spreadElems = seqElems
    ? seqElems.map((el) => ({
        safe: isAllOperandsSafe(el, facts, facts.imports, 0),
        isLiteral: el?.type === 'Literal' && typeof el.value === 'string',
        category: detectDynamicCategory(el),
        astExpr: el,
      }))
    : undefined
  return { safe, category, isLiteral: isLit, isMutableSequence, spreadElems, defExpr: rhs }
}

/**
 * Collect all reachable names sharing any alias root with `varName`.
 * @param aliasMap - Map from alias names to possible root sets.
 * @param varName - Target mutated identifier name.
 * @returns {Set<string>} All names in the intersecting alias group.
 */
function collectAliasGroupMembers(aliasMap: Map<string, Set<string>>, varName: string): Set<string> {
  const roots = new Set<string>([varName])
  for (const r of aliasMap.get(varName) ?? []) roots.add(r)
  const members = new Set<string>(roots)
  for (const [alias, aliasRoots] of aliasMap) {
    for (const r of aliasRoots) {
      if (roots.has(r)) {
        members.add(alias)
        break
      }
    }
  }
  return members
}

/**
 * Revoke a mutated collection variable and ALL possible conditional alias roots from `trustedAllowlists`.
 * @param facts - Mutable guard facts.
 * @param varName - Mutated variable identifier name.
 * @returns {void}
 */
function revokeAllowlistGroup(facts: GuardFacts, varName: string): void {
  for (const member of collectAliasGroupMembers(facts.allowlistAliases, varName)) {
    facts.trustedAllowlists.delete(member)
  }
}

/**
 * Invalidate frozen spread snapshots for a mutated mutable sequence (`list`/`dict`) and all
 * variables that may alias it across conditional branches. Immutable tuples remain frozen.
 * @param facts - Mutable guard facts.
 * @param varName - Written or mutated variable identifier name.
 * @returns {void}
 */
function revokeMutableSeqGroup(facts: GuardFacts, varName: string): void {
  for (const member of collectAliasGroupMembers(facts.mutableSeqAliases, varName)) {
    const existing = facts.frozenBindings.get(member)
    if (existing?.isMutableSequence) {
      facts.frozenBindings.set(member, {
        ...existing,
        safe: false,
        isLiteral: false,
        category: CAT_DIRECT_XPATH,
        spreadElems: undefined,
      })
      facts.safeExprVars.delete(member)
    }
  }
}

/**
 * Clear stale validation, frozen binding, and XML provenance facts when a variable is rebound.
 * @param facts - Mutable guard facts.
 * @param varName - Rebound variable name.
 * @returns {void}
 */
function invalidateVarFacts(facts: GuardFacts, varName: string): void {
  facts.safeExprVars.delete(varName)
  facts.xmlReceivers.delete(varName)
  facts.frozenBindings.delete(varName)
  facts.trustedAllowlists.delete(varName)
  facts.allowlistAliases.delete(varName)
  facts.mutableSeqAliases.delete(varName)
  revokeImportBinding(facts.imports, varName)
}

/**
 * Update mutable sequence alias roots after binding `varName = rhs`.
 * @param facts - Mutable guard facts.
 * @param varName - Target variable name.
 * @param rhs - Assigned RHS AST node.
 * @param frozen - Newly frozen binding descriptor.
 * @returns {void}
 */
function applyMutableSeqAlias(facts: GuardFacts, varName: string, rhs: AstNodeLike, frozen: FrozenExprBinding): void {
  if (rhs.type === NODE_IDENT && typeof rhs.name === 'string') {
    const rhsRoots = facts.mutableSeqAliases.get(rhs.name)
    if (rhsRoots && rhsRoots.size > 0) facts.mutableSeqAliases.set(varName, new Set(rhsRoots))
    return
  }
  if (frozen.isMutableSequence) {
    facts.mutableSeqAliases.set(varName, new Set([varName]))
  }
}

/**
 * Update allowlist trust and multi-root alias metadata after binding `varName = rhs`.
 * Never re-trusts a module-level variable marked unstable by pre-scan.
 * @param facts - Mutable guard facts.
 * @param varName - Target variable name.
 * @param rhs - Assigned RHS AST node.
 * @param isModuleTop - True when binding occurs at module top level.
 * @returns {void}
 */
function applyAllowlistBinding(facts: GuardFacts, varName: string, rhs: AstNodeLike, isModuleTop: boolean): void {
  const affectsModule = isModuleTop || facts.fnGlobals.has(varName)
  if (isStaticStringCollection(rhs, facts.shadowedVars)) {
    if (!affectsModule || (!facts.moduleAllowlistTruncated && !facts.moduleUnstableAllowlists.has(varName))) {
      facts.trustedAllowlists.add(varName)
    }
    facts.allowlistAliases.set(varName, new Set([varName]))
    return
  }
  if (rhs.type === NODE_IDENT && typeof rhs.name === 'string') {
    const roots = new Set(facts.allowlistAliases.get(rhs.name) ?? [rhs.name])
    facts.allowlistAliases.set(varName, roots)
    const allRootsSafe = [...roots].every((r) => !facts.moduleUnstableAllowlists.has(r))
    if (facts.trustedAllowlists.has(rhs.name) && allRootsSafe) {
      facts.trustedAllowlists.add(varName)
    }
  }
}

/**
 * Apply variable binding facts from a `VariableDeclaration` or `AssignmentExpression`.
 * @param facts - Mutable guard facts.
 * @param varName - Target variable identifier name.
 * @param rhs - Initializer or assigned RHS AST node.
 * @param isModuleTop - True when executing at module top level.
 * @returns {void}
 */
function applyBindingFacts(
  facts: GuardFacts,
  varName: string,
  rhs: AstNodeLike | undefined,
  isModuleTop: boolean
): void {
  invalidateVarFacts(facts, varName)
  facts.shadowedVars.add(varName)
  if (!rhs) return
  const frozen = freezeExprAtBindingTime(facts, rhs)
  facts.frozenBindings.set(varName, frozen)
  if (frozen.safe) facts.safeExprVars.add(varName)
  const xmlLib = inferXmlReceiverFromExpr(rhs, facts, facts.imports)
  if (xmlLib) facts.xmlReceivers.set(varName, xmlLib)
  applyMutableSeqAlias(facts, varName, rhs, frozen)
  applyAllowlistBinding(facts, varName, rhs, isModuleTop)
}

/**
 * Extract guarded variables from a binary `in`, `not in`, `==`, or `!=` condition.
 * @param test - BinaryExpression test node.
 * @param facts - Active guard facts.
 * @returns {GuardBranchResult} Variables guaranteed safe in then/else branches.
 */
function extractBinaryGuard(test: AstNodeLike, facts: GuardFacts): GuardBranchResult {
  const out: GuardBranchResult = { positive: new Set(), negative: new Set() }
  const { operator, left, right } = test
  if (left?.type !== NODE_IDENT || typeof left.name !== 'string') return out
  const varName = left.name
  if (operator === 'in' && isAllowlistRhs(right, facts)) out.positive.add(varName)
  else if (operator === 'not in' && isAllowlistRhs(right, facts)) out.negative.add(varName)
  else if (operator === '==' && isNonEmptyStringLiteral(right)) out.positive.add(varName)
  else if (operator === '!=' && isNonEmptyStringLiteral(right)) out.negative.add(varName)
  return out
}

/**
 * Extract a verified `re.fullmatch(safe_pattern, var)` guard from a condition expression.
 * Rejects `re.match`, `re.search`, spreads, flags, and non-strict regex patterns.
 * @param test - Condition AST node.
 * @param facts - Active guard facts.
 * @returns {GuardBranchResult} Variables guaranteed safe in then/else branches.
 */
function extractRegexGuard(test: AstNodeLike, facts: GuardFacts): GuardBranchResult {
  const out: GuardBranchResult = { positive: new Set(), negative: new Set() }
  if (test.type !== NODE_CALL || hasAnyAstSpread(test) || !hasOnlyAllowedKwargs(test, KW_FULLMATCH_ALLOWED)) {
    return out
  }
  if (
    !isVerifiedImportedCall(
      test.callee,
      facts.imports.reFullmatchNames,
      facts.imports.reAliases,
      'fullmatch',
      facts.shadowedVars
    )
  ) {
    return out
  }
  const patternArg = getAstArgExpr(test, 0, 'pattern')
  const stringArg = getAstArgExpr(test, 1, 'string')
  const flagsArg = getAstArgExpr(test, 2, 'flags')
  if (flagsArg) return out
  if (patternArg?.type !== 'Literal' || typeof patternArg.value !== 'string') return out
  if (!isSafeAlnumRegexPattern(patternArg.value)) return out
  if (stringArg?.type === NODE_IDENT && typeof stringArg.name === 'string') {
    out.positive.add(stringArg.name)
  }
  return out
}

/**
 * Extract dominating XPath-safety guard variables from an `IfStatement.test` expression with depth guard.
 * @param test - Test expression AST node.
 * @param facts - Active guard facts.
 * @param depth - Current recursion depth.
 * @returns {GuardBranchResult} Safe variable sets for positive and negative branches.
 */
function extractGuardFromTest(test: AstNodeLike | undefined, facts: GuardFacts, depth: number = 0): GuardBranchResult {
  const empty: GuardBranchResult = { positive: new Set(), negative: new Set() }
  if (!test || depth > MAX_AST_DEPTH) return empty
  const next = depth + 1
  if (test.type === 'UnaryExpression' && (test.operator === '!' || test.operator === 'not')) {
    const inner = extractGuardFromTest(test.argument, facts, next)
    return { positive: inner.negative, negative: inner.positive }
  }
  if (test.type === NODE_BIN && (test.operator === '&&' || test.operator === 'and')) {
    const l = extractGuardFromTest(test.left, facts, next)
    const r = extractGuardFromTest(test.right, facts, next)
    return { positive: unionSets(l.positive, r.positive), negative: new Set() }
  }
  if (test.type === NODE_BIN && (test.operator === '||' || test.operator === 'or')) {
    const l = extractGuardFromTest(test.left, facts, next)
    const r = extractGuardFromTest(test.right, facts, next)
    return { positive: new Set(), negative: unionSets(l.negative, r.negative) }
  }
  if (test.type === NODE_BIN) return extractBinaryGuard(test, facts)
  if (test.type === NODE_CALL) return extractRegexGuard(test, facts)
  return empty
}

/**
 * Expand a static symbolic `*args` value into positional element values.
 * Returns `[]` for an empty static sequence and `null` when dynamic/unresolvable.
 * @param spreadVal - Spread symbolic value.
 * @returns {SymbolicValueLike[] | null} Expanded element array or null.
 */
function expandStaticPosSpread(spreadVal: SymbolicValueLike | undefined): SymbolicValueLike[] | null {
  if (!spreadVal) return null
  if (Array.isArray(spreadVal.value)) return spreadVal.value as SymbolicValueLike[]
  if (spreadVal.vtype === 'object' && spreadVal.value && typeof spreadVal.value === 'object') {
    const rec = spreadVal.value as Record<string, SymbolicValueLike | undefined>
    const keys = Object.keys(rec)
    if (keys.length === 0) return []
    if (keys.every((k) => /^\d+$/.test(k))) {
      return keys
        .sort((a, b) => Number(a) - Number(b))
        .map((k) => rec[k])
        .filter((v): v is SymbolicValueLike => Boolean(v))
    }
  }
  return null
}

/**
 * Expand a static AST `*args` operand using binding-time frozen elements or concrete literals.
 * Returns `[]` for empty sequences and `null` when dynamic or cyclic.
 * @param expr - AST expression inside a `DereferenceExpression` (`*expr`).
 * @param snapshot - Call-site snapshot.
 * @returns {FrozenSpreadElem[] | null} Expanded frozen elements or null.
 */
function expandStaticAstSpread(
  expr: AstNodeLike | undefined,
  snapshot: CallSiteSnapshot | undefined
): FrozenSpreadElem[] | null {
  if (!expr) return null
  if (expr.type === NODE_IDENT && typeof expr.name === 'string' && snapshot) {
    const frozen = snapshot.frozenBindings.get(expr.name)
    return frozen?.spreadElems ?? null
  }
  const elems = extractSequenceElements(expr)
  if (!elems) return null
  return elems.map((el) => ({
    safe: Boolean(snapshot && isAllOperandsSafe(el, snapshot, snapshot.imports, 0)),
    isLiteral: el?.type === 'Literal' && typeof el.value === 'string',
    category: detectDynamicCategory(el),
    astExpr: el,
  }))
}

/**
 * Resolve positional slot 0 from AST args, advancing past empty `*()` / `*[]` spreads.
 * @param astArgs - CallExpression AST argument nodes.
 * @param snapshot - Call-site snapshot.
 * @returns {{ kind: 'found' | 'ambiguous' | 'none'; expr?: AstNodeLike; frozenElem?: FrozenSpreadElem }} Positional match.
 */
function resolveAstPositionalSlot0(
  astArgs: AstNodeLike[],
  snapshot: CallSiteSnapshot | undefined
): { kind: 'found' | 'ambiguous' | 'none'; expr?: AstNodeLike; frozenElem?: FrozenSpreadElem } {
  for (const arg of astArgs) {
    if (!arg || arg.type === NODE_VAR_DECL || arg.type === NODE_SPREAD) continue
    if (arg.type === NODE_DEREF) {
      const expanded = expandStaticAstSpread(arg.argument, snapshot)
      if (expanded === null) return { kind: 'ambiguous' }
      if (expanded.length === 0) continue
      return { kind: 'found', expr: expanded[0].astExpr, frozenElem: expanded[0] }
    }
    return { kind: 'found', expr: arg }
  }
  return { kind: 'none' }
}

/**
 * Resolve positional slot 0 from structured symbolic args, advancing past empty spreads.
 * @param args - Structured call argument list.
 * @returns {{ kind: 'found' | 'ambiguous' | 'none'; val?: SymbolicValueLike }} Positional match.
 */
function resolveSymPositionalSlot0(args: CallArgLike[]): {
  kind: 'found' | 'ambiguous' | 'none'
  val?: SymbolicValueLike
} {
  for (const arg of args) {
    if (arg.kind === 'positional') {
      return { kind: 'found', val: arg.value as SymbolicValueLike | undefined }
    }
    if (arg.kind === 'spread') {
      const expanded = expandStaticPosSpread(arg.value as SymbolicValueLike)
      if (expanded === null) return { kind: 'ambiguous', val: arg.value as SymbolicValueLike | undefined }
      if (expanded.length === 0) continue
      return { kind: 'found', val: expanded[0] }
    }
  }
  return { kind: 'none' }
}

/**
 * Collect symbolic keyword arguments and any unexpandable `**kwargs` spread values.
 * @param args - Structured symbolic call arguments.
 * @returns {{ symKw: Map<string, SymbolicValueLike | undefined>; unknown: SymbolicValueLike[] }} Parsed symbolic kwargs.
 */
function collectSymKeywordArgs(args: CallArgLike[]): {
  symKw: Map<string, SymbolicValueLike | undefined>
  unknown: SymbolicValueLike[]
} {
  const symKw = new Map<string, SymbolicValueLike | undefined>()
  const unknown: SymbolicValueLike[] = []
  for (const arg of args) {
    if (arg.kind === 'keyword' && typeof arg.name === 'string') {
      symKw.set(arg.name, arg.value as SymbolicValueLike | undefined)
    } else if (arg.kind === 'kwspread') {
      const val = arg.value as SymbolicValueLike | undefined
      if (val?.vtype === 'object' && val.value && typeof val.value === 'object') {
        for (const [k, v] of Object.entries(val.value as Record<string, SymbolicValueLike | undefined>)) {
          symKw.set(k, v)
        }
      } else if (val) {
        unknown.push(val)
      }
    }
  }
  return { symKw, unknown }
}

/**
 * Populate static `**{...}` object spread keyword entries into `astKw`.
 * @param arg - `SpreadElement` AST node.
 * @param astKw - Target keyword map.
 * @returns {boolean} True when spread was static and expanded; false when dynamic/unknown.
 */
function recordStaticAstKwSpread(arg: AstNodeLike, astKw: Map<string, AstNodeLike>): boolean {
  if (arg.argument?.type !== 'ObjectExpression') return false
  for (const prop of arg.argument.properties ?? []) {
    if (prop?.key?.type === 'Literal' && typeof prop.key.value === 'string' && prop.value) {
      astKw.set(prop.key.value, prop.value)
    }
  }
  return true
}

/**
 * Collect AST keyword arguments and static `**{...}` object spread entries.
 * @param astArgs - CallExpression AST argument nodes.
 * @returns {{ astKw: Map<string, AstNodeLike>; hasUnknownSpread: boolean }} Parsed AST kwargs.
 */
function collectAstKeywordArgs(astArgs: AstNodeLike[]): {
  astKw: Map<string, AstNodeLike>
  hasUnknownSpread: boolean
} {
  const astKw = new Map<string, AstNodeLike>()
  let hasUnknownSpread = false
  for (const arg of astArgs) {
    if (arg?.type === NODE_VAR_DECL) {
      const k = getAstIdName(arg.id)
      if (k && arg.init) astKw.set(k, arg.init)
    } else if (arg?.type === NODE_SPREAD && !recordStaticAstKwSpread(arg, astKw)) {
      hasUnknownSpread = true
    }
  }
  return { astKw, hasUnknownSpread }
}

/**
 * Extract an explicit keyword argument matching the API's canonical `kwNames` in priority order.
 * @param astArgs - CallExpression AST argument list.
 * @param args - Structured symbolic call arguments.
 * @param kwNames - API-specific allowed keyword parameter names.
 * @returns {ResolvedXpathSlot} Keyword slot resolution result.
 */
function resolveKeywordXpathSlot(astArgs: AstNodeLike[], args: CallArgLike[], kwNames: string[]): ResolvedXpathSlot {
  const { symKw, unknown } = collectSymKeywordArgs(args)
  const { astKw, hasUnknownSpread } = collectAstKeywordArgs(astArgs)
  for (const name of kwNames) {
    if (astKw.has(name) || symKw.has(name)) {
      const sv = symKw.get(name)
      return { status: 'resolved', astExpr: astKw.get(name), symCandidates: sv ? [sv] : [] }
    }
  }
  if (hasUnknownSpread || unknown.length > 0) return { status: 'ambiguous', symCandidates: unknown }
  return { status: 'missing', symCandidates: [] }
}

/**
 * Unify AST and symbolic resolution for the XPath expression argument slot.
 * Positional arg 0 ALWAYS takes strict precedence over kwargs so bound XPath variables
 * (including `path=user` or `query=user` on `lxml.etree.xpath()`) are never confused with the query.
 * @param node - `CallExpression` AST node.
 * @param args - Structured symbolic call arguments.
 * @param kwNames - API-specific exact query keyword names (`_path`, `path`, or `query`).
 * @param snapshot - Call-site snapshot.
 * @returns {ResolvedXpathSlot} Unified slot resolution result.
 */
function resolveXpathArgSlot(
  node: AstNodeLike | undefined,
  args: CallArgLike[],
  kwNames: string[],
  snapshot: CallSiteSnapshot | undefined
): ResolvedXpathSlot {
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const astPos = resolveAstPositionalSlot0(astArgs, snapshot)
  const symPos = resolveSymPositionalSlot0(args)
  if (astPos.kind === 'found' || symPos.kind === 'found') {
    if (astPos.kind === 'ambiguous' || symPos.kind === 'ambiguous') {
      const fallbackCands = [symPos.val].filter((v): v is SymbolicValueLike => Boolean(v))
      return { status: 'ambiguous', symCandidates: fallbackCands }
    }
    return {
      status: 'resolved',
      astExpr: astPos.expr,
      frozenElem: astPos.frozenElem,
      symCandidates: symPos.val ? [symPos.val] : [],
    }
  }
  if (astPos.kind === 'ambiguous' || symPos.kind === 'ambiguous') {
    const spreadCands = args
      .filter((a) => (a.kind === 'spread' || a.kind === 'kwspread') && a.value)
      .map((a) => a.value as SymbolicValueLike)
    return { status: 'ambiguous', symCandidates: spreadCands }
  }
  return resolveKeywordXpathSlot(astArgs, args, kwNames)
}

/**
 * Map a matched XML library and method name to its verified API-specific `SinkMatch` contract.
 * - `lxml.*.xpath`: positional 0 or `_path` ONLY (`path=`/`query=` are XPath variable bindings).
 * - `find`/`findall`/`findtext`/`iterfind`/`XPath`/`ETXPath`: positional 0 or `path`.
 * - `parsel`/`scrapy` `.xpath`: positional 0 or `query`.
 * @param lib - Verified XML library provenance.
 * @param method - Called method name.
 * @returns {SinkMatch | null} Sink match specification or null.
 */
function buildSinkMatch(lib: XmlLibrary, method: string): SinkMatch | null {
  if (lib === LIB_ET || lib === LIB_DEFUSED_ET) {
    if (!ELEMENTTREE_METHODS.has(method)) return null
    return { sinkRule: `python.xpath.${lib}.${method}`, apiName: `${lib}.${method}()`, kwNames: ['path'] }
  }
  if (lib === LIB_LXML_ETREE || lib === LIB_LXML_HTML || lib === LIB_DEFUSED_LXML) {
    if (!LXML_XPATH_METHODS.has(method)) return null
    const kwNames = method === 'xpath' ? ['_path'] : ['path']
    return { sinkRule: `python.xpath.${lib}.${method}`, apiName: `${lib}.${method}()`, kwNames }
  }
  if (method !== 'xpath') return null
  return { sinkRule: `python.xpath.${lib}.xpath`, apiName: `${lib}.xpath()`, kwNames: ['query'] }
}

/**
 * Resolve an XML library from a cleaned receiver symbolic qid, honoring directory shadowing
 * and rejecting chained non-XML return methods (`findall`, `iterfind`, `findtext`, `lxml.xpath`).
 * @param recvQid - Cleaned receiver qid string.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Shadowed module directory map.
 * @returns {XmlLibrary | null} Matched XML library or null.
 */
function resolveXmlLibFromReceiverQid(
  recvQid: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): XmlLibrary | null {
  const lxmlMatch = LXML_MOD_PREFIX_REGEX.exec(recvQid)
  if (lxmlMatch && !isModuleShadowed('lxml', sourceFile, shadowedModules)) {
    return lxmlMatch[1] === 'html' ? LIB_LXML_HTML : LIB_LXML_ETREE
  }
  const defMatch = DEFUSED_ET_PREFIX_REGEX.exec(recvQid)
  if (defMatch && !isModuleShadowed('defusedxml', sourceFile, shadowedModules)) {
    return defMatch[1] === 'lxml' ? LIB_DEFUSED_LXML : LIB_DEFUSED_ET
  }
  if (ET_MOD_PREFIX_REGEX.test(recvQid) && !isModuleShadowed('xml', sourceFile, shadowedModules)) {
    return LIB_ET
  }
  const parselMatch = PARSEL_SELECTOR_REGEX.exec(recvQid)
  if (parselMatch && !isModuleShadowed(parselMatch[1], sourceFile, shadowedModules)) {
    return parselMatch[1] === 'scrapy' ? LIB_SCRAPY_SELECTOR : LIB_PARSEL_SELECTOR
  }
  return null
}

/**
 * Match direct `lxml.etree.XPath(expr)` or `lxml.etree.ETXPath(expr)` constructor calls.
 * @param fclos - Callee symbolic value.
 * @param cleanQid - Cleaned callee qid.
 * @param node - CallExpression AST node.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Shadowed module directory map.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | null} Matched constructor sink or null.
 */
function matchLxmlXpathCtor(
  fclos: SymbolicValueLike,
  cleanQid: string,
  node: AstNodeLike,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>,
  snapshot: CallSiteSnapshot | undefined
): SinkMatch | null {
  if (isLocalProjectSymbol(fclos) || isModuleShadowed('lxml', sourceFile, shadowedModules)) return null
  const directMatch = DIRECT_LXML_CTOR_REGEX.exec(cleanQid)
  if (directMatch) {
    const ctor = directMatch[1]
    return { sinkRule: `python.xpath.lxml.etree.${ctor}`, apiName: `lxml.etree.${ctor}()`, kwNames: ['path'] }
  }
  const symMatch = SYMUUID_PREFIX_REGEX.exec(cleanQid)
  if (!symMatch || !LXML_CTORS.has(symMatch[1]) || !snapshot) return null
  const ctorName = symMatch[1]
  const directSet = new Set<string>()
  for (const [local, orig] of snapshot.imports.lxmlXpathCtors) {
    if (orig === ctorName) directSet.add(local)
  }
  if (
    !isVerifiedImportedCall(node.callee, directSet, snapshot.imports.lxmlEtreeAliases, ctorName, snapshot.shadowedVars)
  ) {
    return null
  }
  return { sinkRule: `python.xpath.lxml.etree.${ctorName}`, apiName: `lxml.etree.${ctorName}()`, kwNames: ['path'] }
}

/**
 * Resolve an XML/XPath sink from a receiver symbolic value qid.
 * @param receiver - Receiver symbolic value.
 * @param method - Called method name.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Shadowed module directory map.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchSymbolicReceiverSink(
  receiver: SymbolicValueLike | undefined,
  method: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): SinkMatch | null {
  if (typeof receiver?.qid !== 'string') return null
  const cleanRecv = stripCopyCloneTags(receiver.qid)
  if (matchesExternalSymbol(cleanRecv, 're', sourceFile)) return null
  const lib = resolveXmlLibFromReceiverQid(cleanRecv, sourceFile, shadowedModules)
  return lib ? buildSinkMatch(lib, method) : null
}

/**
 * Resolve an XML/XPath sink from lexical AST receiver provenance.
 * @param node - CallExpression AST node.
 * @param method - Called method name.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Shadowed module directory map.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchAstReceiverSink(
  node: AstNodeLike,
  method: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>,
  snapshot: CallSiteSnapshot | undefined
): SinkMatch | null {
  if (!snapshot || node.callee?.type !== NODE_MEMBER) return null
  const astLib = inferXmlReceiverFromExpr(node.callee.object, snapshot, snapshot.imports)
  if (!astLib || isModuleShadowed(astLib.split('.')[0], sourceFile, shadowedModules)) return null
  return buildSinkMatch(astLib, method)
}

/**
 * Match an XML/XPath method sink using verified receiver qid or AST receiver provenance.
 * @param fclos - Callee symbolic value.
 * @param callInfo - Call metadata.
 * @param node - CallExpression AST node.
 * @param sourceFile - Source file path.
 * @param shadowedModules - Shadowed module directory map.
 * @param snapshot - Call-site snapshot.
 * @returns {SinkMatch | null} Matched sink specification or null.
 */
function matchXpathMethodSink(
  fclos: SymbolicValueLike,
  callInfo: CallInfoLike | undefined,
  node: AstNodeLike,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>,
  snapshot: CallSiteSnapshot | undefined
): SinkMatch | null {
  const method = node.callee?.type === NODE_MEMBER ? node.callee.property?.name : fclos.sid
  if (!method || !XPATH_METHODS.has(method)) return null
  if (fclos.vtype === 'fclos' || fclos.ast?.node?.type === 'FunctionDefinition') return null
  const receiver = fclos._this || callInfo?.callArgs?.receiver || fclos.getThisObj?.()
  if (receiver && isLocalReceiver(receiver)) return null
  return (
    matchSymbolicReceiverSink(receiver, method, sourceFile, shadowedModules) ??
    matchAstReceiverSink(node, method, sourceFile, shadowedModules, snapshot)
  )
}

/**
 * Append taint source entries to `checkerRuleConfigContent.sources.TaintSource`.
 * @param target - Checker rule configuration object.
 * @param entries - Source rule entries to append.
 * @returns {void}
 */
function appendTaintSources(target: Record<string, any>, entries: unknown[] | undefined): void {
  if (!Array.isArray(entries) || entries.length === 0) return
  const cloned = entries.map((entry) => lodash.cloneDeep(entry))
  target.sources = target.sources || {}
  const existing = target.sources.TaintSource
  if (Array.isArray(existing)) existing.push(...cloned)
  else if (existing) target.sources.TaintSource = [existing, ...cloned]
  else target.sources.TaintSource = cloned
}

/**
 * Build a canonical identity key for an entrypoint descriptor.
 * @param ep - Entrypoint descriptor.
 * @returns {string} Canonical entrypoint key.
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
 * Check whether an equivalent entrypoint is already queued.
 * @param entryPoints - Existing entrypoints list.
 * @param candidate - Candidate entrypoint descriptor.
 * @returns {boolean} True when already present.
 */
function hasEntryPoint(entryPoints: any[], candidate: any): boolean {
  const key = getEntryPointKey(candidate)
  if (!key) return false
  return entryPoints.some((existing: any) => getEntryPointKey(existing) === key)
}

/**
 * Build a strict 4-coordinate deduplication key for a reported finding site and entrypoint.
 * @param finding - Built finding object.
 * @param node - Sink CallExpression AST node.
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
 * Filter candidate function closures by `funcLocStart`/`funcLocEnd` when supplied by the entrypoint descriptor.
 * @param valFuncs - Candidate function closures.
 * @param epDesc - Entrypoint descriptor containing optional location range.
 * @returns {any[]} Filtered function closures.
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
 * Standalone Python parameterization-aware and context-aware XPath injection checker (CWE-643).
 *
 * Verifies XML/ElementTree/lxml/parsel/scrapy receiver provenance (strictly separating
 * element-returning chains from scalar/list/iterator returns), enforces API-specific query
 * parameter contracts (`_path` for `lxml.*.xpath`, `path` for `find*`/`XPath`/`ETXPath`,
 * `query` for `parsel`/`scrapy` `.xpath`) with positional precedence so bound XPath variable
 * kwargs are never misclassified, freezes binding-time expression safety, tracks statement-order
 * imports/re-imports, and enforces strict allowlist stability and character-class regex guards.
 *
 * Note on scope boundaries:
 * - Directory module shadowing covers Python files visible in `analyzer.topScope.context.files`
 *   (single-file scans cannot inspect sibling modules outside the scan root).
 * - Scrapy `Spider.parse*` callback receiver detection provides static AST provenance only and
 *   does not register a built-in Scrapy crawl taint source.
 */
class PythonXpathTaintChecker extends PythonTaintAbstractChecker {
  static hasStrictFourCoordLoc = hasStrictFourCoordLoc

  static filterByEntryPointLoc = filterByEntryPointLoc

  static guardHelpers = {
    getDottedAstName,
    isSafeValueExpr: (node: AstNodeLike | undefined): boolean =>
      isSafeValueExpr(node, createEmptyImportState(), new Set(), new Set()),
    isStaticStringCollection: (node: AstNodeLike | undefined): boolean => isStaticStringCollection(node, new Set()),
    extractGuardFromTest: (node: AstNodeLike | undefined): GuardBranchResult =>
      extractGuardFromTest(node, createEmptyGuardFacts()),
    collectStableModuleAllowlists,
  }

  private readonly baseRuleConfigContent: Record<string, any>

  private localShadowedModules: Map<string, Set<string>> = new Map()

  private callGuardSnapshots: WeakMap<AstNodeLike, CallSiteSnapshot> = new WeakMap()

  private reportedSites: Set<string> = new Set()

  private scrapySpiderClasses: Map<string, Set<string>> = new Map()

  private currentFileReShadowed: boolean = false

  /**
   * Initialize the standalone CWE-643 Python XPath injection checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'XPath Injection (CWE-643).'
  }

  /**
   * Reset per-run state, index statement-ordered imports/guards/provenance, and prepare entrypoints.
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
    this.scrapySpiderClasses.clear()
    this.callGuardSnapshots = new WeakMap()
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
   * Index statement-ordered imports, allowlist stability, and call-site snapshots for each file.
   * @param analyzer - Python analyzer instance.
   * @param fileManager - File manager map.
   * @returns {void}
   */
  private indexFiles(analyzer: any, fileManager: Record<string, any>): void {
    if (!fileManager || !analyzer?.symbolTable) return
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = (unit?.astNode ?? unit?.ast?.node) as AstNodeLike | undefined
      const body = compileUnit?.body
      if (compileUnit?.type !== 'CompileUnit' || !Array.isArray(body)) continue
      const fileKey = toCanonicalRelativePath(filePath)
      const moduleFacts = createEmptyGuardFacts()
      const allowlists = collectStableModuleAllowlists(body)
      moduleFacts.trustedAllowlists = allowlists.stable
      moduleFacts.moduleUnstableAllowlists = allowlists.unstable
      moduleFacts.moduleAllowlistTruncated = allowlists.truncated
      this.currentFileReShadowed = isModuleShadowed('re', filePath, this.localShadowedModules)
      this.scrapySpiderClasses.set(fileKey, new Set())
      this.walkStatements(body, moduleFacts, fileKey, undefined, true)
      if (this.currentFileReShadowed) clearReImports(moduleFacts.imports)
    }
  }

  /**
   * Recurse into non-call expression children while snapshotting nested call expressions.
   * @param expr - Parent expression AST node.
   * @param facts - Active guard facts.
   * @param depth - Current recursion depth.
   * @returns {void}
   */
  private snapshotCallsInSubExprs(expr: AstNodeLike, facts: GuardFacts, depth: number): void {
    const next = depth + 1
    this.snapshotCallsInExpr(expr.left, facts, next)
    this.snapshotCallsInExpr(expr.right, facts, next)
    this.snapshotCallsInExpr(expr.object, facts, next)
    this.snapshotCallsInExpr(expr.argument, facts, next)
    this.snapshotCallsInExpr(expr.init ?? undefined, facts, next)
    for (const el of expr.elements ?? []) this.snapshotCallsInExpr(el, facts, next)
    for (const prop of expr.properties ?? []) this.snapshotCallsInExpr(prop?.value, facts, next)
  }

  /**
   * Revoke any allowlist mutated by a member call expression receiver.
   * @param callee - Call callee AST node.
   * @param facts - Active guard facts.
   * @returns {void}
   */
  private maybeRevokeMutatedReceiver(callee: AstNodeLike | undefined, facts: GuardFacts): void {
    if (callee?.type !== NODE_MEMBER || callee.object?.type !== NODE_IDENT) return
    const objName = callee.object.name
    const propName = callee.property?.name
    if (typeof objName === 'string' && propName && MUTATING_COLLECTION_METHODS.has(propName)) {
      revokeAllowlistGroup(facts, objName)
      revokeMutableSeqGroup(facts, objName)
    }
  }

  /**
   * Record immutable call-site snapshots for every `CallExpression` nested inside `expr`.
   * @param expr - AST expression node.
   * @param facts - Active guard facts.
   * @param depth - Current recursion depth.
   * @returns {void}
   */
  private snapshotCallsInExpr(expr: AstNodeLike | undefined, facts: GuardFacts, depth: number = 0): void {
    if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH) return
    if (expr.type === NODE_CALL) {
      this.callGuardSnapshots.set(expr, snapshotGuardFacts(facts))
      this.maybeRevokeMutatedReceiver(expr.callee, facts)
      this.snapshotCallsInExpr(expr.callee, facts, depth + 1)
      for (const arg of expr.arguments ?? []) {
        this.snapshotCallsInExpr(arg?.type === NODE_VAR_DECL ? (arg.init ?? undefined) : arg, facts, depth + 1)
      }
      return
    }
    this.snapshotCallsInSubExprs(expr, facts, depth)
  }

  /**
   * Return the Scrapy response parameter name when `stmt` is a `Spider.parse*` callback method.
   * @param stmt - `FunctionDefinition` AST node.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name.
   * @returns {string | undefined} Second parameter name (`response`) or undefined.
   */
  private getScrapyResponseParam(
    stmt: AstNodeLike,
    fileKey: string,
    ownerClass: string | undefined
  ): string | undefined {
    const spiders = this.scrapySpiderClasses.get(fileKey)
    if (stmt.type !== 'FunctionDefinition' || !ownerClass || !spiders?.has(ownerClass)) return undefined
    const fnName = getAstIdName(stmt.id)
    const paramName = getAstIdName(stmt.parameters?.[1]?.id)
    if (!fnName || !SCRAPY_RESPONSE_METHODS.has(fnName)) return undefined
    return paramName
  }

  /**
   * Build fresh lexical scope facts for a nested function or class body.
   * @param stmt - Function or class definition AST node.
   * @param enclosing - Enclosing scope facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if inside a class.
   * @returns {GuardFacts} Isolated lexical scope facts.
   */
  private buildNestedScopeFacts(
    stmt: AstNodeLike,
    enclosing: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined
  ): GuardFacts {
    const scopeNames = collectFunctionScopeNames(stmt)
    const scoped = createEmptyGuardFacts()
    scoped.imports = cloneImportState(enclosing.imports)
    scoped.trustedAllowlists = new Set(enclosing.trustedAllowlists)
    scoped.moduleUnstableAllowlists = new Set(enclosing.moduleUnstableAllowlists)
    scoped.moduleAllowlistTruncated = enclosing.moduleAllowlistTruncated
    scoped.fnGlobals = scopeNames.globals
    scoped.allowlistAliases = cloneRootMap(enclosing.allowlistAliases)
    scoped.mutableSeqAliases = cloneRootMap(enclosing.mutableSeqAliases)
    scoped.shadowedVars = new Set(enclosing.shadowedVars)
    scoped.xmlReceivers = new Map(enclosing.xmlReceivers)
    for (const lname of scopeNames.locals) {
      scoped.trustedAllowlists.delete(lname)
      scoped.xmlReceivers.delete(lname)
    }
    for (const param of stmt.parameters ?? []) {
      const pname = getAstIdName(param?.id)
      if (!pname) continue
      scoped.shadowedVars.add(pname)
      revokeImportBinding(scoped.imports, pname)
    }
    const respParam = this.getScrapyResponseParam(stmt, fileKey, ownerClass)
    if (respParam) scoped.xmlReceivers.set(respParam, LIB_SCRAPY_RESPONSE)
    return scoped
  }

  /**
   * Walk an `IfStatement` with dominating early-exit guard propagation.
   * @param stmt - `IfStatement` AST node.
   * @param facts - Active guard facts updated on reconvergence.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True when executing outside any function or class scope.
   * @returns {void}
   */
  private walkIfStatement(
    stmt: AstNodeLike,
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    this.snapshotCallsInExpr(stmt.test, facts)
    const guards = extractGuardFromTest(stmt.test, facts)
    const thenFacts = cloneGuardFacts(facts)
    for (const v of guards.positive) thenFacts.safeExprVars.add(v)
    this.walkStatements(getBlockStatements(stmt.consequent), thenFacts, fileKey, ownerClass, isModuleTop)

    const altBlock = stmt.alternative ?? stmt.alternate
    const elseFacts = cloneGuardFacts(facts)
    for (const v of guards.negative) elseFacts.safeExprVars.add(v)
    if (altBlock) this.walkStatements(getBlockStatements(altBlock), elseFacts, fileKey, ownerClass, isModuleTop)

    const thenExits = blockAlwaysExits(stmt.consequent)
    const elseExits = Boolean(altBlock && blockAlwaysExits(altBlock))
    let next = intersectGuardFacts(thenFacts, elseFacts)
    if (thenExits && !elseExits) next = elseFacts
    else if (elseExits && !thenExits) next = thenFacts
    assignGuardFacts(facts, next)
  }

  /**
   * Walk a `TryStatement` keeping `try` guards only when all `except` handlers exit.
   * @param stmt - `TryStatement` AST node.
   * @param facts - Active guard facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True when executing outside any function or class scope.
   * @returns {void}
   */
  private walkTryStatement(
    stmt: AstNodeLike,
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    const tryFacts = cloneGuardFacts(facts)
    this.walkStatements(getBlockStatements(stmt.body), tryFacts, fileKey, ownerClass, isModuleTop)
    const continuing: GuardFacts[] = []
    if (!blockAlwaysExits(stmt.body)) continuing.push(tryFacts)
    for (const handler of stmt.handlers ?? []) {
      const hFacts = cloneGuardFacts(facts)
      this.walkStatements(getBlockStatements(handler.body), hFacts, fileKey, ownerClass, isModuleTop)
      if (!blockAlwaysExits(handler.body)) continuing.push(hFacts)
    }
    if (continuing.length > 0) {
      let merged = continuing[0]
      for (let i = 1; i < continuing.length; i++) merged = intersectGuardFacts(merged, continuing[i])
      assignGuardFacts(facts, merged)
    }
    if (stmt.finalizer) {
      this.walkStatements(getBlockStatements(stmt.finalizer), facts, fileKey, ownerClass, isModuleTop)
    }
  }

  /**
   * Walk a statement list in exact program order.
   * @param stmts - Statement AST list.
   * @param facts - Active guard facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True only when walking module top-level statements.
   * @returns {void}
   */
  private walkStatements(
    stmts: AstNodeLike[],
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    for (const stmt of stmts) {
      if (stmt) this.walkSingleStatement(stmt, facts, fileKey, ownerClass, isModuleTop)
    }
  }

  /**
   * Process an `AssignmentExpression` statement for binding updates and allowlist mutation revocation.
   * @param stmt - `AssignmentExpression` AST node.
   * @param facts - Active guard facts.
   * @param isModuleTop - True when at module top level.
   * @returns {void}
   */
  private walkAssignmentStatement(stmt: AstNodeLike, facts: GuardFacts, isModuleTop: boolean): void {
    this.snapshotCallsInExpr(stmt.right, facts)
    if (stmt.left?.type === NODE_IDENT && typeof stmt.left.name === 'string') {
      applyBindingFacts(facts, stmt.left.name, stmt.right, isModuleTop)
    } else if (stmt.left?.object?.type === NODE_IDENT && typeof stmt.left.object.name === 'string') {
      revokeAllowlistGroup(facts, stmt.left.object.name)
      revokeMutableSeqGroup(facts, stmt.left.object.name)
    }
  }

  /**
   * Walk a `FunctionDefinition` or `ClassDefinition` in an isolated nested scope.
   * @param stmt - Definition AST node.
   * @param facts - Enclosing guard facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True when declared at module top level.
   * @returns {void}
   */
  private walkDefStatement(
    stmt: AstNodeLike,
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    const defName = getAstIdName(stmt.id)
    const nextOwner = stmt.type === 'ClassDefinition' && defName ? defName : ownerClass
    if (stmt.type === 'ClassDefinition' && defName && isScrapySpiderClass(stmt, facts.imports)) {
      this.scrapySpiderClasses.get(fileKey)?.add(defName)
    }
    if (defName) {
      invalidateVarFacts(facts, defName)
      facts.shadowedVars.add(defName)
      if (isModuleTop) facts.moduleUnstableAllowlists.add(defName)
    }
    const nested = this.buildNestedScopeFacts(stmt, facts, fileKey, nextOwner)
    this.walkStatements(getBlockStatements(stmt.body), nested, fileKey, nextOwner, false)
  }

  /**
   * Process a single AST statement node for statement-ordered imports, guards, and provenance.
   * @param stmt - Statement AST node.
   * @param facts - Active guard facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True only when walking top-level module statements.
   * @returns {void}
   */
  private walkSingleStatement(
    stmt: AstNodeLike,
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    if (stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') {
      this.walkDefStatement(stmt, facts, fileKey, ownerClass, isModuleTop)
    } else if (stmt.type === 'Sequence' || stmt.type === 'ScopedStatement') {
      this.walkStatements(getBlockStatements(stmt), facts, fileKey, ownerClass, isModuleTop)
    } else if (stmt.type === NODE_ASSIGN) {
      this.walkAssignmentStatement(stmt, facts, isModuleTop)
    } else if (stmt.type === NODE_VAR_DECL) {
      this.walkVarDeclStatement(stmt, facts, isModuleTop)
    } else if (stmt.type === 'IfStatement') {
      this.walkIfStatement(stmt, facts, fileKey, ownerClass, isModuleTop)
    } else if (stmt.type === 'TryStatement') {
      this.walkTryStatement(stmt, facts, fileKey, ownerClass, isModuleTop)
    } else {
      this.walkFallbackStatement(stmt, facts, fileKey, ownerClass, isModuleTop)
    }
  }

  /**
   * Process a `VariableDeclaration` statement (import, `global`, or binding).
   * @param stmt - `VariableDeclaration` AST node.
   * @param facts - Active guard facts.
   * @param isModuleTop - True when at module top level.
   * @returns {void}
   */
  private walkVarDeclStatement(stmt: AstNodeLike, facts: GuardFacts, isModuleTop: boolean): void {
    const varName = getAstIdName(stmt.id)
    if (!varName) return
    if (stmt.init === null) {
      facts.fnGlobals.add(varName)
      return
    }
    if (stmt.init?.type === NODE_IMPORT) {
      applyImportBinding(facts, varName, stmt.init, this.currentFileReShadowed)
      return
    }
    this.snapshotCallsInExpr(stmt.init, facts)
    applyBindingFacts(facts, varName, stmt.init, isModuleTop)
  }

  /**
   * Handle expression, return, throw, and loop statements conservatively.
   * @param stmt - Statement AST node.
   * @param facts - Active guard facts.
   * @param fileKey - Canonical file key.
   * @param ownerClass - Enclosing class name if any.
   * @param isModuleTop - True when executing outside any function or class scope.
   * @returns {void}
   */
  private walkFallbackStatement(
    stmt: AstNodeLike,
    facts: GuardFacts,
    fileKey: string,
    ownerClass: string | undefined,
    isModuleTop: boolean
  ): void {
    if (stmt.type === 'ExpressionStatement') {
      this.snapshotCallsInExpr(stmt.expression, facts)
    } else if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') {
      this.snapshotCallsInExpr(stmt.argument, facts)
    } else if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
      this.snapshotCallsInExpr(stmt.right ?? stmt.test, facts)
      const loopFacts = cloneGuardFacts(facts)
      this.walkStatements(getBlockStatements(stmt.body), loopFacts, fileKey, ownerClass, isModuleTop)
      assignGuardFacts(facts, intersectGuardFacts(facts, loopFacts))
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
   * @param funCallEntryPoints - Output list for function-call entrypoints.
   * @param fileEntryPoints - Output list for file-level entrypoints.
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
   * Resolve function-call entrypoint descriptors to analyzer function closures with location filtering.
   * @param funCallEntryPoints - Function-call entrypoint descriptors.
   * @param moduleManager - Module manager from topScope.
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
   * @param fileEntryPoints - File-level entrypoint descriptors.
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
   * Introduce rule-configured function-argument taint sources and evaluate CWE-643 XPath sinks.
   * @param analyzer - Python analyzer instance.
   * @param scope - Current scope.
   * @param node - CallExpression AST node.
   * @param state - Symbolic state.
   * @param info - Hook payload containing `fclos` and `callInfo`.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkXpathSink(node, fclos, callInfo, state)
  }

  /**
   * Evaluate a call expression against verified Python XML/XPath APIs.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call metadata.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkXpathSink(
    node: AstNodeLike,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    if (!fclos || typeof fclos.qid !== 'string' || !hasStrictFourCoordLoc(node?.loc)) return
    const sourceFile = node.loc?.sourcefile
    const snapshot = this.callGuardSnapshots.get(node)
    const cleanQid = stripCopyCloneTags(fclos.qid)
    const sinkMatch =
      matchLxmlXpathCtor(fclos, cleanQid, node, sourceFile, this.localShadowedModules, snapshot) ??
      matchXpathMethodSink(fclos, callInfo, node, sourceFile, this.localShadowedModules, snapshot)
    if (!sinkMatch) return

    const args = callInfo?.callArgs?.args ?? []
    const slot = resolveXpathArgSlot(node, args, sinkMatch.kwNames, snapshot)
    if (slot.status === 'missing' || slot.symCandidates.length === 0) return

    const classification = this.classifyXpathSlot(slot, sinkMatch.apiName, snapshot)
    if (classification.safe) return

    this.reportTaintedCandidates(node, fclos, slot.symCandidates, sinkMatch.sinkRule, classification.reason, state)
  }

  /**
   * Build an unsafe XPath classification with standardized diagnostic wording.
   * @param category - Detected expression construction category.
   * @param apiName - Human-readable sink API name.
   * @returns {XpathClassification} Unsafe classification result.
   */
  private buildUnsafeClassification(category: XpathCategory, apiName: string): XpathClassification {
    return {
      safe: false,
      category,
      reason: `[${category}] ${apiName} evaluates a dynamically constructed or untrusted XPath expression (CWE-643).`,
    }
  }

  /**
   * Classify an AST expression node against a call-site snapshot.
   * @param astExpr - AST expression node.
   * @param apiName - Sink API name.
   * @param snapshot - Call-site snapshot.
   * @returns {XpathClassification} Safety flag and diagnostic description.
   */
  private classifyAstExpr(astExpr: AstNodeLike, apiName: string, snapshot: CallSiteSnapshot): XpathClassification {
    if (astExpr.type === NODE_IDENT && typeof astExpr.name === 'string') {
      if (snapshot.safeExprVars.has(astExpr.name)) return SAFE_RESULT
      const frozen = snapshot.frozenBindings.get(astExpr.name)
      if (frozen?.safe) return SAFE_RESULT
      return this.buildUnsafeClassification(frozen?.category ?? CAT_DIRECT_XPATH, apiName)
    }
    if (isAllOperandsSafe(astExpr, snapshot, snapshot.imports, 0)) return SAFE_RESULT
    return this.buildUnsafeClassification(detectDynamicCategory(astExpr), apiName)
  }

  /**
   * Classify the unified XPath argument slot using binding-time frozen facts and strict literal checks.
   * Fails closed on `ambiguous` spread slots.
   * @param slot - Unified resolved XPath argument slot.
   * @param apiName - Human-readable sink API name.
   * @param snapshot - Call-site snapshot.
   * @returns {XpathClassification} Safety flag and diagnostic description.
   */
  private classifyXpathSlot(
    slot: ResolvedXpathSlot,
    apiName: string,
    snapshot: CallSiteSnapshot | undefined
  ): XpathClassification {
    if (slot.status === 'ambiguous') {
      return {
        safe: false,
        category: CAT_DIRECT_XPATH,
        reason: `[direct-xpath] ${apiName} evaluates an ambiguous unpacked XPath expression without parameterization (CWE-643).`,
      }
    }
    if (slot.frozenElem) {
      if (slot.frozenElem.isLiteral || slot.frozenElem.safe) return SAFE_RESULT
      return this.buildUnsafeClassification(slot.frozenElem.category, apiName)
    }
    if (slot.astExpr?.type === 'Literal' && typeof slot.astExpr.value === 'string') return SAFE_RESULT
    if (snapshot && slot.astExpr) return this.classifyAstExpr(slot.astExpr, apiName, snapshot)
    return {
      safe: false,
      category: CAT_DIRECT_XPATH,
      reason: `[direct-xpath] ${apiName} evaluates an untrusted XPath expression without parameterization (CWE-643).`,
    }
  }

  /**
   * Emit deduplicated CWE-643 findings for tainted XPath expression candidates.
   * @param node - Sink CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param candidates - Symbolic values representing the XPath expression argument.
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

    const ruleName = `${sinkRule}\nSINK Attribute: ${CWE_643}`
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
      finding.cwe = CWE_643
      const siteKey = buildReportedSiteKey(finding, node, sinkRule)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = PythonXpathTaintChecker

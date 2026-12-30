const lodash = require('lodash')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const { getCurrentEntryPoint } = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)

const CHECKER_ID = 'python_xxe_checker'
const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const CWE_611 = 'CWE-611'

const COPY_CLONE_TAG_REGEX = /<(?:copied|cloned|nested)_[^>]*>/g
const DEFUSEDXML_REGEX = /(?:^|\.)defusedxml(?:\.|$)/
const DEFUSEDXML_LXML_SINK_REGEX = /^<global>\.(?:syslib_from\.)?defusedxml\.lxml\.(fromstring|parse|XML)$/
const DEFUSEDXML_SAX_BACKED_REGEX = /^<global>\.(?:syslib_from\.)?defusedxml\.(pulldom|minidom)\.(parse|parseString)$/
const DEFUSEDXML_ET_REGEX = /^<global>\.(?:syslib_from\.)?defusedxml\.ElementTree\.(fromstring|parse|XML|iterparse)$/
const LXML_PARSER_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?lxml\.etree\.(XMLParser|ETCompatXMLParser)$/
const LXML_PARSER_CTOR_CALL_REGEX = /^<global>\.(?:syslib_from\.)?lxml\.etree\.(XMLParser|ETCompatXMLParser)\(/
const LXML_XMLSCHEMA_CTOR_REGEX = /^<global>\.(?:syslib_from\.)?lxml\.etree\.XMLSchema\(/
const LXML_SINK_REGEX = /^<global>\.(?:syslib_from\.)?lxml\.etree\.(fromstring|parse|XML|iterparse)$/
const PULLDOM_SINK_REGEX = /^<global>\.(?:syslib_from\.)?xml\.dom\.pulldom\.(parse|parseString)$/
const MINIDOM_SINK_REGEX = /^<global>\.(?:syslib_from\.)?xml\.dom\.minidom\.(parse|parseString)$/
const ET_SINK_REGEX =
  /^<global>\.(?:syslib_from\.)?xml\.etree\.(?:ElementTree|cElementTree)\.(fromstring|parse|XML|iterparse)$/
const XML_SHADOW_MODULES = new Set(['lxml', 'xml'])

const SAX_FEATURE_EXT_GES_URI = 'http://xml.org/sax/features/external-general-entities'
const SAX_FEATURE_EXT_PES_URI = 'http://xml.org/sax/features/external-parameter-entities'

type ParserSafetyStatus = 'safe' | 'unsafe_explicit' | 'unsafe_explicit_dtd' | 'unsafe_default' | 'unsafe_dynamic'

type SaxFeatureValue = 'default' | 'false' | 'true' | 'dynamic'

interface AstNodeLike {
  type?: string
  name?: string
  value?: unknown
  literalType?: string | null
  id?: { name?: string }
  left?: AstNodeLike
  right?: AstNodeLike
  init?: AstNodeLike
  callee?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  argument?: AstNodeLike
  consequent?: AstNodeLike | AstNodeLike[]
  alternate?: AstNodeLike | AstNodeLike[]
  arguments?: AstNodeLike[]
  parameters?: AstNodeLike[]
  elements?: AstNodeLike[]
  body?: AstNodeLike[] | { body?: AstNodeLike[] }
  expression?: AstNodeLike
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

interface LxmlParserState {
  status: ParserSafetyStatus
  isEtCompat: boolean
  reason: string
}

interface SaxParserState {
  ges: SaxFeatureValue
  pes: SaxFeatureValue
}

interface ParserRecord {
  id: number
  kind: 'lxml' | 'sax'
  isModuleOwned: boolean
  lxmlState?: LxmlParserState
  saxState?: SaxParserState
}

interface CallFrameState {
  node: AstNodeLike
  depth: number
  isLocalFunc: boolean
  fnNode?: AstNodeLike
  paramBindings: Map<string, number | null>
  localScopes: Set<string>
  reboundVars: Set<string>
  constructedParserId?: number
}

interface SaxImports {
  saxAliases: Set<string>
  makeParserNames: Set<string>
}

interface TaintMatchResult {
  nd: SymbolicValueLike
  matchedSanitizerTags: unknown[]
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
 * @param sourceFile - File path to normalize.
 * @returns {string} Parent directory path with forward slashes.
 */
function getNormalizedDir(sourceFile: string): string {
  const normalized = normalizePath(sourceFile)
  const lastSlash = normalized.lastIndexOf('/')
  return lastSlash >= 0 ? normalized.slice(0, lastSlash) : ''
}

/**
 * Normalize a file path relative to `Config.maindir` for consistent deduplication keys.
 * @param rawPath - Raw file path from finding or AST node.
 * @returns {string} Normalized project-relative path.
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
 * Strip YASA copy/clone annotations from a qualified symbol ID.
 * @param qid - Raw qualified symbol ID.
 * @returns {string} Cleaned qualified symbol ID.
 */
function stripCopyCloneTags(qid: string): string {
  return qid.replace(COPY_CLONE_TAG_REGEX, '')
}

/**
 * Determine whether a symbolic value originates from local project AST rather than an external library.
 * @param val - Symbolic value to inspect.
 * @returns {boolean} True when the value is backed by local AST or closure definitions.
 */
function isLocalProjectSymbol(val: SymbolicValueLike | undefined): boolean {
  if (!val) return true
  return val.vtype === 'fclos' || Boolean(val.ast?.node) || val.node_module === false
}

/**
 * Check whether a symbolic value represents Python `None` (encoded by UAST4Py as a null-typed `'...'` literal).
 * @param val - Symbolic value to inspect.
 * @returns {boolean} True when the value is a primitive Python `None` literal.
 */
function isPythonNoneLiteral(val: SymbolicValueLike | undefined): boolean {
  if (!val || val.vtype !== 'primitive') return false
  if (val.value === null) return true
  return val.value === '...' && (val.literalType === null || val.literalType === undefined)
}

/**
 * Extract the unique AST node hash for a symbolic value, if available.
 * @param val - Symbolic value to inspect.
 * @returns {string} AST node hash or empty string.
 */
function getNodeHash(val: SymbolicValueLike | undefined): string {
  return val?.ast?.node?._meta?.nodehash ?? ''
}

/**
 * Derive a normalized scope key for variable binding storage.
 * @param scope - Analyzer scope object.
 * @returns {string} Stable scope identifier string.
 */
function getScopeKey(scope: any): string {
  if (typeof scope?.qid === 'string') return stripCopyCloneTags(scope.qid)
  if (typeof scope?.uuid === 'string') return scope.uuid
  return '<unknown-scope>'
}

/**
 * Determine whether an analyzer scope represents module top-level code rather than a function body.
 * @param scope - Analyzer scope object.
 * @returns {boolean} True when executing at module top level.
 */
function isModuleScope(scope: any): boolean {
  if (scope?.ast?.node?.type === 'CompileUnit') return true
  const qid = typeof scope?.qid === 'string' ? stripCopyCloneTags(scope.qid) : ''
  return Boolean(qid && !qid.includes('_scope') && !qid.includes('<block_'))
}

/**
 * Merge a statically resolved `**dict` spread into a keyword-argument map.
 * @param spreadVal - Evaluated argument of a `kwspread` node.
 * @param target - Keyword map accumulator.
 * @returns {boolean | null} True if duplicate keys caused ambiguity, false if clean, or null if non-static.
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
    if (target.has(key)) {
      ambiguous = true
    } else {
      target.set(key, val)
    }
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
    if (arg.kind === 'spread') {
      hasPosSpread = true
    } else if (arg.kind === 'keyword' && typeof arg.name === 'string') {
      if (entries.has(arg.name)) ambiguous = true
      entries.set(arg.name, arg.value as SymbolicValueLike | undefined)
    } else if (arg.kind === 'kwspread') {
      const merged = mergeStaticKwSpread(arg.value as SymbolicValueLike | undefined, entries)
      if (merged === null) {
        hasUnknownKwSpread = true
      } else if (merged) {
        ambiguous = true
      }
    }
  }
  return { entries, hasPosSpread, hasUnknownKwSpread, ambiguous }
}

/**
 * Check whether a static positional spread expands to a sequence of concrete symbolic values.
 * @param spreadVal - Evaluated argument value of a positional `spread` node.
 * @returns {SymbolicValueLike[] | null} Expanded element values, or null when dynamic.
 */
function expandStaticPosSpread(spreadVal: SymbolicValueLike | undefined): SymbolicValueLike[] | null {
  if (!spreadVal) return null
  if (Array.isArray(spreadVal.value)) {
    return spreadVal.value as SymbolicValueLike[]
  }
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
 * Check whether a qid belongs to `defusedxml`.
 * @param cleanQid - Qualified symbol ID with copy/clone tags removed.
 * @returns {boolean} True when the qid references `defusedxml`.
 */
function isDefusedXmlQid(cleanQid: string): boolean {
  return DEFUSEDXML_REGEX.test(cleanQid)
}

/**
 * Build candidate importing-module prefixes for a source file because YASA attaches the
 * importing file's module path on `import xml.sax` (for example `<global>.app.xml.sax`).
 * @param sourceFile - Source file path containing the call.
 * @returns {Set<string>} Valid module prefix strings (without leading `<global>.`).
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
 * Match a qualified ID against `<global>.(syslib_from.|<fileMod>.)?<targetSuffix>`.
 * Restricts optional prefixes to the importing file module path so unrelated local packages do not collide.
 * @param cleanQid - Qualified symbol ID with copy/clone tags removed.
 * @param suffix - Expected suffix starting at the stdlib submodule (e.g. `xml.sax.make_parser`).
 * @param sourceFile - Source file path containing the reference.
 * @returns {boolean} True when the qid matches the stdlib symbol.
 */
function matchesXmlSaxSymbol(cleanQid: string, suffix: string, sourceFile: string | undefined): boolean {
  if (isDefusedXmlQid(cleanQid)) return false
  if (cleanQid === `<global>.${suffix}` || cleanQid === `<global>.syslib_from.${suffix}`) return true
  if (!cleanQid.startsWith('<global>.') || !cleanQid.endsWith(`.${suffix}`)) return false
  const middle = cleanQid.slice('<global>.'.length, cleanQid.length - suffix.length - 1)
  if (!middle) return false
  return getFileModulePrefixes(sourceFile).has(middle)
}

/**
 * Check whether an `xml` or `lxml` import is shadowed by a same-directory local `.py` file.
 * @param moduleName - Top-level XML module name (`lxml` or `xml`).
 * @param sourceFile - Source file path containing the call.
 * @param shadowedModules - Shadowed module map collected from fileManager.
 * @returns {boolean} True when shadowed by a local module file in the same directory.
 */
function isShadowedByLocalXmlFile(
  moduleName: string,
  sourceFile: string | undefined,
  shadowedModules: Map<string, Set<string>>
): boolean {
  if (!sourceFile || !XML_SHADOW_MODULES.has(moduleName)) return false
  const dirs = shadowedModules.get(moduleName)
  return Boolean(dirs && dirs.has(getNormalizedDir(sourceFile)))
}

/**
 * Read a boolean keyword option, distinguishing true, false, absent, and dynamic values.
 * @param kwargs - Resolved keyword argument map.
 * @param key - Keyword parameter name.
 * @returns {'true' | 'false' | 'absent' | 'dynamic'} Option state.
 */
function readBoolOption(kwargs: ResolvedKwargs, key: string): 'true' | 'false' | 'absent' | 'dynamic' {
  if (!kwargs.entries.has(key)) return 'absent'
  const val = kwargs.entries.get(key)
  if (!val || val.taint?.isTaintedRec) return 'dynamic'
  if (val.vtype === 'primitive' && val.value === true) return 'true'
  if (val.vtype === 'primitive' && val.value === false) return 'false'
  return 'dynamic'
}

/**
 * Determine whether `lxml.etree.XMLParser` options enable libxml2 `XML_PARSE_DTDLOAD`.
 * Matches `lxml/parser.pxi`:
 * - `load_dtd=True` enables `XML_PARSE_DTDLOAD`.
 * - `dtd_validation=True` enables `XML_PARSE_DTDLOAD`.
 * - `attribute_defaults=True` enables `XML_PARSE_DTDLOAD` when `schema` is None or omitted.
 * @param kwargs - Resolved keyword argument map.
 * @returns {'enabled' | 'disabled' | 'dynamic'} External DTD loading state.
 */
function evaluateLxmlDtdLoad(kwargs: ResolvedKwargs): 'enabled' | 'disabled' | 'dynamic' {
  const loadDtd = readBoolOption(kwargs, 'load_dtd')
  const dtdValid = readBoolOption(kwargs, 'dtd_validation')
  const attrDefaults = readBoolOption(kwargs, 'attribute_defaults')
  if (loadDtd === 'dynamic' || dtdValid === 'dynamic' || attrDefaults === 'dynamic') return 'dynamic'
  if (loadDtd === 'true' || dtdValid === 'true') return 'enabled'
  if (attrDefaults === 'true') {
    const schemaVal = kwargs.entries.get('schema')
    if (!schemaVal || isPythonNoneLiteral(schemaVal)) return 'enabled'
    const cleanQid = typeof schemaVal.qid === 'string' ? stripCopyCloneTags(schemaVal.qid) : ''
    if (LXML_XMLSCHEMA_CTOR_REGEX.test(cleanQid)) return 'disabled'
    return 'dynamic'
  }
  return 'disabled'
}

/**
 * Read the `resolve_entities` keyword option for `lxml.etree` parsers.
 * @param kwargs - Resolved keyword argument map.
 * @returns {'true' | 'false' | 'internal' | 'absent' | 'dynamic'} Normalized entity resolution mode.
 */
function readResolveEntitiesOption(kwargs: ResolvedKwargs): 'true' | 'false' | 'internal' | 'absent' | 'dynamic' {
  if (!kwargs.entries.has('resolve_entities')) return 'absent'
  const val = kwargs.entries.get('resolve_entities')
  if (!val || val.taint?.isTaintedRec) return 'dynamic'
  if (val.vtype === 'primitive' && val.value === true) return 'true'
  if (val.vtype === 'primitive' && val.value === false) return 'false'
  if (val.vtype === 'primitive' && val.value === 'internal') return 'internal'
  return 'dynamic'
}

/**
 * Jointly classify `lxml.etree` parser options (`resolve_entities`, `no_network`, `load_dtd`,
 * `dtd_validation`, `attribute_defaults`, `schema`) matching `lxml/parser.pxi` semantics.
 *
 * Key rules:
 * - `resolve_entities=True` is `[explicit-unsafe]` across all lxml versions (even when `no_network=True`,
 *   because local file external entities remain reachable).
 * - `no_network=False` alone with `resolve_entities=False` and no DTD loading is safe (0 findings).
 * - `load_dtd=True`, `dtd_validation=True`, or `attribute_defaults=True` (without `schema`) sets
 *   `XML_PARSE_DTDLOAD`, which is reported as `[external-dtd]` (noting network vs local DTD scope).
 * - Omitted `resolve_entities` is reported as `[version-dependent]` (lxml < 5.0 for `XMLParser`,
 *   lxml < 6.1.0 for `ETCompatXMLParser` and `iterparse`).
 * @param kwargs - Resolved keyword argument map.
 * @param apiName - Constructor or function name (`XMLParser`, `ETCompatXMLParser`, `iterparse`, etc.).
 * @returns {LxmlParserState} Classified safety state and categorized description.
 */
function classifyLxmlOptions(kwargs: ResolvedKwargs, apiName: string): LxmlParserState {
  const isEtCompat = apiName === 'ETCompatXMLParser' || apiName === 'iterparse'
  if (kwargs.hasUnknownKwSpread || kwargs.ambiguous) {
    return {
      status: 'unsafe_dynamic',
      isEtCompat,
      reason: `[dynamic-config] lxml.etree.${apiName}() with dynamic or ambiguous keyword arguments cannot guarantee safe entity or DTD settings (CWE-611).`,
    }
  }

  const resolveMode = readResolveEntitiesOption(kwargs)
  const noNetwork = readBoolOption(kwargs, 'no_network')
  const dtdLoad = evaluateLxmlDtdLoad(kwargs)

  if (resolveMode === 'true') {
    const netNote =
      noNetwork === 'false'
        ? 'with no_network=False (local files reachable; network access depends on libxml2 build and loader configuration)'
        : '(no_network=True blocks network URLs only, not local file external entities)'
    return {
      status: 'unsafe_explicit',
      isEtCompat,
      reason: `[explicit-unsafe] lxml.etree.${apiName}() sets resolve_entities=True ${netNote} across all lxml versions (CWE-611).`,
    }
  }
  if (resolveMode === 'dynamic') {
    return {
      status: 'unsafe_dynamic',
      isEtCompat,
      reason: `[dynamic-config] lxml.etree.${apiName}() uses a dynamic or non-standard resolve_entities value that may allow external entity resolution (CWE-611).`,
    }
  }
  if (dtdLoad === 'dynamic') {
    return {
      status: 'unsafe_dynamic',
      isEtCompat,
      reason: `[dynamic-config] lxml.etree.${apiName}() uses a dynamic DTD loading option (load_dtd/dtd_validation/attribute_defaults) (CWE-611).`,
    }
  }
  if (dtdLoad === 'enabled') {
    const scopeNote =
      noNetwork === 'false'
        ? 'with no_network=False, which may allow external DTD loading over local filesystem or network depending on libxml2 build and loader configuration'
        : 'setting XML_PARSE_DTDLOAD, allowing external DTD loading from local filesystem even with no_network=True'
    return {
      status: 'unsafe_explicit_dtd',
      isEtCompat,
      reason: `[external-dtd] lxml.etree.${apiName}() enables DTD loading ${scopeNote} (CWE-611).`,
    }
  }
  if (resolveMode === 'false' || resolveMode === 'internal') {
    return { status: 'safe', isEtCompat, reason: '' }
  }
  const versionNote = isEtCompat
    ? 'defaults to resolve_entities=True on lxml < 6.1.0 and internal on lxml >= 6.1.0'
    : 'defaults to resolve_entities=True on lxml < 5.0 and internal on lxml >= 5.0'
  return {
    status: 'unsafe_default',
    isEtCompat,
    reason: `[version-dependent] lxml.etree.${apiName}() without resolve_entities=False ${versionNote} (prefer resolve_entities=False or defusedxml) (CWE-611).`,
  }
}

/**
 * Extract static keyword arguments from a UAST `CallExpression.arguments` array containing
 * Python `VariableDeclaration` keyword entries.
 * @param astArgs - AST argument nodes on a `CallExpression`.
 * @returns {ResolvedKwargs} Extracted static keyword map and ambiguity/spread flags.
 */
function extractStaticAstKwargs(astArgs: AstNodeLike[]): ResolvedKwargs {
  const entries = new Map<string, SymbolicValueLike | undefined>()
  let hasUnknownKwSpread = false
  let ambiguous = false
  for (const arg of astArgs) {
    if (arg?.type !== 'VariableDeclaration' || typeof arg.id?.name !== 'string') {
      hasUnknownKwSpread = true
      continue
    }
    if (entries.has(arg.id.name)) ambiguous = true
    const { init } = arg
    const val: SymbolicValueLike | undefined =
      init?.type === 'Literal' ? { vtype: 'primitive', value: init.value, literalType: init.literalType } : undefined
    entries.set(arg.id.name, val)
  }
  return { entries, hasPosSpread: false, hasUnknownKwSpread, ambiguous }
}

/**
 * Derive an `lxml.etree.XMLParser` safety state directly from its AST `CallExpression` arguments.
 * Used as a fallback for module-level parser singletons referenced before the module entrypoint runs.
 * @param parserVal - Symbolic value representing the parser argument.
 * @returns {LxmlParserState | null} Classified state when the AST is a recognized lxml parser constructor.
 */
function resolveLxmlParserStateFromAst(parserVal: SymbolicValueLike | undefined): LxmlParserState | null {
  if (!parserVal || typeof parserVal.qid !== 'string') return null
  const ctorMatch = LXML_PARSER_CTOR_CALL_REGEX.exec(stripCopyCloneTags(parserVal.qid))
  if (!ctorMatch) return null
  const astNode = parserVal.ast?.node
  if (astNode?.type !== 'CallExpression' || !Array.isArray(astNode.arguments)) return null
  return classifyLxmlOptions(extractStaticAstKwargs(astNode.arguments), ctorMatch[1])
}

/**
 * Identify whether a `setFeature` first argument refers to SAX external general or parameter entities.
 * @param val - First argument symbolic value.
 * @param sourceFile - Source file path containing the call.
 * @returns {'ges' | 'pes' | null} Recognized entity feature kind, or null for unrelated features.
 */
function classifySaxFeatureArg(
  val: SymbolicValueLike | undefined,
  sourceFile: string | undefined
): 'ges' | 'pes' | null {
  if (!val) return null
  if (val.vtype === 'primitive' && typeof val.value === 'string') {
    if (val.value === SAX_FEATURE_EXT_GES_URI) return 'ges'
    if (val.value === SAX_FEATURE_EXT_PES_URI) return 'pes'
    return null
  }
  if (typeof val.qid !== 'string') return null
  const cleanQid = stripCopyCloneTags(val.qid)
  if (matchesXmlSaxSymbol(cleanQid, 'xml.sax.handler.feature_external_ges', sourceFile)) return 'ges'
  if (matchesXmlSaxSymbol(cleanQid, 'xml.sax.handler.feature_external_pes', sourceFile)) return 'pes'
  return null
}

/**
 * Convert a `setFeature` boolean argument into a tracked feature state.
 * @param val - Second argument symbolic value.
 * @returns {SaxFeatureValue} Tracked boolean/dynamic state.
 */
function classifySaxFeatureValue(val: SymbolicValueLike | undefined): SaxFeatureValue {
  if (!val || val.taint?.isTaintedRec) return 'dynamic'
  if (val.vtype === 'primitive' && val.value === false) return 'false'
  if (val.vtype === 'primitive' && val.value === true) return 'true'
  return 'dynamic'
}

/**
 * Evaluate a tracked CPython SAX (Expat) parser state and return a categorized description, or null when safe.
 * Note: CPython's default Expat reader raises `SAXNotSupportedException` when `feature_external_pes=True`
 * (`xml/sax/expatreader.py:154-157`), so `pes === 'true'` is not reported as a reachable Expat XXE.
 * @param apiName - Sink API name for the description.
 * @param state - Tracked SAX parser feature state.
 * @returns {string | null} Finding description when unsafe, or null when hardened or unreachable on Expat.
 */
function getSaxParserUnsafeDescription(apiName: string, state: SaxParserState): string | null {
  if (state.ges === 'true') {
    return `[explicit-unsafe] ${apiName} sets feature_external_ges=True, enabling external general entity resolution across all Python versions (CWE-611).`
  }
  if (state.ges === 'dynamic') {
    return `[dynamic-config] ${apiName} uses a dynamic feature_external_ges setting that cannot guarantee XXE protection (CWE-611).`
  }
  if (state.pes === 'true' || state.ges === 'false') return null
  return `[version-dependent] ${apiName} does not explicitly disable feature_external_ges (vulnerable on Python < 3.7.1; Python >= 3.7.1 defaults feature_external_ges to False; prefer defusedxml or explicit disabling) (CWE-611).`
}

/**
 * Check whether an input symbolic value appears to be a file stream wrapper (`BytesIO` / `StringIO`).
 * @param val - Input argument symbolic value.
 * @returns {boolean} True when the value is an in-memory stream wrapper.
 */
function isStreamWrapper(val: SymbolicValueLike | undefined): boolean {
  const qid = typeof val?.qid === 'string' ? stripCopyCloneTags(val.qid) : ''
  return /(?:^|\.)io\.(?:BytesIO|StringIO)\(/.test(qid)
}

/**
 * Extract candidate XML input argument values from positional index 0, static `*args`, or named arguments.
 * @param args - Structured call arguments.
 * @param kwargs - Resolved keyword argument map.
 * @param argNames - Accepted keyword argument names for the XML input parameter.
 * @returns {SymbolicValueLike[]} Candidate symbolic values representing the XML input.
 */
function extractInputArgValues(args: CallArgLike[], kwargs: ResolvedKwargs, argNames: string[]): SymbolicValueLike[] {
  const candidates: SymbolicValueLike[] = []
  for (const arg of args) {
    if (arg.index === 0 && arg.kind === 'positional' && arg.value) {
      candidates.push(arg.value as SymbolicValueLike)
    } else if (arg.index === 0 && arg.kind === 'spread' && arg.value) {
      const expanded = expandStaticPosSpread(arg.value as SymbolicValueLike)
      if (expanded && expanded.length > 0) {
        candidates.push(expanded[0])
      } else {
        candidates.push(arg.value as SymbolicValueLike)
      }
    }
  }
  for (const name of argNames) {
    const val = kwargs.entries.get(name)
    if (val && !candidates.includes(val)) {
      candidates.push(val)
    }
  }
  return candidates
}

/**
 * Extract a call argument by positional index, static positional `*args`, or keyword name.
 * @param args - Structured call arguments.
 * @param kwargs - Resolved keyword argument map.
 * @param posIndex - Positional argument index.
 * @param kwName - Keyword argument name.
 * @returns {SymbolicValueLike | undefined} Matched argument value, if present.
 */
function getArgByPosOrName(
  args: CallArgLike[],
  kwargs: ResolvedKwargs,
  posIndex: number,
  kwName: string
): SymbolicValueLike | undefined {
  if (kwargs.entries.has(kwName)) return kwargs.entries.get(kwName)
  const posArg = args.find((arg) => arg.kind === 'positional' && arg.index === posIndex)
  if (posArg?.value) return posArg.value as SymbolicValueLike
  const spreadArg = args.find((arg) => arg.kind === 'spread' && arg.index === 0)
  if (spreadArg?.value) {
    const expanded = expandStaticPosSpread(spreadArg.value as SymbolicValueLike)
    if (expanded && expanded.length > posIndex) return expanded[posIndex]
  }
  return undefined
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
  if (Array.isArray(existing)) {
    existing.push(...clonedEntries)
  } else if (existing) {
    target.sources.TaintSource = [existing, ...clonedEntries]
  } else {
    target.sources.TaintSource = clonedEntries
  }
}

/**
 * Build a canonical identity key for an entrypoint using nodehash or path/location/name.
 * @param ep - Entrypoint descriptor object.
 * @returns {string} Canonical identity key, or empty string if insufficient metadata exists.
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
  if (nodeHash) {
    return `h:${nodeHash}|${type}|${attr}`
  }
  if (!normFile && !fnName) return ''
  return `p:${normFile}|${line}|${col}|${fnName}|${type}|${attr}`
}

/**
 * Check whether an equivalent entrypoint already exists in the registered entrypoint list.
 * @param entryPoints - Currently collected entrypoints.
 * @param candidate - Candidate entrypoint to test.
 * @returns {boolean} True if an equivalent entrypoint is already present.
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
 * Collect local project files whose basename shadows `lxml` or `xml`, mapped to parent directories.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map from shadowed module name to normalized directory paths.
 */
function collectLocalShadowedXmlModules(fileManager: Record<string, unknown>): Map<string, Set<string>> {
  const shadowed = new Map<string, Set<string>>()
  for (const filename of Object.keys(fileManager || {})) {
    const normalized = normalizePath(filename)
    const lastSlash = normalized.lastIndexOf('/')
    const dir = lastSlash >= 0 ? normalized.slice(0, lastSlash) : ''
    const base = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized
    if (!base.endsWith('.py')) continue
    const modName = base.slice(0, -3)
    if (XML_SHADOW_MODULES.has(modName)) {
      let dirs = shadowed.get(modName)
      if (!dirs) {
        dirs = new Set<string>()
        shadowed.set(modName, dirs)
      }
      dirs.add(dir)
    }
  }
  return shadowed
}

/**
 * Append a path-input note when a `parse()` sink receives a non-stream tainted input (likely path or URL).
 * @param desc - Base finding description.
 * @param funcName - Matched sink function name.
 * @param candidates - Extracted XML input candidate values.
 * @returns {string} Description with optional path-input caveat.
 */
function annotatePathInputIfNeeded(desc: string, funcName: string, candidates: SymbolicValueLike[]): string {
  if (funcName !== 'parse' || candidates.length === 0) return desc
  if (candidates.some((c) => isStreamWrapper(c))) return desc
  return `${desc} Note: input is not wrapped in BytesIO/StringIO and may represent a file path or URL rather than raw XML content.`
}

/**
 * Resolve a literal feature kind (`ges` or `pes`) from a static AST argument expression on `setFeature`.
 * @param argNode - First AST argument node of `setFeature`.
 * @returns {'ges' | 'pes' | null} Matched feature kind or null.
 */
function classifySaxFeatureFromAstNode(argNode: AstNodeLike | undefined): 'ges' | 'pes' | null {
  if (!argNode) return null
  if (argNode.type === 'Literal' && typeof argNode.value === 'string') {
    if (argNode.value === SAX_FEATURE_EXT_GES_URI) return 'ges'
    if (argNode.value === SAX_FEATURE_EXT_PES_URI) return 'pes'
    return null
  }
  const identName = argNode.type === 'MemberAccess' ? argNode.property?.name : argNode.name
  if (identName === 'feature_external_ges') return 'ges'
  if (identName === 'feature_external_pes') return 'pes'
  return null
}

/**
 * Standalone Python XML External Entity (XXE, CWE-611) taint checker with instance-level
 * parser tracking and accurate lxml / CPython Expat / defusedxml semantics.
 */
class PythonXxeChecker extends PythonTaintAbstractChecker {
  private readonly baseRuleConfigContent: Record<string, any>

  private localShadowedXmlModules: Map<string, Set<string>> = new Map()

  private parserRecords: Map<number, ParserRecord> = new Map()

  private nextParserId = 1

  private moduleBindings: Map<string, number | null> = new Map()

  private epBindings: Map<string, number | null> = new Map()

  private epSaxOverrides: Map<number, SaxParserState> = new Map()

  private callFrameStack: CallFrameState[] = []

  private callNodeResults: WeakMap<object, number> = new WeakMap()

  private ambiguousCallNodes: WeakSet<object> = new WeakSet()

  private lastCallBeforeNode: AstNodeLike | undefined = undefined

  private lastCallBeforeDepth = -1

  private lxmlParserStates: Map<string, LxmlParserState> = new Map()

  private saxParserStates: Map<string, SaxParserState> = new Map()

  private reportedSites: Set<string> = new Set()

  /**
   * Initialize the standalone CWE-611 checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'XML External Entity (XXE) injection on untrusted input (CWE-611).'
  }

  /**
   * Reset all per-run state and collect framework, callgraph, file, and rule-configured entrypoints.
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
    this.lxmlParserStates.clear()
    this.saxParserStates.clear()
    this.parserRecords.clear()
    this.moduleBindings.clear()
    this.epBindings.clear()
    this.epSaxOverrides.clear()
    this.callFrameStack = []
    this.callNodeResults = new WeakMap()
    this.ambiguousCallNodes = new WeakSet()
    this.lastCallBeforeNode = undefined
    this.lastCallBeforeDepth = -1
    this.nextParserId = 1
    this.localShadowedXmlModules = collectLocalShadowedXmlModules(fileManager)
    this.preseedModuleLevelSaxParsers(analyzer, fileManager)
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
  }

  /**
   * Reset per-entrypoint parser bindings and copy-on-write SAX overrides before each entrypoint runs.
   * @returns {void}
   */
  triggerAtSymbolInterpretOfEntryPointBefore(): void {
    this.epBindings.clear()
    this.epSaxOverrides.clear()
    this.callFrameStack = []
    this.callNodeResults = new WeakMap()
    this.ambiguousCallNodes = new WeakSet()
    this.lastCallBeforeNode = undefined
    this.lastCallBeforeDepth = -1
  }

  /**
   * Pre-seed module-level `xml.sax.make_parser()` declarations and top-level `setFeature()` calls
   * so handler entrypoints see accurate module singleton state even before the file entrypoint executes.
   * @param analyzer - Python analyzer instance.
   * @param fileManager - Analyzer file manager map.
   * @returns {void}
   */
  private preseedModuleLevelSaxParsers(analyzer: any, fileManager: Record<string, any>): void {
    if (!fileManager || !analyzer?.symbolTable) return
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      if (isShadowedByLocalXmlFile('xml', filePath, this.localShadowedXmlModules)) continue
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = unit?.astNode ?? unit?.ast?.node
      const body = compileUnit?.body
      if (compileUnit?.type !== 'CompileUnit' || !Array.isArray(body)) continue
      this.scanModuleBodyForSaxParsers(filePath, body)
    }
  }

  /**
   * Collect verified stdlib `xml.sax` imports from a module's top-level AST body.
   * @param body - Top-level AST statements in `CompileUnit.body`.
   * @returns {SaxImports} Verified stdlib SAX import names.
   */
  private collectModuleSaxImports(body: AstNodeLike[]): SaxImports {
    const saxAliases = new Set<string>()
    const makeParserNames = new Set<string>()
    for (const stmt of body) {
      if (stmt?.type !== 'VariableDeclaration') continue
      const localName = stmt.id?.name
      if (typeof localName !== 'string') continue
      const initNode = stmt.init as
        | {
            from?: { value?: string }
            imported?: { name?: string }
            local?: { name?: string }
            callee?: { name?: string }
          }
        | undefined
      const fromVal = initNode?.callee?.name === 'require' ? undefined : initNode?.from?.value
      const importedName = initNode?.imported?.name
      if (localName === 'xml.sax') {
        saxAliases.add('xml.sax')
      } else if (fromVal === 'xml.sax' && importedName === 'make_parser') {
        makeParserNames.add(localName)
      } else if (fromVal === 'xml' && importedName === 'sax') {
        saxAliases.add(localName)
      } else if (fromVal === undefined && importedName === 'xml.sax') {
        saxAliases.add(localName)
      }
    }
    return { saxAliases, makeParserNames }
  }

  /**
   * Handle a single top-level assignment statement while pre-seeding module SAX parsers.
   * Explicitly records `null` when reassigned to an unknown/non-parser value so stale aliases cannot revive.
   * @param fileKey - Canonical project-relative file path.
   * @param stmt - Assignment AST node.
   * @param saxImports - Verified stdlib SAX imports for the module.
   * @returns {void}
   */
  private applyModuleLevelSaxAssignment(fileKey: string, stmt: AstNodeLike, saxImports: SaxImports): void {
    const varName = stmt.left?.name
    if (!varName) return
    const key = `${fileKey}|${varName}`
    const rhs = stmt.right
    if (rhs?.type === 'CallExpression' && this.isAstSaxMakeParserCall(rhs.callee, saxImports)) {
      const rec = this.allocateParserRecord('sax', true, undefined, { ges: 'default', pes: 'default' })
      this.moduleBindings.set(key, rec.id)
      return
    }
    if (rhs?.type === 'Identifier' && rhs.name) {
      const aliasId = this.moduleBindings.get(`${fileKey}|${rhs.name}`)
      this.moduleBindings.set(key, typeof aliasId === 'number' ? aliasId : null)
      return
    }
    this.moduleBindings.set(key, null)
  }

  /**
   * Scan a single module `CompileUnit.body` for top-level SAX parser assignments and feature calls.
   * @param filePath - Module source file path.
   * @param body - Top-level AST statements.
   * @returns {void}
   */
  private scanModuleBodyForSaxParsers(filePath: string, body: AstNodeLike[]): void {
    const fileKey = toCanonicalRelativePath(filePath)
    const saxImports = this.collectModuleSaxImports(body)
    if (saxImports.saxAliases.size === 0 && saxImports.makeParserNames.size === 0) return
    for (const stmt of body) {
      if (stmt?.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier') {
        this.applyModuleLevelSaxAssignment(fileKey, stmt, saxImports)
        continue
      }
      const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
      this.applyModuleLevelSetFeature(fileKey, expr)
    }
  }

  /**
   * Apply a top-level `MOD_SAX.setFeature(...)` statement to a pre-seeded module SAX parser record.
   * @param fileKey - Canonical project-relative file path.
   * @param expr - Statement expression AST node.
   * @returns {void}
   */
  private applyModuleLevelSetFeature(fileKey: string, expr: AstNodeLike | undefined): void {
    if (expr?.type !== 'CallExpression' || expr.callee?.type !== 'MemberAccess') return
    if (expr.callee.property?.name !== 'setFeature' || expr.callee.object?.type !== 'Identifier') return
    const varName = expr.callee.object.name
    if (!varName) return
    const parserId = this.moduleBindings.get(`${fileKey}|${varName}`)
    if (typeof parserId !== 'number') return
    const rec = this.parserRecords.get(parserId)
    if (!rec || rec.kind !== 'sax' || !rec.saxState) return
    const featureKind = classifySaxFeatureFromAstNode(getAstArgExpr(expr, 0, 'name'))
    if (!featureKind) return
    const valNode = getAstArgExpr(expr, 1, 'state')
    let nextVal: SaxFeatureValue = 'dynamic'
    if (valNode?.type === 'Literal' && valNode.value === false) nextVal = 'false'
    if (valNode?.type === 'Literal' && valNode.value === true) nextVal = 'true'
    rec.saxState = { ...rec.saxState, [featureKind]: nextVal }
  }

  /**
   * Flatten a MemberAccess chain (e.g. `xml.sax`) into a dotted identifier string.
   * @param node - AST expression node.
   * @returns {string} Dotted name or empty string when non-static.
   */
  private getDottedAstName(node: AstNodeLike | undefined): string {
    if (!node) return ''
    if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
    if (node.type === 'MemberAccess' && typeof node.property?.name === 'string') {
      const prefix = this.getDottedAstName(node.object)
      return prefix ? `${prefix}.${node.property.name}` : ''
    }
    return ''
  }

  /**
   * Check whether an AST callee refers to a verified stdlib `xml.sax.make_parser` import.
   * @param callee - Callee AST node.
   * @param saxImports - Verified stdlib SAX imports for the module.
   * @returns {boolean} True when matching verified `xml.sax.make_parser`.
   */
  private isAstSaxMakeParserCall(callee: AstNodeLike | undefined, saxImports: SaxImports): boolean {
    if (!callee) return false
    if (callee.type === 'Identifier' && typeof callee.name === 'string') {
      return saxImports.makeParserNames.has(callee.name)
    }
    if (callee.type === 'MemberAccess' && callee.property?.name === 'make_parser') {
      return saxImports.saxAliases.has(this.getDottedAstName(callee.object))
    }
    return false
  }

  /**
   * Allocate a fresh monotonic parser instance record.
   * @param kind - Parser family (`lxml` or `sax`).
   * @param isModuleOwned - Whether owned by module top-level scope.
   * @param lxmlState - Initial lxml parser configuration.
   * @param saxState - Initial SAX parser feature state.
   * @returns {ParserRecord} Newly allocated parser record.
   */
  private allocateParserRecord(
    kind: 'lxml' | 'sax',
    isModuleOwned: boolean,
    lxmlState?: LxmlParserState,
    saxState?: SaxParserState
  ): ParserRecord {
    const id = this.nextParserId++
    const rec: ParserRecord = { id, kind, isModuleOwned, lxmlState, saxState }
    this.parserRecords.set(id, rec)
    return rec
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
      if (pyFcEntryPointArray) {
        funCallEntryPoints.push(...pyFcEntryPointArray)
      }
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
        if (!hasEntryPoint(this.entryPoints, ep)) {
          this.entryPoints.push(ep)
        }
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
        if (!hasEntryPoint(this.entryPoints, entryPoint)) {
          this.entryPoints.push(entryPoint)
        }
      }
    }
    if (unmatchedCount > 0) {
      logger.info(`${unmatchedCount} entrypoints unmatched`)
    }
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
        if (!hasEntryPoint(this.entryPoints, entryPoint)) {
          this.entryPoints.push(entryPoint)
        }
      }
    }
  }

  /**
   * Track parser variable assignments, aliases, and reassignments per scope so two instances
   * created by the same factory function remain isolated even when YASA reuses the same `symuuid`.
   * @param analyzer - Python analyzer instance.
   * @param scope - Current scope.
   * @param node - AssignmentExpression AST node.
   * @param state - Current symbolic state.
   * @param info - Assignment hook payload.
   * @returns {void}
   */
  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (node?.left?.type !== 'Identifier' || typeof node.left.name !== 'string') return
    const varName = node.left.name
    const sourceFile = node?.loc?.sourcefile as string | undefined
    const rhsNode = node.right as AstNodeLike | undefined
    const parserId = this.resolveParserIdFromExpr(scope, rhsNode, info?.rvalue, sourceFile)

    if (isModuleScope(scope) && sourceFile) {
      this.moduleBindings.set(`${toCanonicalRelativePath(sourceFile)}|${varName}`, parserId ?? null)
      return
    }
    const scopeKey = getScopeKey(scope)
    const epKey = `${scopeKey}|${varName}`
    const activeFnFrame = this.getActiveLocalFuncFrame()
    if (activeFnFrame) {
      const wasBound = this.epBindings.has(epKey) || activeFnFrame.paramBindings.has(varName)
      if (wasBound) activeFnFrame.reboundVars.add(varName)
      activeFnFrame.localScopes.add(scopeKey)
    }
    this.epBindings.set(epKey, parserId ?? null)
  }

  /**
   * Track rule-configured argument taint sources, push call frames for instance identity tracking,
   * record parser configurations and mutations, and evaluate CWE-611 XML parsing sinks.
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

    const depth = state?.callstack?.length ?? 0
    const isDuplicateBefore = this.lastCallBeforeNode === node && this.lastCallBeforeDepth === depth
    if (!isDuplicateBefore) {
      this.lastCallBeforeNode = node
      this.lastCallBeforeDepth = depth
      const isLocalFunc = fclos?.vtype === 'fclos' && Boolean(fclos?.ast?.node)
      const paramBindings = this.collectCalleeParamParserBindings(scope, node, fclos, callInfo)
      this.callFrameStack.push({
        node,
        depth,
        isLocalFunc,
        fnNode: isLocalFunc ? fclos.ast.node : undefined,
        paramBindings,
        localScopes: new Set<string>(),
        reboundVars: new Set<string>(),
      })
      this.recordParserConfigOrMutation(scope, node, fclos, callInfo)
    }

    this.checkXxeSink(scope, node, fclos, callInfo, state)
  }

  /**
   * Pop the active call frame and bind the call AST node strictly to the actual constructed or
   * explicitly returned parser instance (never blindly propagating the last created parser).
   * @param analyzer - Python analyzer instance.
   * @param scope - Current scope.
   * @param node - CallExpression AST node.
   * @returns {void}
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any): void {
    const frameIdx = this.findCallFrameIndex(node)
    if (frameIdx < 0) return
    const [frame] = this.callFrameStack.splice(frameIdx, 1)
    this.callFrameStack.length = frameIdx

    if (!node || typeof node !== 'object') return
    const returnResult =
      frame.constructedParserId !== undefined
        ? { id: frame.constructedParserId, ambiguous: false }
        : this.resolveReturnedParserIdFromFrame(frame, node?.loc?.sourcefile)
    if (returnResult.id !== undefined) {
      this.callNodeResults.set(node, returnResult.id)
      this.ambiguousCallNodes.delete(node)
    } else {
      this.callNodeResults.delete(node)
      if (returnResult.ambiguous) this.ambiguousCallNodes.add(node)
      else this.ambiguousCallNodes.delete(node)
    }
  }

  /**
   * Return the topmost active local Python function call frame, if any.
   * @returns {CallFrameState | undefined} Active local function frame.
   */
  private getActiveLocalFuncFrame(): CallFrameState | undefined {
    for (let i = this.callFrameStack.length - 1; i >= 0; i--) {
      if (this.callFrameStack[i].isLocalFunc) return this.callFrameStack[i]
    }
    return undefined
  }

  /**
   * Extract a child statement list from an AST node or array.
   * @param root - AST container node or statement array.
   * @returns {AstNodeLike[]} Child statement array.
   */
  private getChildStatements(root: AstNodeLike | AstNodeLike[] | undefined): AstNodeLike[] {
    if (!root) return []
    if (Array.isArray(root)) return root
    return Array.isArray(root.body) ? root.body : []
  }

  /**
   * Recurse into nested control-flow branches while collecting direct return expressions.
   * @param stmt - Statement AST node.
   * @param out - Accumulator for return expressions.
   * @returns {void}
   */
  private collectReturnExprsFromBranch(stmt: AstNodeLike, out: (AstNodeLike | undefined)[]): void {
    this.collectDirectReturnExprs(stmt.body, out)
    this.collectDirectReturnExprs(stmt.consequent, out)
    this.collectDirectReturnExprs(stmt.alternate, out)
  }

  /**
   * Collect direct `ReturnStatement` argument expressions inside a function body without descending
   * into nested `FunctionDefinition` or `ClassDefinition` bodies.
   * @param root - Function body node or statement array.
   * @param out - Accumulator for return expressions.
   * @returns {void}
   */
  private collectDirectReturnExprs(
    root: AstNodeLike | AstNodeLike[] | undefined,
    out: (AstNodeLike | undefined)[]
  ): void {
    for (const stmt of this.getChildStatements(root)) {
      if (!stmt || stmt.type === 'FunctionDefinition' || stmt.type === 'ClassDefinition') continue
      if (stmt.type === 'ReturnStatement') {
        out.push(stmt.argument)
        continue
      }
      this.collectReturnExprsFromBranch(stmt, out)
    }
  }

  /**
   * Look up a binding value across an ordered list of local scope keys, stopping on explicit `null` shadowing.
   * @param scopeKeys - Ordered local scope keys (innermost first).
   * @param varName - Variable name to resolve.
   * @returns {number | null | undefined} Bound ID, `null` when shadowed, or `undefined` when unbound.
   */
  private lookupInLocalScopeKeys(scopeKeys: string[], varName: string): number | null | undefined {
    for (const scopeKey of scopeKeys) {
      const key = `${scopeKey}|${varName}`
      if (this.epBindings.has(key)) return this.epBindings.get(key)
    }
    return undefined
  }

  /**
   * Convert a nullable binding hit (`number | null`) into an optional parser ID.
   * @param hit - Raw binding entry.
   * @returns {number | undefined} Numeric parser ID, or undefined when null/absent.
   */
  private toParserId(hit: number | null | undefined): number | undefined {
    return typeof hit === 'number' ? hit : undefined
  }

  /**
   * Resolve a single returned expression inside a completed local function frame.
   * @param expr - Returned AST expression node.
   * @param frame - Completed local function call frame.
   * @param sourceFile - Source file path containing the call.
   * @returns {number | undefined} Exact parser ID when unambiguously identified.
   */
  private resolveFrameReturnExpr(
    expr: AstNodeLike | undefined,
    frame: CallFrameState,
    sourceFile: string | undefined
  ): number | undefined {
    if (!expr) return undefined
    if (expr.type === 'CallExpression') return this.callNodeResults.get(expr)
    if (expr.type !== 'Identifier' || typeof expr.name !== 'string') return undefined
    const varName = expr.name
    const localHit = this.lookupInLocalScopeKeys([...frame.localScopes].reverse(), varName)
    if (localHit !== undefined) return this.toParserId(localHit)
    if (frame.paramBindings.has(varName)) return this.toParserId(frame.paramBindings.get(varName))
    if (!sourceFile) return undefined
    return this.toParserId(this.moduleBindings.get(`${toCanonicalRelativePath(sourceFile)}|${varName}`))
  }

  /**
   * Determine the exact parser instance ID returned by a completed local function call frame.
   * Marks the return as `ambiguous: true` when multiple return paths disagree or when a returned
   * variable was rebound inside the frame, preventing stale AST/nodehash fallbacks from guessing.
   * @param frame - Completed call frame.
   * @param sourceFile - Source file path containing the call.
   * @returns {{ id: number | undefined; ambiguous: boolean }} Return resolution result.
   */
  private resolveReturnedParserIdFromFrame(
    frame: CallFrameState,
    sourceFile: string | undefined
  ): { id: number | undefined; ambiguous: boolean } {
    if (!frame.isLocalFunc || !frame.fnNode?.body) return { id: undefined, ambiguous: false }
    const returnExprs: (AstNodeLike | undefined)[] = []
    this.collectDirectReturnExprs(frame.fnNode.body, returnExprs)
    if (returnExprs.length === 0) return { id: undefined, ambiguous: false }

    let agreed: number | undefined
    for (const expr of returnExprs) {
      if (
        expr?.type === 'Identifier' &&
        typeof expr.name === 'string' &&
        returnExprs.length > 1 &&
        frame.reboundVars.has(expr.name)
      ) {
        return { id: undefined, ambiguous: true }
      }
      const id = this.resolveFrameReturnExpr(expr, frame, sourceFile)
      if (id === undefined) return { id: undefined, ambiguous: returnExprs.length > 1 }
      if (agreed === undefined) agreed = id
      else if (agreed !== id) return { id: undefined, ambiguous: true }
    }
    return { id: agreed, ambiguous: false }
  }

  /**
   * Locate the matching call frame index for a `CallExpression` node from the top of stack.
   * @param node - CallExpression AST node.
   * @returns {number} Frame index or -1 when not tracked.
   */
  private findCallFrameIndex(node: AstNodeLike | undefined): number {
    for (let i = this.callFrameStack.length - 1; i >= 0; i--) {
      if (this.callFrameStack[i].node === node) return i
    }
    return -1
  }

  /**
   * Capture parser instance IDs passed into a local Python function call so parameter references
   * inside the callee resolve to the exact caller parser record.
   * @param scope - Caller scope.
   * @param callNode - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call arguments.
   * @returns {Map<string, number | null>} Map from callee parameter name to parser instance ID (or null).
   */
  private collectCalleeParamParserBindings(
    scope: any,
    callNode: AstNodeLike | undefined,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined
  ): Map<string, number | null> {
    const bindings = new Map<string, number | null>()
    const params = fclos?.ast?.node?.parameters
    if (fclos?.vtype !== 'fclos' || !Array.isArray(params)) return bindings
    const args = callInfo?.callArgs?.args ?? []
    const kwargs = resolveKwargs(args)
    const sourceFile = callNode?.loc?.sourcefile

    for (let i = 0; i < params.length; i++) {
      const paramName = params[i]?.id?.name
      if (typeof paramName !== 'string') continue
      const argExpr = getAstArgExpr(callNode, i, paramName)
      const argVal = getArgByPosOrName(args, kwargs, i, paramName)
      const parserId = this.resolveParserIdFromExpr(scope, argExpr, argVal, sourceFile)
      bindings.set(paramName, parserId ?? null)
    }
    return bindings
  }

  /**
   * Resolve a tracked parser instance ID from an AST expression or symbolic value.
   * Prefers runtime scope/frame bindings over AST nodehash fallback.
   * @param scope - Active scope.
   * @param exprNode - AST expression node (e.g. Identifier or CallExpression).
   * @param symVal - Symbolic value of the expression.
   * @param sourceFile - Source file path containing the expression.
   * @returns {number | undefined} Tracked parser instance ID, if known.
   */
  private resolveParserIdFromExpr(
    scope: any,
    exprNode: AstNodeLike | undefined,
    symVal: SymbolicValueLike | undefined,
    sourceFile: string | undefined
  ): number | undefined {
    if (exprNode && typeof exprNode === 'object') {
      const fromCall = this.callNodeResults.get(exprNode)
      if (fromCall !== undefined) return fromCall
      if (exprNode.type === 'Identifier' && typeof exprNode.name === 'string') {
        return this.lookupBindingByName(scope, exprNode.name, sourceFile)
      }
      return undefined
    }
    if (symVal?.sid) {
      return this.lookupBindingByName(scope, symVal.sid, sourceFile)
    }
    return undefined
  }

  /**
   * Look up a parser instance ID by variable name using strict Python lexical scoping:
   * enclosing local scopes (respecting explicit `null` shadowing), then the single active local
   * function frame's parameters (never crossing caller frames), then module scope.
   * @param scope - Active scope.
   * @param varName - Variable or parameter name.
   * @param sourceFile - Source file path containing the reference.
   * @returns {number | undefined} Tracked parser instance ID, if bound.
   */
  private lookupBindingByName(scope: any, varName: string, sourceFile: string | undefined): number | undefined {
    for (let cur = scope; cur; cur = cur.parent) {
      const key = `${getScopeKey(cur)}|${varName}`
      if (this.epBindings.has(key)) {
        const hit = this.epBindings.get(key)
        return typeof hit === 'number' ? hit : undefined
      }
    }
    const activeFrame = this.getActiveLocalFuncFrame()
    if (activeFrame?.paramBindings.has(varName)) {
      const paramHit = activeFrame.paramBindings.get(varName)
      return typeof paramHit === 'number' ? paramHit : undefined
    }
    if (sourceFile) {
      const modHit = this.moduleBindings.get(`${toCanonicalRelativePath(sourceFile)}|${varName}`)
      return typeof modHit === 'number' ? modHit : undefined
    }
    return undefined
  }

  /**
   * Compute a scope key for fallback mutable SAX parser state based on the active entrypoint.
   * @returns {string} Canonical entrypoint key or `<module>`.
   */
  private getCurrentEntryPointKey(): string {
    const ep = getCurrentEntryPoint?.()
    return (ep && getEntryPointKey(ep)) || '<module>'
  }

  /**
   * Record `lxml.etree.XMLParser(...)`, `xml.sax.make_parser()`, and `setFeature(...)` events.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Evaluated callee symbolic value.
   * @param callInfo - Structured call arguments and receiver metadata.
   * @returns {void}
   */
  private recordParserConfigOrMutation(
    scope: any,
    node: any,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined
  ): void {
    if (!fclos || typeof fclos.qid !== 'string') return
    const sourceFile = node?.loc?.sourcefile as string | undefined
    const cleanQid = stripCopyCloneTags(fclos.qid)
    if (isDefusedXmlQid(cleanQid)) return
    const args = callInfo?.callArgs?.args ?? []
    const topFrame = this.callFrameStack[this.callFrameStack.length - 1]

    const lxmlCtorMatch = !isLocalProjectSymbol(fclos) ? LXML_PARSER_CTOR_REGEX.exec(cleanQid) : null
    if (lxmlCtorMatch && !isShadowedByLocalXmlFile('lxml', sourceFile, this.localShadowedXmlModules)) {
      const config = classifyLxmlOptions(resolveKwargs(args), lxmlCtorMatch[1])
      const rec = this.allocateParserRecord('lxml', isModuleScope(scope), config)
      if (topFrame) topFrame.constructedParserId = rec.id
      if (node?._meta?.nodehash) this.lxmlParserStates.set(node._meta.nodehash, config)
      return
    }

    if (
      !isLocalProjectSymbol(fclos) &&
      !isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules) &&
      matchesXmlSaxSymbol(cleanQid, 'xml.sax.make_parser', sourceFile)
    ) {
      const rec = this.allocateParserRecord('sax', isModuleScope(scope), undefined, {
        ges: 'default',
        pes: 'default',
      })
      if (topFrame) topFrame.constructedParserId = rec.id
      return
    }

    this.recordSaxSetFeature(scope, node, fclos, callInfo, args, sourceFile)
  }

  /**
   * Apply a resolved `setFeature` update to a tracked SAX parser record (with copy-on-write for module singletons).
   * @param scope - Active scope.
   * @param parserId - Tracked parser instance ID.
   * @param featureKind - Updated feature (`ges` or `pes`).
   * @param valueState - Next feature state.
   * @returns {boolean} True when applied to a tracked SAX record.
   */
  private applyTrackedSaxFeatureUpdate(
    scope: any,
    parserId: number | undefined,
    featureKind: 'ges' | 'pes',
    valueState: SaxFeatureValue
  ): boolean {
    if (parserId === undefined) return false
    const rec = this.parserRecords.get(parserId)
    if (!rec || rec.kind !== 'sax' || !rec.saxState) return false
    const baseState = this.epSaxOverrides.get(parserId) ?? rec.saxState
    const updated: SaxParserState = { ...baseState, [featureKind]: valueState }
    if (rec.isModuleOwned && !isModuleScope(scope)) {
      this.epSaxOverrides.set(parserId, updated)
    } else {
      rec.saxState = updated
    }
    return true
  }

  /**
   * Check whether an expression/value refers to either a stdlib `xml.sax.make_parser()` instance
   * or a pre-seeded/tracked SAX `ParserRecord` (handles module-level `<undefinedValue>` before
   * the file entrypoint executes).
   * @param scope - Active scope.
   * @param exprNode - AST expression node for the parser.
   * @param val - Symbolic value of the parser.
   * @param sourceFile - Source file path containing the call.
   * @returns {boolean} True when the target is a recognized SAX parser instance.
   */
  private isTrackedSaxParser(
    scope: any,
    exprNode: AstNodeLike | undefined,
    val: SymbolicValueLike | undefined,
    sourceFile: string | undefined
  ): boolean {
    if (this.isSaxMakeParserInstance(val, sourceFile)) return true
    const parserId = this.resolveParserIdFromExpr(scope, exprNode, val, sourceFile)
    if (parserId === undefined) return false
    return this.parserRecords.get(parserId)?.kind === 'sax'
  }

  /**
   * Update tracked feature state when `parser.setFeature(...)` is invoked on a SAX parser instance.
   * Uses copy-on-write overrides when a module-owned SAX parser is mutated inside a handler entrypoint.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Evaluated callee symbolic value for `setFeature`.
   * @param callInfo - Structured call arguments and receiver metadata.
   * @param args - Structured call arguments.
   * @param sourceFile - Source file path containing the call.
   * @returns {void}
   */
  private recordSaxSetFeature(
    scope: any,
    node: AstNodeLike | undefined,
    fclos: SymbolicValueLike,
    callInfo: CallInfoLike | undefined,
    args: CallArgLike[],
    sourceFile: string | undefined
  ): void {
    if (fclos.sid !== 'setFeature' || isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules)) return
    const receiver = fclos._this || callInfo?.callArgs?.receiver || fclos.getThisObj?.()
    const recvExpr = node?.callee?.type === 'MemberAccess' ? node.callee.object : undefined
    if (!this.isTrackedSaxParser(scope, recvExpr, receiver, sourceFile)) return

    const kwargs = resolveKwargs(args)
    const featureKind = classifySaxFeatureArg(getArgByPosOrName(args, kwargs, 0, 'name'), sourceFile)
    if (!featureKind) return
    const valueState = classifySaxFeatureValue(getArgByPosOrName(args, kwargs, 1, 'state'))

    const parserId = this.resolveParserIdFromExpr(scope, recvExpr, receiver, sourceFile)
    if (this.applyTrackedSaxFeatureUpdate(scope, parserId, featureKind, valueState)) return

    const parserHash = getNodeHash(receiver)
    if (!parserHash) return
    const stateKey = `${this.getCurrentEntryPointKey()}|${parserHash}`
    const current: SaxParserState = { ...(this.getFallbackSaxState(parserHash) ?? { ges: 'default', pes: 'default' }) }
    current[featureKind] = valueState
    this.saxParserStates.set(stateKey, current)
  }

  /**
   * Check whether a symbolic value is an instance created by stdlib `xml.sax.make_parser()`.
   * @param val - Symbolic value to inspect.
   * @param sourceFile - Source file path containing the call.
   * @returns {boolean} True when the value originates from `xml.sax.make_parser()`.
   */
  private isSaxMakeParserInstance(val: SymbolicValueLike | undefined, sourceFile: string | undefined): boolean {
    if (!val || val.vtype === 'fclos' || typeof val.qid !== 'string') return false
    const cleanQid = stripCopyCloneTags(val.qid)
    if (!cleanQid.endsWith(')')) return false
    const parenIdx = cleanQid.indexOf('(')
    const ctorQid = parenIdx >= 0 ? cleanQid.slice(0, parenIdx) : cleanQid
    return matchesXmlSaxSymbol(ctorQid, 'xml.sax.make_parser', sourceFile)
  }

  /**
   * Look up fallback SAX parser feature state by AST node hash.
   * @param parserHash - AST node hash of the `make_parser()` CallExpression.
   * @returns {SaxParserState | undefined} Tracked feature state, if previously mutated.
   */
  private getFallbackSaxState(parserHash: string): SaxParserState | undefined {
    if (!parserHash) return undefined
    const epState = this.saxParserStates.get(`${this.getCurrentEntryPointKey()}|${parserHash}`)
    if (epState) return epState
    return this.saxParserStates.get(`<module>|${parserHash}`)
  }

  /**
   * Resolve the effective `SaxParserState` for a parser expression/value.
   * @param scope - Active scope.
   * @param exprNode - AST expression node for the parser argument or receiver.
   * @param parserVal - Symbolic value of the parser.
   * @param sourceFile - Source file path.
   * @returns {SaxParserState} Effective SAX feature state.
   */
  private lookupSaxParserState(
    scope: any,
    exprNode: AstNodeLike | undefined,
    parserVal: SymbolicValueLike | undefined,
    sourceFile: string | undefined
  ): SaxParserState {
    const parserId = this.resolveParserIdFromExpr(scope, exprNode, parserVal, sourceFile)
    if (parserId !== undefined) {
      const rec = this.parserRecords.get(parserId)
      if (rec?.kind === 'sax' && rec.saxState) {
        return this.epSaxOverrides.get(parserId) ?? rec.saxState
      }
    }
    return this.getFallbackSaxState(getNodeHash(parserVal)) ?? { ges: 'default', pes: 'default' }
  }

  /**
   * Resolve the effective `LxmlParserState` for a parser expression/value.
   * Prefers tracked runtime instance binding over AST hash fallback and static AST reconstruction.
   * @param scope - Active scope.
   * @param exprNode - AST expression node for the parser argument.
   * @param parserVal - Symbolic value of the `parser` argument.
   * @param sourceFile - Source file path.
   * @returns {LxmlParserState | null} Resolved parser state, or null when unrecognized.
   */
  private lookupLxmlParserState(
    scope: any,
    exprNode: AstNodeLike | undefined,
    parserVal: SymbolicValueLike | undefined,
    sourceFile: string | undefined
  ): LxmlParserState | null {
    if (exprNode && typeof exprNode === 'object' && this.ambiguousCallNodes.has(exprNode)) {
      return null
    }
    const parserId = this.resolveParserIdFromExpr(scope, exprNode, parserVal, sourceFile)
    if (parserId !== undefined) {
      const rec = this.parserRecords.get(parserId)
      if (rec?.kind === 'lxml' && rec.lxmlState) return rec.lxmlState
    }
    const fromAst = resolveLxmlParserStateFromAst(parserVal)
    if (fromAst) return fromAst
    const parserHash = getNodeHash(parserVal)
    return parserHash ? (this.lxmlParserStates.get(parserHash) ?? null) : null
  }

  /**
   * Evaluate a call site against supported CWE-611 XML parsing APIs.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Evaluated callee symbolic value.
   * @param callInfo - Structured call arguments and receiver metadata.
   * @param state - Current symbolic state.
   * @returns {void}
   */
  private checkXxeSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    if (!fclos || typeof fclos.qid !== 'string') return
    const sourceFile = node?.loc?.sourcefile as string | undefined
    const cleanQid = stripCopyCloneTags(fclos.qid)
    const args = callInfo?.callArgs?.args ?? []
    const kwargs = resolveKwargs(args)

    if (this.tryCheckDefusedXmlCustomParser(scope, node, fclos, cleanQid, args, kwargs, sourceFile, state)) return
    if (isDefusedXmlQid(cleanQid)) return
    if (this.tryCheckLxmlSink(scope, node, fclos, cleanQid, args, kwargs, sourceFile, state)) return
    if (this.tryCheckSaxSink(scope, node, fclos, callInfo, cleanQid, args, kwargs, sourceFile, state)) return
    if (this.tryCheckPulldomSink(scope, node, fclos, cleanQid, args, kwargs, sourceFile, state)) return
    if (this.tryCheckElementTreeSink(scope, node, fclos, cleanQid, args, kwargs, sourceFile, state)) return
    this.tryCheckMinidomSink(scope, node, fclos, cleanQid, args, kwargs, sourceFile, state)
  }

  /**
   * Evaluate `defusedxml.lxml.{fromstring,parse,XML}` when an explicit custom parser is supplied.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param funcName - Matched `defusedxml.lxml` function name.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkDefusedLxmlCall(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    funcName: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): void {
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) return
    const tracked = this.lookupLxmlParserState(scope, getAstArgExpr(node, 1, 'parser'), parserVal, sourceFile)
    if (!tracked || tracked.status === 'safe') return
    const candidates = extractInputArgValues(args, kwargs, ['text', 'source'])
    const desc = annotatePathInputIfNeeded(
      `${tracked.reason} Note: defusedxml.lxml invokes the underlying lxml parser before check_docinfo().`,
      funcName,
      candidates
    )
    this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.defusedxml.lxml.${funcName}`, desc, state)
  }

  /**
   * Evaluate `defusedxml.{pulldom,minidom}` when an explicit unsafe SAX parser is supplied.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param modName - `pulldom` or `minidom`.
   * @param funcName - `parse` or `parseString`.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkDefusedSaxBackedCall(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    modName: string,
    funcName: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): void {
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    const parserExpr = getAstArgExpr(node, 1, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) return
    if (!this.isTrackedSaxParser(scope, parserExpr, parserVal, sourceFile)) return
    const saxState = this.lookupSaxParserState(scope, parserExpr, parserVal, sourceFile)
    if (saxState.ges !== 'true') return
    const candidates = extractInputArgValues(args, kwargs, ['stream_or_string', 'string', 'file'])
    const desc = getSaxParserUnsafeDescription(`defusedxml.${modName}.${funcName}()`, saxState)
    if (!desc) return
    this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.defusedxml.${modName}.${funcName}`, desc, state)
  }

  /**
   * Evaluate `defusedxml.ElementTree.parse` when an explicit compatible unsafe parser is supplied.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param funcName - Matched `defusedxml.ElementTree` function name.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {void}
   */
  private checkDefusedEtCall(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    funcName: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): void {
    if (funcName !== 'parse') return
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) return
    const baseDesc = this.evaluateElementTreeParserDesc(
      scope,
      funcName,
      getAstArgExpr(node, 1, 'parser'),
      parserVal,
      sourceFile
    )
    if (!baseDesc) return
    const candidates = extractInputArgValues(args, kwargs, ['source'])
    const desc = annotatePathInputIfNeeded(baseDesc, funcName, candidates)
    this.reportTaintedCandidates(node, fclos, candidates, 'python.xxe.defusedxml.ElementTree.parse', desc, state)
  }

  /**
   * Flag `defusedxml` calls only when an explicitly unsafe custom parser bypasses default hardening.
   * Covers `defusedxml.lxml.{fromstring,parse,XML}`, `defusedxml.{pulldom,minidom}.{parse,parseString}`,
   * and `defusedxml.ElementTree.parse`.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True when handled as a `defusedxml` call.
   */
  private tryCheckDefusedXmlCustomParser(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    const lxmlMatch = DEFUSEDXML_LXML_SINK_REGEX.exec(cleanQid)
    if (lxmlMatch) {
      this.checkDefusedLxmlCall(scope, node, fclos, lxmlMatch[1], args, kwargs, sourceFile, state)
      return true
    }
    const saxMatch = DEFUSEDXML_SAX_BACKED_REGEX.exec(cleanQid)
    if (saxMatch) {
      this.checkDefusedSaxBackedCall(scope, node, fclos, saxMatch[1], saxMatch[2], args, kwargs, sourceFile, state)
      return true
    }
    const etMatch = DEFUSEDXML_ET_REGEX.exec(cleanQid)
    if (etMatch) {
      this.checkDefusedEtCall(scope, node, fclos, etMatch[1], args, kwargs, sourceFile, state)
      return true
    }
    return false
  }

  /**
   * Evaluate `lxml.etree` parsing sinks (`fromstring`, `parse`, `XML`, `iterparse`).
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if the call matched an `lxml.etree` sink.
   */
  private tryCheckLxmlSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isLocalProjectSymbol(fclos) || isShadowedByLocalXmlFile('lxml', sourceFile, this.localShadowedXmlModules)) {
      return false
    }
    const match = LXML_SINK_REGEX.exec(cleanQid)
    if (!match) return false
    const funcName = match[1]
    const sinkRule = `python.xxe.lxml.etree.${funcName}`
    const candidates = extractInputArgValues(args, kwargs, ['text', 'source'])

    const rawDesc =
      funcName === 'iterparse'
        ? this.evaluateLxmlIterparseDesc(kwargs)
        : this.evaluateLxmlParseDesc(scope, node, funcName, args, kwargs, sourceFile)
    if (!rawDesc) return true
    const desc = annotatePathInputIfNeeded(rawDesc, funcName, candidates)
    this.reportTaintedCandidates(node, fclos, candidates, sinkRule, desc, state)
    return true
  }

  /**
   * Evaluate safety of `lxml.etree.iterparse` directly from its keyword options.
   * @param kwargs - Resolved keyword arguments.
   * @returns {string | null} Finding description when unsafe, or null when explicitly safe.
   */
  private evaluateLxmlIterparseDesc(kwargs: ResolvedKwargs): string | null {
    const config = classifyLxmlOptions(kwargs, 'iterparse')
    return config.status === 'safe' ? null : config.reason
  }

  /**
   * Evaluate safety of `lxml.etree.fromstring` / `parse` / `XML` using any passed `parser` object.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param funcName - Matched `lxml.etree` function name.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @returns {string | null} Finding description when unsafe, or null when safe parser is verified.
   */
  private evaluateLxmlParseDesc(
    scope: any,
    node: AstNodeLike | undefined,
    funcName: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined
  ): string | null {
    if (kwargs.hasUnknownKwSpread || kwargs.ambiguous) {
      return `[dynamic-config] lxml.etree.${funcName}() with dynamic or ambiguous arguments cannot guarantee a safe XMLParser (CWE-611).`
    }
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) {
      return `[version-dependent] lxml.etree.${funcName}() without a safe XMLParser(resolve_entities=False) defaults to resolve_entities=True on lxml < 5.0 and internal on lxml >= 5.0 (prefer resolve_entities=False or defusedxml) (CWE-611).`
    }
    if (parserVal.vtype === 'primitive') return null
    const parserExpr = getAstArgExpr(node, 1, 'parser')
    const tracked = this.lookupLxmlParserState(scope, parserExpr, parserVal, sourceFile)
    if (tracked) {
      return tracked.status === 'safe' ? null : tracked.reason
    }
    if (typeof parserVal.qid === 'string' && isDefusedXmlQid(stripCopyCloneTags(parserVal.qid))) {
      return null
    }
    return `[dynamic-config] lxml.etree.${funcName}() with an unrecognized or dynamic parser cannot guarantee resolve_entities=False (CWE-611).`
  }

  /**
   * Evaluate module-level `xml.sax.parse` and `xml.sax.parseString` sinks.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if matched as a module-level SAX sink.
   */
  private tryCheckSaxModuleSink(
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isLocalProjectSymbol(fclos)) return false
    for (const funcName of ['parse', 'parseString']) {
      if (!matchesXmlSaxSymbol(cleanQid, `xml.sax.${funcName}`, sourceFile)) continue
      const candidates = extractInputArgValues(args, kwargs, ['source', 'string', 'filename_or_stream'])
      const baseDesc = `[version-dependent] xml.sax.${funcName}() creates a default parser without disabling feature_external_ges (vulnerable on Python < 3.7.1; Python >= 3.7.1 defaults feature_external_ges to False; prefer make_parser() + setFeature(feature_external_ges, False) or defusedxml.sax) (CWE-611).`
      const desc = annotatePathInputIfNeeded(baseDesc, funcName, candidates)
      this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.xml.sax.${funcName}`, desc, state)
      return true
    }
    return false
  }

  /**
   * Evaluate `xml.sax.parse`, `xml.sax.parseString`, and `xml.sax.make_parser().parse`.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param callInfo - Structured call metadata.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if the call matched an `xml.sax` sink.
   */
  private tryCheckSaxSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    callInfo: CallInfoLike | undefined,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules)) return false
    if (this.tryCheckSaxModuleSink(node, fclos, cleanQid, args, kwargs, sourceFile, state)) return true
    if (fclos.sid !== 'parse' || fclos.vtype === 'fclos' || fclos.ast?.node?.type === 'FunctionDefinition') return false

    const receiver = fclos._this || callInfo?.callArgs?.receiver || fclos.getThisObj?.()
    const recvExpr = node?.callee?.type === 'MemberAccess' ? node.callee.object : undefined
    if (!this.isTrackedSaxParser(scope, recvExpr, receiver, sourceFile)) return false
    const parserState = this.lookupSaxParserState(scope, recvExpr, receiver, sourceFile)
    const baseDesc = getSaxParserUnsafeDescription('xml.sax.make_parser().parse()', parserState)
    if (!baseDesc) return true
    const candidates = extractInputArgValues(args, kwargs, ['source'])
    const desc = annotatePathInputIfNeeded(baseDesc, 'parse', candidates)
    this.reportTaintedCandidates(node, fclos, candidates, 'python.xxe.xml.sax.XMLReader.parse', desc, state)
    return true
  }

  /**
   * Evaluate `xml.dom.pulldom.parse` and `xml.dom.pulldom.parseString`.
   * Accepts only SAX parsers (`xml.sax.make_parser()`), matching CPython `xml/dom/pulldom.py`.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if the call matched a `pulldom` sink.
   */
  private tryCheckPulldomSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isLocalProjectSymbol(fclos) || isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules)) {
      return false
    }
    const match = PULLDOM_SINK_REGEX.exec(cleanQid)
    if (!match) return false
    const funcName = match[1]
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    const parserExpr = getAstArgExpr(node, 1, 'parser')
    const baseDesc = this.evaluateSaxBackedParserDesc(
      scope,
      `xml.dom.pulldom.${funcName}()`,
      parserExpr,
      parserVal,
      sourceFile,
      true
    )
    if (!baseDesc) return true
    const candidates = extractInputArgValues(args, kwargs, ['stream_or_string', 'string'])
    const desc = annotatePathInputIfNeeded(baseDesc, funcName, candidates)
    this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.xml.dom.pulldom.${funcName}`, desc, state)
    return true
  }

  /**
   * Resolve a finding description for an explicit parser supplied to `xml.etree.ElementTree`.
   * `ElementTree.fromstring`/`parse`/`XML` accept feed/close parsers (such as `lxml.etree.XMLParser`),
   * whereas `ElementTree.iterparse` additionally requires `read_events()` which `lxml.etree.XMLParser` lacks.
   * @param scope - Active scope.
   * @param funcName - Matched ElementTree function name.
   * @param parserExpr - AST expression node for the parser argument.
   * @param parserVal - Explicit parser argument symbolic value.
   * @param sourceFile - Source file path containing the call.
   * @returns {string | null} Finding description when unsafe, or null otherwise.
   */
  private evaluateElementTreeParserDesc(
    scope: any,
    funcName: string,
    parserExpr: AstNodeLike | undefined,
    parserVal: SymbolicValueLike,
    sourceFile: string | undefined
  ): string | null {
    if (funcName === 'iterparse') return null
    const lxmlState = this.lookupLxmlParserState(scope, parserExpr, parserVal, sourceFile)
    if (!lxmlState || lxmlState.status === 'safe') return null
    return lxmlState.reason
  }

  /**
   * Evaluate `xml.etree.ElementTree` sinks only when an explicitly unsafe feed/close parser is supplied.
   * Default stdlib `ElementTree` uses Expat, which does not resolve external general entities on Python >= 3.7.1.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if the call matched an `ElementTree` sink.
   */
  private tryCheckElementTreeSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isLocalProjectSymbol(fclos) || isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules)) {
      return false
    }
    const match = ET_SINK_REGEX.exec(cleanQid)
    if (!match) return false
    const funcName = match[1]
    const parserPos = funcName === 'iterparse' ? 2 : 1
    const parserVal = getArgByPosOrName(args, kwargs, parserPos, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) return true
    const parserExpr = getAstArgExpr(node, parserPos, 'parser')
    const baseDesc = this.evaluateElementTreeParserDesc(scope, funcName, parserExpr, parserVal, sourceFile)
    if (!baseDesc) return true
    const candidates = extractInputArgValues(args, kwargs, ['source', 'text'])
    const desc = annotatePathInputIfNeeded(baseDesc, funcName, candidates)
    this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.xml.etree.ElementTree.${funcName}`, desc, state)
    return true
  }

  /**
   * Evaluate `xml.dom.minidom` sinks only when an explicit unsafe SAX parser is supplied.
   * Default `minidom` uses Expat, which does not resolve external general entities on Python >= 3.7.1.
   * @param scope - Active scope.
   * @param node - CallExpression AST node.
   * @param fclos - Callee symbolic value.
   * @param cleanQid - Cleaned callee qid.
   * @param args - Structured call arguments.
   * @param kwargs - Resolved keyword arguments.
   * @param sourceFile - Source file path.
   * @param state - Symbolic state.
   * @returns {boolean} True if the call matched a `minidom` sink.
   */
  private tryCheckMinidomSink(
    scope: any,
    node: any,
    fclos: SymbolicValueLike,
    cleanQid: string,
    args: CallArgLike[],
    kwargs: ResolvedKwargs,
    sourceFile: string | undefined,
    state: any
  ): boolean {
    if (isLocalProjectSymbol(fclos) || isShadowedByLocalXmlFile('xml', sourceFile, this.localShadowedXmlModules)) {
      return false
    }
    const match = MINIDOM_SINK_REGEX.exec(cleanQid)
    if (!match) return false
    const funcName = match[1]
    const parserVal = getArgByPosOrName(args, kwargs, 1, 'parser')
    if (!parserVal || isPythonNoneLiteral(parserVal)) return true
    const parserExpr = getAstArgExpr(node, 1, 'parser')
    const baseDesc = this.evaluateSaxBackedParserDesc(
      scope,
      `xml.dom.minidom.${funcName}()`,
      parserExpr,
      parserVal,
      sourceFile,
      false
    )
    if (!baseDesc) return true
    const candidates = extractInputArgValues(args, kwargs, ['file', 'string'])
    const desc = annotatePathInputIfNeeded(baseDesc, funcName, candidates)
    this.reportTaintedCandidates(node, fclos, candidates, `python.xxe.xml.dom.minidom.${funcName}`, desc, state)
    return true
  }

  /**
   * Evaluate a SAX `parser` argument passed to a SAX-backed API (`pulldom` or `minidom`).
   * Does not treat `lxml.etree.XMLParser` as compatible with SAX-backed APIs.
   * @param scope - Active scope.
   * @param apiName - Sink API name for descriptions.
   * @param parserExpr - AST expression node for the parser argument.
   * @param parserVal - Symbolic value of the `parser` argument.
   * @param sourceFile - Source file path containing the call.
   * @param flagWhenMissing - Whether omitting `parser` should produce a version-aware finding.
   * @returns {string | null} Finding description when unsafe, or null when safe / exempted.
   */
  private evaluateSaxBackedParserDesc(
    scope: any,
    apiName: string,
    parserExpr: AstNodeLike | undefined,
    parserVal: SymbolicValueLike | undefined,
    sourceFile: string | undefined,
    flagWhenMissing: boolean
  ): string | null {
    if (!parserVal || isPythonNoneLiteral(parserVal)) {
      return flagWhenMissing
        ? `[version-dependent] ${apiName} delegates to xml.sax without disabling feature_external_ges (vulnerable on Python < 3.7.1; Python >= 3.7.1 defaults feature_external_ges to False; prefer defusedxml.pulldom or setFeature(feature_external_ges, False)) (CWE-611).`
        : null
    }
    if (this.isTrackedSaxParser(scope, parserExpr, parserVal, sourceFile)) {
      const saxState = this.lookupSaxParserState(scope, parserExpr, parserVal, sourceFile)
      return getSaxParserUnsafeDescription(apiName, saxState)
    }
    if (typeof parserVal.qid === 'string' && isDefusedXmlQid(stripCopyCloneTags(parserVal.qid))) {
      return null
    }
    return flagWhenMissing
      ? `[dynamic-config] ${apiName} uses an unrecognized or dynamic SAX parser that cannot guarantee feature_external_ges is disabled (CWE-611).`
      : null
  }

  /**
   * Emit CWE-611 findings for any tainted candidate XML inputs using YASA's standard taint pipeline.
   * @param node - Sink CallExpression AST node.
   * @param fclos - Callee closure symbolic value.
   * @param candidates - Symbolic values to check for taint.
   * @param sinkRule - Canonical rule identifier for the matched sink.
   * @param description - Human-readable finding description.
   * @param state - Current symbolic state containing callstack and callsites.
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
    if (candidates.length === 0) return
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

    const ruleName = `${sinkRule}\nSINK Attribute: ${CWE_611}`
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
      finding.cwe = CWE_611
      const siteKey = buildReportedSiteKey(finding, node, sinkRule)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = PythonXxeChecker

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

const CHECKER_ID = 'python_unsafe_deserialization'
const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'
const CWE_502 = 'CWE-502'

const COPY_CLONE_TAG_REGEX = /<(?:copied|cloned)_[^>]*>/g
const DIRECT_SINK_REGEX =
  /^<global>\.(?:syslib_from\.)?(pickle|_pickle|cPickle|dill|marshal|shelve|jsonpickle|yaml|torch)\.([A-Za-z_][A-Za-z0-9_]*)$/
const UNPICKLER_RECV_REGEX = /^<global>\.(?:syslib_from\.)?(pickle|_pickle|cPickle)\.Unpickler\(/
const SAFE_YAML_LOADER_REGEX = /^<global>\.(?:syslib_from\.)?yaml\.(SafeLoader|BaseLoader|CSafeLoader|CBaseLoader)$/
const UNCONDITIONAL_UNSAFE_YAML_LOADER_REGEX =
  /^<global>\.(?:syslib_from\.)?yaml\.(Loader|UnsafeLoader|CLoader|CUnsafeLoader)$/
const FULL_YAML_LOADER_REGEX = /^<global>\.(?:syslib_from\.)?yaml\.(FullLoader|CFullLoader)$/
const PICKLE_FAMILY_MODULES = new Set(['pickle', '_pickle', 'cPickle'])

interface SymbolicValueLike {
  qid?: string
  sid?: string
  vtype?: string
  value?: unknown
  literalType?: string | null
  node_module?: boolean
  ast?: { node?: unknown }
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

interface DeserializationSinkSpec {
  moduleName: string
  funcName: string
  dataArgNames: string[]
  isYamlLoaderCheck?: boolean
  isTorchWeightsCheck?: boolean
  description: string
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

const DIRECT_SINKS: ReadonlyArray<DeserializationSinkSpec> = [
  {
    moduleName: 'pickle',
    funcName: 'loads',
    dataArgNames: ['data'],
    description: 'Unsafe pickle.loads() deserialization of untrusted data can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'pickle',
    funcName: 'load',
    dataArgNames: ['file'],
    description: 'Unsafe pickle.load() deserialization of untrusted stream can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: '_pickle',
    funcName: 'loads',
    dataArgNames: ['data'],
    description: 'Unsafe _pickle.loads() deserialization of untrusted data can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: '_pickle',
    funcName: 'load',
    dataArgNames: ['file'],
    description: 'Unsafe _pickle.load() deserialization of untrusted stream can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'cPickle',
    funcName: 'loads',
    dataArgNames: ['data'],
    description: 'Unsafe cPickle.loads() deserialization of untrusted data can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'cPickle',
    funcName: 'load',
    dataArgNames: ['file'],
    description: 'Unsafe cPickle.load() deserialization of untrusted stream can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'dill',
    funcName: 'loads',
    dataArgNames: ['str', 'data'],
    description: 'Unsafe dill.loads() deserialization of untrusted data can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'dill',
    funcName: 'load',
    dataArgNames: ['file'],
    description: 'Unsafe dill.load() deserialization of untrusted stream can execute arbitrary code (CWE-502).',
  },
  {
    moduleName: 'marshal',
    funcName: 'loads',
    dataArgNames: ['bytes_object', 'data'],
    description:
      'Unsafe marshal deserialization of untrusted data can crash the interpreter or load untrusted code objects (CWE-502).',
  },
  {
    moduleName: 'marshal',
    funcName: 'load',
    dataArgNames: ['file'],
    description:
      'Unsafe marshal deserialization of untrusted data can crash the interpreter or load untrusted code objects (CWE-502).',
  },
  {
    moduleName: 'shelve',
    funcName: 'open',
    dataArgNames: ['filename'],
    description:
      'Untrusted database path passed to shelve.open(), which deserializes stored entries with pickle when read (CWE-502).',
  },
  {
    moduleName: 'jsonpickle',
    funcName: 'decode',
    dataArgNames: ['string', 'data'],
    description:
      'Unsafe jsonpickle.decode() of untrusted input can instantiate arbitrary objects and execute code (CWE-502).',
  },
  {
    moduleName: 'yaml',
    funcName: 'unsafe_load',
    dataArgNames: ['stream', 'data'],
    description:
      'Unsafe yaml.unsafe_load() allows arbitrary Python object instantiation from untrusted input across all PyYAML versions (CWE-502).',
  },
  {
    moduleName: 'yaml',
    funcName: 'unsafe_load_all',
    dataArgNames: ['stream', 'data'],
    description:
      'Unsafe yaml.unsafe_load_all() allows arbitrary Python object instantiation from untrusted input across all PyYAML versions (CWE-502).',
  },
  {
    moduleName: 'yaml',
    funcName: 'load',
    dataArgNames: ['stream', 'data'],
    isYamlLoaderCheck: true,
    description:
      'Unsafe yaml.load() without a safe Loader (SafeLoader, BaseLoader, CSafeLoader, CBaseLoader) on untrusted input (CWE-502).',
  },
  {
    moduleName: 'yaml',
    funcName: 'load_all',
    dataArgNames: ['stream', 'data'],
    isYamlLoaderCheck: true,
    description:
      'Unsafe yaml.load_all() without a safe Loader (SafeLoader, BaseLoader, CSafeLoader, CBaseLoader) on untrusted input (CWE-502).',
  },
  {
    moduleName: 'torch',
    funcName: 'load',
    dataArgNames: ['f', 'file'],
    isTorchWeightsCheck: true,
    description: 'Unsafe torch.load() without weights_only=True uses pickle and can execute arbitrary code (CWE-502).',
  },
]

const DIRECT_SINK_MAP = new Map<string, DeserializationSinkSpec>(
  DIRECT_SINKS.map((spec) => [`${spec.moduleName}.${spec.funcName}`, spec])
)

/**
 * Normalize a file path to forward slashes for consistent cross-platform comparison.
 * @param filePath - File path string.
 * @returns {string} Path with forward slashes and collapsed duplicate separators.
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
 * Check whether a symbolic value represents Python `None` (which UAST4Py encodes as a null-typed `'...'` literal).
 * @param val - Symbolic value to inspect.
 * @returns {boolean} True when the value is a primitive Python `None` literal.
 */
function isPythonNoneLiteral(val: SymbolicValueLike | undefined): boolean {
  if (!val || val.vtype !== 'primitive') return false
  if (val.value === null) return true
  return val.value === '...' && (val.literalType === null || val.literalType === undefined)
}

/**
 * Merge a statically resolved `**dict` spread into a keyword-argument map.
 * @param spreadVal - Evaluated argument of a `kwspread` node.
 * @param target - Keyword map accumulator.
 * @returns {boolean} True if duplicate keys caused ambiguity; false otherwise.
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
 * Unknown/dynamic spreads set `hasUnknownKwSpread` so callers stay conservative.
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
 * Check whether an Unpickler receiver originated from a local class or function definition.
 * A CallExpression AST node on `receiver.ast.node` is expected for stdlib `Unpickler(...)`.
 * @param receiver - Receiver symbolic value.
 * @returns {boolean} True when the receiver represents a local project definition.
 */
function isLocalUnpicklerReceiver(receiver: SymbolicValueLike | undefined): boolean {
  if (!receiver || receiver.vtype === 'fclos') return true
  const astType = (receiver.ast?.node as { type?: string } | undefined)?.type
  return astType === 'ClassDefinition' || astType === 'FunctionDefinition'
}

/**
 * Check whether a pickle-family import is shadowed by a same-directory local module file.
 * Applies even when YASA emits `<global>.syslib_from.` so from-imports cannot bypass shadowing.
 * @param moduleName - Matched pickle module name.
 * @param sourceFile - Source file path containing the call.
 * @param localUnpicklerModules - Shadowed module map from fileManager.
 * @returns {boolean} True if shadowed by a same-directory local module file.
 */
function isShadowedByLocalPickleFile(
  moduleName: string,
  sourceFile: string | undefined,
  localUnpicklerModules: Map<string, Set<string>>
): boolean {
  if (!sourceFile || !PICKLE_FAMILY_MODULES.has(moduleName)) return false
  const dirs = localUnpicklerModules.get(moduleName)
  return Boolean(dirs && dirs.has(getNormalizedDir(sourceFile)))
}

/**
 * Resolve a direct external deserialization sink specification from a callee closure.
 * @param fclos - Evaluated callee symbolic value.
 * @param sourceFile - Source file path containing the call.
 * @param localUnpicklerModules - Same-directory shadowed pickle module map.
 * @returns {DeserializationSinkSpec | null} Matching sink spec, or null if not a target sink.
 */
function matchDirectSink(
  fclos: SymbolicValueLike | undefined,
  sourceFile: string | undefined,
  localUnpicklerModules: Map<string, Set<string>>
): DeserializationSinkSpec | null {
  if (!fclos || isLocalProjectSymbol(fclos) || typeof fclos.qid !== 'string') return null
  const cleanQid = stripCopyCloneTags(fclos.qid)
  const match = DIRECT_SINK_REGEX.exec(cleanQid)
  if (!match) return null
  const moduleName = match[1]
  if (isShadowedByLocalPickleFile(moduleName, sourceFile, localUnpicklerModules)) return null
  return DIRECT_SINK_MAP.get(`${moduleName}.${match[2]}`) ?? null
}

/**
 * Check whether a call targets `pickle.Unpickler(...).load()` (including `_pickle` and `cPickle`).
 * @param fclos - Evaluated callee symbolic value for `.load()`.
 * @param callInfo - Structured call metadata.
 * @param sourceFile - Source file path of the call expression.
 * @param localUnpicklerModules - Module names mapped to directories with local shadowing files.
 * @returns {string | null} Canonical module name if matched, or null otherwise.
 */
function matchUnpicklerLoad(
  fclos: SymbolicValueLike | undefined,
  callInfo: CallInfoLike | undefined,
  sourceFile: string | undefined,
  localUnpicklerModules: Map<string, Set<string>>
): string | null {
  if (!fclos || fclos.vtype === 'fclos' || fclos.ast?.node || fclos.sid !== 'load') return null
  const receiver = fclos._this || callInfo?.callArgs?.receiver || fclos.getThisObj?.()
  if (isLocalUnpicklerReceiver(receiver) || typeof receiver?.qid !== 'string') return null
  const cleanRecvQid = stripCopyCloneTags(receiver.qid)
  const match = UNPICKLER_RECV_REGEX.exec(cleanRecvQid)
  if (!match || !cleanRecvQid.endsWith(')')) return null
  const moduleName = match[1]
  if (isShadowedByLocalPickleFile(moduleName, sourceFile, localUnpicklerModules)) return null
  return moduleName
}

/**
 * Extract candidate data argument values from positional, keyword, `*args`, and static `**kwargs` arguments.
 * @param args - Structured call arguments.
 * @param kwargs - Resolved keyword argument map.
 * @param spec - Matched sink specification.
 * @returns {SymbolicValueLike[]} Candidate symbolic values representing the deserialized input.
 */
function extractDataArgValues(
  args: CallArgLike[],
  kwargs: ResolvedKwargs,
  spec: DeserializationSinkSpec
): SymbolicValueLike[] {
  const candidates: SymbolicValueLike[] = []
  for (const arg of args) {
    const isFirstPositional = arg.index === 0 && (arg.kind === 'positional' || arg.kind === 'spread')
    if (isFirstPositional && arg.value) {
      candidates.push(arg.value as SymbolicValueLike)
    }
  }
  for (const argName of spec.dataArgNames) {
    const val = kwargs.entries.get(argName)
    if (val && !candidates.includes(val)) {
      candidates.push(val)
    }
  }
  return candidates
}

/**
 * Classify a resolved PyYAML loader symbolic value as safe (`null`) or return its finding description.
 * @param funcName - `load` or `load_all`.
 * @param loaderVal - Evaluated Loader argument value.
 * @returns {string | null} Finding description when unsafe, or null when safe / `None`.
 */
function classifyYamlLoaderValue(funcName: string, loaderVal: SymbolicValueLike | undefined): string | null {
  if (isPythonNoneLiteral(loaderVal)) return null
  if (!loaderVal || isLocalProjectSymbol(loaderVal) || typeof loaderVal.qid !== 'string') {
    return `Unsafe yaml.${funcName}() with a non-standard or dynamic Loader may deserialize arbitrary objects (CWE-502).`
  }
  const cleanLoader = stripCopyCloneTags(loaderVal.qid)
  if (SAFE_YAML_LOADER_REGEX.test(cleanLoader)) return null
  if (FULL_YAML_LOADER_REGEX.test(cleanLoader)) {
    return `yaml.${funcName}() with FullLoader/CFullLoader has version-dependent deserialization caveats on older PyYAML versions (CWE-502).`
  }
  if (UNCONDITIONAL_UNSAFE_YAML_LOADER_REGEX.test(cleanLoader)) {
    return `Unsafe yaml.${funcName}() with an unsafe PyYAML Loader allows arbitrary Python object instantiation across PyYAML versions (CWE-502).`
  }
  return `Unsafe yaml.${funcName}() with a non-standard or dynamic Loader may deserialize arbitrary objects (CWE-502).`
}

/**
 * Evaluate a `yaml.load` / `yaml.load_all` call and return an accurate version-aware finding description,
 * or null if the call is safe or raises TypeError at runtime (`Loader=None`).
 * @param funcName - `load` or `load_all`.
 * @param args - Structured call arguments.
 * @param kwargs - Resolved keyword argument map.
 * @returns {string | null} Finding description when unsafe, or null when safe / non-executing.
 */
function getYamlUnsafeDescription(funcName: string, args: CallArgLike[], kwargs: ResolvedKwargs): string | null {
  if (kwargs.hasUnknownKwSpread || kwargs.ambiguous) {
    return `Unsafe yaml.${funcName}() with dynamic or spread arguments does not statically guarantee a safe Loader (CWE-502).`
  }
  const hasKwLoader = kwargs.entries.has('Loader')
  const posLoaderArg = args.find((arg) => arg.kind === 'positional' && arg.index === 1)
  if (hasKwLoader && posLoaderArg) {
    return `Unsafe yaml.${funcName}() with ambiguous Loader arguments does not statically guarantee a safe Loader (CWE-502).`
  }
  if (!hasKwLoader && kwargs.hasPosSpread) {
    return `Unsafe yaml.${funcName}() with positional spread arguments does not statically guarantee a safe Loader (CWE-502).`
  }
  if (!hasKwLoader && !posLoaderArg) {
    return `yaml.${funcName}() without a Loader argument is unsafe on PyYAML < 6.0 and raises TypeError on PyYAML >= 6.0 (CWE-502).`
  }
  const loaderVal = hasKwLoader ? kwargs.entries.get('Loader') : (posLoaderArg?.value as SymbolicValueLike | undefined)
  return classifyYamlLoaderValue(funcName, loaderVal)
}

/**
 * Evaluate a `torch.load` call and return an accurate version-aware finding description,
 * or null if `weights_only=True` is statically proven.
 * `weights_only` is keyword-only in PyTorch, so positional `*args` cannot override it.
 * @param kwargs - Resolved keyword argument map.
 * @returns {string | null} Finding description when unsafe, or null when `weights_only=True`.
 */
function getTorchUnsafeDescription(kwargs: ResolvedKwargs): string | null {
  if (kwargs.hasUnknownKwSpread || kwargs.ambiguous) {
    return 'Unsafe torch.load() with dynamic or spread arguments does not statically guarantee weights_only=True (CWE-502).'
  }
  if (!kwargs.entries.has('weights_only')) {
    return 'torch.load() without weights_only=True is unsafe on PyTorch < 2.6 where weights_only defaults to False; PyTorch >= 2.6 defaults to True when pickle_module is unspecified (CWE-502).'
  }
  const val = kwargs.entries.get('weights_only')
  if (!val || val.taint?.isTaintedRec) {
    return 'Unsafe torch.load() with a non-constant or untrusted weights_only argument may deserialize arbitrary objects via pickle (CWE-502).'
  }
  if (val.vtype === 'primitive' && val.value === true) return null
  if (val.vtype === 'primitive' && val.value === false) {
    return 'Unsafe torch.load() with weights_only=False uses pickle and can execute arbitrary code across all PyTorch versions (CWE-502).'
  }
  return 'Unsafe torch.load() with a non-constant or untrusted weights_only argument may deserialize arbitrary objects via pickle (CWE-502).'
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
 * Build a canonical identity key for an entrypoint using normalized path, AST location, name, and attribute.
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
 * Normalize a file path relative to `Config.maindir` so `HTTP` (`/\foo.py`) and
 * `fullCallGraphMade` (`C:\...\foo.py`) entrypoints produce identical dedup keys.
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
 * Collect local project files whose basename shadows pickle/cPickle/_pickle,
 * mapped to their normalized parent directories so unrelated subdirectories are unaffected.
 * @param fileManager - Analyzer file manager map.
 * @returns {Map<string, Set<string>>} Map from shadowed module name to normalized directory paths.
 */
function collectLocalShadowedPickleModules(fileManager: Record<string, unknown>): Map<string, Set<string>> {
  const shadowed = new Map<string, Set<string>>()
  for (const filename of Object.keys(fileManager || {})) {
    const normalized = normalizePath(filename)
    const lastSlash = normalized.lastIndexOf('/')
    const dir = lastSlash >= 0 ? normalized.slice(0, lastSlash) : ''
    const base = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized
    if (!base.endsWith('.py')) continue
    const modName = base.slice(0, -3)
    if (PICKLE_FAMILY_MODULES.has(modName)) {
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
 * Standalone Python unsafe deserialization taint checker (CWE-502).
 *
 * Detects tainted input flowing into unsafe Python deserialization APIs across
 * pickle, _pickle, cPickle, dill, marshal, shelve, jsonpickle, PyYAML, and torch.
 * Respects import provenance, lexical and same-directory shadowing, safe PyYAML loaders,
 * `Loader=None` runtime TypeError semantics, version-dependent PyYAML/PyTorch defaults,
 * and `torch.load(..., weights_only=True)`.
 */
class PythonUnsafeDeserializationChecker extends PythonTaintAbstractChecker {
  private readonly baseRuleConfigContent: Record<string, any>

  private localUnpicklerModules: Map<string, Set<string>> = new Map()

  private reportedSites: Set<string> = new Set()

  /**
   * Initialize the standalone CWE-502 checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.baseRuleConfigContent = lodash.cloneDeep(this.checkerRuleConfigContent ?? {})
    this.entryPoints = []
    this.desc = 'Unsafe deserialization of untrusted data (CWE-502).'
  }

  /**
   * Reset per-run state and collect framework, callgraph, file, and rule-configured entrypoints and sources.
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
    this.localUnpicklerModules = collectLocalShadowedPickleModules(fileManager)
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
  }

  /**
   * Prepare entrypoints and taint sources identically to the standalone Python taint model.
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
   * Track rule-configured argument taint sources and evaluate CWE-502 deserialization sinks.
   * Intentionally bypasses generic rule_config sink matching so safe options (e.g., SafeLoader,
   * Loader=None, weights_only=True) can never be bypassed by an external `yaml.load` rule entry.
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
    this.checkDeserializationSink(node, fclos, callInfo, state)
  }

  /**
   * Check a call site against direct deserialization APIs and `Unpickler(...).load()`.
   * @param node - CallExpression AST node.
   * @param fclos - Evaluated callee symbolic value.
   * @param callInfo - Structured call arguments and receiver metadata.
   * @param state - Current symbolic state.
   * @returns {void}
   */
  private checkDeserializationSink(
    node: any,
    fclos: SymbolicValueLike | undefined,
    callInfo: CallInfoLike | undefined,
    state: any
  ): void {
    const { sourcefile } = node?.loc ?? {}
    const sourceFile = sourcefile as string | undefined
    const args = callInfo?.callArgs?.args ?? []
    const directSpec = matchDirectSink(fclos, sourceFile, this.localUnpicklerModules)
    if (directSpec) {
      const kwargs = resolveKwargs(args)
      const { description: baseDescription } = directSpec
      let description: string | null = baseDescription
      if (directSpec.isYamlLoaderCheck) {
        description = getYamlUnsafeDescription(directSpec.funcName, args, kwargs)
      } else if (directSpec.isTorchWeightsCheck) {
        description = getTorchUnsafeDescription(kwargs)
      }
      if (!description) return
      const candidates = extractDataArgValues(args, kwargs, directSpec)
      const sinkRule = `python.deserialization.${directSpec.moduleName}.${directSpec.funcName}`
      this.reportTaintedCandidates(node, fclos, candidates, sinkRule, description, state)
      return
    }

    const unpicklerModule = matchUnpicklerLoad(fclos, callInfo, sourceFile, this.localUnpicklerModules)
    if (unpicklerModule) {
      const receiver = fclos?._this || callInfo?.callArgs?.receiver || fclos?.getThisObj?.()
      if (!receiver) return
      const sinkRule = `python.deserialization.${unpicklerModule}.Unpickler.load`
      const desc = `Unsafe ${unpicklerModule}.Unpickler.load() deserialization of untrusted stream can execute arbitrary code (CWE-502).`
      this.reportTaintedCandidates(node, fclos, [receiver], sinkRule, desc, state)
    }
  }

  /**
   * Emit CWE-502 findings for any tainted candidate values using YASA's standard taint pipeline.
   * Deduplicates identical `(file, line, col, sinkRule, epFile, epLine, epCol, epName)` hits so
   * keeping `fullCallGraphMade` alongside framework `HTTP` entrypoints prevents both false
   * negatives (engine drops `request.data` on subsequent HTTP entrypoints) and duplicate findings.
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

    const ruleName = `${sinkRule}\nSINK Attribute: ${CWE_502}`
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
      finding.cwe = CWE_502
      const siteKey = buildReportedSiteKey(finding, node, sinkRule)
      if (this.reportedSites.has(siteKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedSites.add(siteKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = PythonUnsafeDeserializationChecker

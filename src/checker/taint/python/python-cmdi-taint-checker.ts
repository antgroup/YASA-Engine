const lodash = require('lodash')
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CommonUtil = require('../../../util/common-util')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const { extractRelativePath } = require('../../../util/file-util')

const TAINT_TAG_NAME = 'PYTHON_INPUT'
const CMDI_ATTR = 'PythonCommandInjection'
const CMDI_SANITIZER_TAG = 'PYTHON_CMDI_SANITIZED'

const CMD_IMPORT_PREFIXES = ['subprocess', 'os', 'asyncio', 'pty', 'shlex']
const SUBPROCESS_SHELL_OPT_FUNCS = new Set(['run', 'Popen', 'call', 'check_output', 'check_call'])
const SUBPROCESS_ALWAYS_SHELL_FUNCS = new Set(['getoutput', 'getstatusoutput'])
const OS_EXEC_FUNCS = new Set(['execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe'])
const OS_SPAWN_FUNCS = new Set(['spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe'])
const SANITIZER_FUNCS = new Set(['quote', 'join', 'int', 'float', 'bool', 'len'])

const SHELL_INTERPRETER_BINS = new Set([
  'sh',
  '/bin/sh',
  'bash',
  '/bin/bash',
  '/usr/bin/bash',
  'zsh',
  '/bin/zsh',
  'dash',
  '/bin/dash',
  'ksh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
])

const SHELL_EXEC_FLAGS = new Set(['-c', '-lc', '/c', '/C', '-Command', '-command'])

type UnknownRecord = Record<string, unknown>

const fileCmdImportRegistry = new Map<string, Map<string, string>>()

/**
 * 将未知值收窄为键值对象
 * @param value 待检查值
 * @returns {UnknownRecord | undefined} 对象记录或 undefined
 */
function asRecord(value: unknown): UnknownRecord | undefined {
  return value && typeof value === 'object' ? (value as UnknownRecord) : undefined
}

/**
 * 读取对象的字符串属性
 * @param value 目标对象
 * @param field 属性名
 * @returns {string | undefined} 字符串值或 undefined
 */
function getStringField(value: unknown, field: string): string | undefined {
  const raw = asRecord(value)?.[field]
  return typeof raw === 'string' ? raw : undefined
}

/**
 * 规范化文件路径分隔符
 * @param filePath 原始路径
 * @returns {string} 规范化路径
 */
function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 提取 AST 节点源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 文件路径
 */
function getSourceFile(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 AST 表达式的点分限定名
 * @param expr AST 表达式
 * @returns {string | undefined} 限定名
 */
function getQualifiedName(expr: unknown): string | undefined {
  const rec = asRecord(expr)
  if (!rec) return undefined
  if (rec.type === 'Identifier') return getStringField(rec, 'name')
  if (rec.type === 'MemberAccess') {
    const obj = getQualifiedName(rec.object)
    const prop = getStringField(rec.property, 'name')
    return obj && prop ? `${obj}.${prop}` : prop || obj
  }
  return undefined
}

/**
 * 提取字符串字面量内容
 * @param node AST 节点
 * @returns {string | undefined} 字面量字符串
 */
function extractLiteralString(node: unknown): string | undefined {
  const rec = asRecord(node)
  return rec?.type === 'Literal' && typeof rec.value === 'string' ? rec.value : undefined
}

/**
 * 判断模块路径是否属于进程执行相关标准库
 * @param modPath 模块路径
 * @returns {boolean} 是否命中
 */
function isCmdModule(modPath: string): boolean {
  return CMD_IMPORT_PREFIXES.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句是否为进程执行相关模块导入
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseCmdImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  if (!fromVal && impName && isCmdModule(impName)) return [local, impName]
  if (fromVal && isCmdModule(fromVal)) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 建立全项目进程执行相关导入表
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexCmdImports(fileManager: Record<string, any>, maindir: string): void {
  fileCmdImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseCmdImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileCmdImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileCmdImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的进程执行导入表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileCmdImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileCmdImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileCmdImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 将调用表达式解析为规范进程执行符号路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveCmdCanonicalPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileCmdImports(filePath)
  if (!imports) return undefined
  const qname = getQualifiedName(callee)
  if (!qname) return undefined
  const parts = qname.split('.')
  for (let len = parts.length; len >= 1; len--) {
    const prefix = parts.slice(0, len).join('.')
    const mapped = imports.get(prefix)
    if (mapped) {
      const rest = parts.slice(len).join('.')
      return rest ? `${mapped}.${rest}` : mapped
    }
  }
  return undefined
}

/**
 * 提取指定位置下标或关键字名对应的单个实参符号值
 * @param callInfo 调用参数信息
 * @param posIndex 位置下标
 * @param kwNames 关键字名列表
 * @returns {unknown} 实参值或 undefined
 */
function pickSingleArg(callInfo: any, posIndex: number, kwNames: string[]): unknown {
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    if (arg?.kind === 'keyword' && arg.name && kwNames.includes(arg.name)) return arg.value
  }
  const pos = args.find((a: any) => a?.kind === 'positional' && a.index === posIndex)
  return pos?.value
}

/**
 * 从 CallExpression AST 参数列表中读取布尔关键字字面量
 * @param node CallExpression 节点
 * @param kwName 关键字参数名
 * @returns {boolean | undefined} 布尔值
 */
function extractAstBoolKwarg(node: unknown, kwName: string): boolean | undefined {
  const astArgs = asRecord(node)?.arguments
  if (!Array.isArray(astArgs)) return undefined
  for (const arg of astArgs) {
    const rec = asRecord(arg)
    if (rec?.type !== 'VariableDeclaration' || getStringField(rec.id, 'name') !== kwName) continue
    const initRec = asRecord(rec.init)
    if (initRec?.type === 'Literal' && typeof initRec.value === 'boolean') return initRec.value
  }
  return undefined
}

/**
 * 提取 CallExpression 中布尔关键字参数值（如 shell=True/False）
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param kwName 关键字参数名
 * @returns {boolean | undefined} 布尔值
 */
function extractBoolKwarg(node: unknown, callInfo: any, kwName: string): boolean | undefined {
  const astBool = extractAstBoolKwarg(node, kwName)
  if (astBool !== undefined) return astBool
  const args = callInfo?.callArgs?.args
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    if (arg?.kind !== 'keyword' || arg.name !== kwName) continue
    const valRec = asRecord(arg.value)
    if (typeof valRec?.value === 'boolean') return valRec.value
  }
  return undefined
}

/**
 * 从符号列表/元组对象中提取有序元素列表
 * @param listVal 列表符号值
 * @returns {unknown[]} 有序元素数组
 */
function extractListElements(listVal: unknown): unknown[] {
  const rec = asRecord(listVal)
  if (!rec) return []
  const { value: rawValue, members } = rec
  if (Array.isArray(rawValue)) return rawValue
  const valRec = asRecord(rawValue)
  if (valRec) {
    const keys = Object.keys(valRec)
      .filter((k) => /^\d+$/.test(k))
      .sort((a, b) => Number(a) - Number(b))
    if (keys.length > 0) return keys.map((k) => valRec[k])
  }
  if (members instanceof Map && members.size > 0) {
    const keys = [...members.keys()]
      .filter((k): k is string => typeof k === 'string' && /^\d+$/.test(k))
      .sort((a, b) => Number(a) - Number(b))
    if (keys.length > 0) return keys.map((k) => members.get(k))
  }
  return []
}

/**
 * 从符号元素或 AST 列表元素提取字面量字符串
 * @param symElem 符号元素
 * @param astElem 对应 AST 元素
 * @returns {string | undefined} 字面量字符串
 */
function extractElemLiteral(symElem: unknown, astElem: unknown): string | undefined {
  const astLit = extractLiteralString(astElem)
  if (astLit !== undefined) return astLit
  const rec = asRecord(symElem)
  if (typeof rec?.value === 'string') return rec.value
  return extractLiteralString(asRecord(rec?.ast)?.node)
}

/**
 * 判断符号值是否已被 shlex.quote / shlex.join / 数值转换净化
 * @param val 符号值
 * @returns {boolean} 是否已净化
 */
function isCmdiSanitizedValue(val: unknown): boolean {
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaCmdiSanitized === true) return true
  const taint = asRecord(rec.taint)
  const tags = typeof taint?.getSanitizerTags === 'function' ? (taint.getSanitizerTags() as unknown[]) : []
  return Array.isArray(tags) && tags.includes(CMDI_SANITIZER_TAG)
}

/**
 * 检查 CallExpression AST 是否为受信任的 shell 净化调用或对已净化值的 str() 转换
 * @param rec CallExpression 记录
 * @param depth 当前递归深度
 * @param checkArg 递归校验参数的回调函数
 * @returns {boolean} 是否安全
 */
function isSanitizerCallAst(
  rec: UnknownRecord,
  depth: number,
  checkArg: (node: unknown, nextDepth: number) => boolean
): boolean {
  const qname = getQualifiedName(rec.callee) || ''
  const shortName = qname.split('.').pop() || ''
  if (SANITIZER_FUNCS.has(shortName)) return true
  if (shortName === 'str' && Array.isArray(rec.arguments) && rec.arguments.length > 0) {
    return rec.arguments.every((arg) => checkArg(arg, depth + 1))
  }
  return false
}

/**
 * 检查 AST 表达式中所有非字面量部分是否均由 shlex.quote/join 或数值强转包裹
 * @param astNode AST 节点
 * @param depth 递归深度
 * @returns {boolean} 是否受安全包裹
 */
function isAstSanitizedForShell(astNode: unknown, depth = 0): boolean {
  if (!astNode || depth > 16) return false
  const rec = asRecord(astNode)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') return isSanitizerCallAst(rec, depth, isAstSanitizedForShell)
  if (rec.type === 'BinaryExpression') {
    return isAstSanitizedForShell(rec.left, depth + 1) && isAstSanitizedForShell(rec.right, depth + 1)
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.expressions)) {
    return rec.expressions.length > 0 && rec.expressions.every((e) => isAstSanitizedForShell(e, depth + 1))
  }
  return false
}

/**
 * 检查列表参数在 shell=False 时是否存在可执行程序污染（argv[0]）或 shell 解释器 -c 绕过
 * @param symElems 列表符号元素数组
 * @param astElems 对应 AST 元素数组
 * @returns {unknown[]} 存在命令注入风险的目标符号值数组（安全列表返回空数组）
 */
function collectUnsafeArgvElements(symElems: unknown[], astElems: unknown[]): unknown[] {
  if (symElems.length === 0) return []
  const binLit = extractElemLiteral(symElems[0], astElems[0])
  if (!binLit) {
    return [symElems[0]]
  }
  const normalizedBin = binLit.trim().toLowerCase()
  const baseBin = normalizedBin.split(/[\\/]/).pop() || normalizedBin
  if (!SHELL_INTERPRETER_BINS.has(normalizedBin) && !SHELL_INTERPRETER_BINS.has(baseBin)) {
    return []
  }
  const unsafePayloads: unknown[] = []
  for (let i = 1; i < symElems.length - 1; i++) {
    const flagLit = extractElemLiteral(symElems[i], astElems[i])
    if (flagLit && SHELL_EXEC_FLAGS.has(flagLit)) {
      unsafePayloads.push(symElems[i + 1])
    }
  }
  return unsafePayloads
}

/**
 * 分析 subprocess.run/Popen/call/check_output/check_call 的命令注入目标参数
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param canonical 规范符号路径
 * @returns {{ sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null} 命中结果或 null
 */
function analyzeSubprocessCall(
  node: any,
  callInfo: any,
  canonical: string
): { sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null {
  const cmdArg = pickSingleArg(callInfo, 0, ['args'])
  if (!cmdArg) return null
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const cmdAst = astArgs[0]
  const shellEnabled = extractBoolKwarg(node, callInfo, 'shell') === true

  if (shellEnabled) {
    return { sinkSig: `${canonical}(shell=True)`, targetArgs: [cmdArg], astArg: cmdAst }
  }

  // shell=False（默认）：列表实参仅在 argv[0] 受控或调用 shell 解释器 -c 时上报；安全常量可执行程序不误报
  const symElems = extractListElements(cmdArg)
  const astProps =
    asRecord(cmdAst)?.type === 'ObjectExpression' && Array.isArray(asRecord(cmdAst)?.properties)
      ? (asRecord(cmdAst)!.properties as unknown[])
      : []
  if (symElems.length > 0) {
    const unsafe = collectUnsafeArgvElements(symElems, astProps)
    return unsafe.length > 0 ? { sinkSig: `${canonical}(argv)`, targetArgs: unsafe, astArg: undefined } : null
  }
  return { sinkSig: canonical, targetArgs: [cmdArg], astArg: cmdAst }
}

/**
 * 分析 asyncio.create_subprocess_exec 的可变参数列表（program, *args）
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param canonical 规范符号路径
 * @returns {{ sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null} 命中结果或 null
 */
function analyzeAsyncioExecCall(
  node: any,
  callInfo: any,
  canonical: string
): { sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null {
  const posArgs = (callInfo?.callArgs?.args || [])
    .filter((a: any) => a?.kind === 'positional')
    .sort((a: any, b: any) => a.index - b.index)
    .map((a: any) => a.value)
  if (posArgs.length === 0) return null
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []
  const unsafe = collectUnsafeArgvElements(posArgs, astArgs)
  return unsafe.length > 0 ? { sinkSig: canonical, targetArgs: unsafe, astArg: undefined } : null
}

/**
 * 匹配 subprocess 模块函数汇点
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param canonical 规范符号路径
 * @param tail 函数短名
 * @param astArgs AST 参数数组
 * @returns {{ sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null} 命中结果或 null
 */
function matchSubprocessSink(
  node: any,
  callInfo: any,
  canonical: string,
  tail: string,
  astArgs: unknown[]
): { sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null {
  if (SUBPROCESS_ALWAYS_SHELL_FUNCS.has(tail)) {
    const cmd = pickSingleArg(callInfo, 0, ['cmd'])
    return cmd ? { sinkSig: canonical, targetArgs: [cmd], astArg: astArgs[0] } : null
  }
  if (SUBPROCESS_SHELL_OPT_FUNCS.has(tail)) {
    return analyzeSubprocessCall(node, callInfo, canonical)
  }
  return null
}

/**
 * 匹配 os.exec* / os.spawn* 汇点
 * @param callInfo 调用参数信息
 * @param canonical 规范符号路径
 * @param tail 函数短名
 * @param astArgs AST 参数数组
 * @returns {{ sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null} 命中结果或 null
 */
function matchOsExecOrSpawnSink(
  callInfo: any,
  canonical: string,
  tail: string,
  astArgs: unknown[]
): { sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null {
  if (OS_EXEC_FUNCS.has(tail)) {
    const exe = pickSingleArg(callInfo, 0, ['path', 'file'])
    return exe ? { sinkSig: canonical, targetArgs: [exe], astArg: astArgs[0] } : null
  }
  if (OS_SPAWN_FUNCS.has(tail)) {
    const exe = pickSingleArg(callInfo, 1, ['path', 'file'])
    return exe ? { sinkSig: canonical, targetArgs: [exe], astArg: astArgs[1] } : null
  }
  return null
}

const DIRECT_SHELL_SINKS = new Set(['os.system', 'os.popen', 'asyncio.create_subprocess_shell', 'pty.spawn'])

/**
 * 匹配进程执行与命令注入汇点并返回待检测参数
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @returns {{ sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null} 命中结果或 null
 */
function matchCommandInjectionSink(
  node: any,
  callInfo: any
): { sinkSig: string; targetArgs: unknown[]; astArg: unknown } | null {
  const canonical = resolveCmdCanonicalPath(getSourceFile(node), node?.callee)
  if (!canonical) return null
  const tail = canonical.split('.').pop() || ''
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []

  if (canonical.startsWith('subprocess.')) {
    return matchSubprocessSink(node, callInfo, canonical, tail, astArgs)
  }
  if (DIRECT_SHELL_SINKS.has(canonical)) {
    const cmd = pickSingleArg(callInfo, 0, ['cmd', 'command', 'argv'])
    return cmd ? { sinkSig: canonical, targetArgs: [cmd], astArg: astArgs[0] } : null
  }
  if (canonical === 'asyncio.create_subprocess_exec') {
    return analyzeAsyncioExecCall(node, callInfo, canonical)
  }
  if (canonical.startsWith('os.')) {
    return matchOsExecOrSpawnSink(callInfo, canonical, tail, astArgs)
  }
  return null
}

/**
 * Python 子进程与 Shell 感知命令注入检查器（CWE-78）
 *
 * 精准区分：
 * - subprocess.run/Popen/call/check_output/check_call 的 shell=True 与默认 shell=False
 * - shell=False 下的 argv[0] 可执行程序污染、shell 解释器（bash/sh/cmd/powershell）-c 绕过与安全常量参数列表
 * - os.system/popen/exec* / spawn*、asyncio.create_subprocess_shell/exec、pty.spawn
 * - shlex.quote / shlex.join / 数值强转（int/float/bool）净化识别
 */
class PythonCmdiTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python 命令注入检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_cmdi_input')
    this.entryPoints = []
  }

  /**
   * 分析开始时建立项目命令执行库导入表、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexCmdImports(fileManager, Config.maindir)

    const hasDefaultChecker = Boolean(
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input') ||
      analyzer?.checkerManager?.registeredCheckers?.has?.('taint_flow_python_input_inner')
    )
    if (!hasDefaultChecker && analyzer?.topScope?.context) {
      this.prepareStandaloneEntryPoints(analyzer)
    }

    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 独立运行 taint-flow-python-cmdi 规则包时收集 Python 框架入口与参数污点源
   * @param analyzer Python 分析器实例
   */
  prepareStandaloneEntryPoints(analyzer: any): void {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    const { pyFcEntryPointArray, pyFcEntryPointSourceArray } = findPythonFcEntryPointAndSource(
      Config.maindir,
      fileManager,
      analyzer
    )
    if (Array.isArray(pyFcEntryPointSourceArray) && pyFcEntryPointSourceArray.length > 0) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      const existing = this.checkerRuleConfigContent.sources.TaintSource
      let list: unknown[] = []
      if (Array.isArray(existing)) {
        list = [...existing]
      } else if (existing) {
        list = [existing]
      }
      list.push(...pyFcEntryPointSourceArray)
      this.checkerRuleConfigContent.sources.TaintSource = list
    }

    const fclosIndex = buildFclosIndex(moduleManager, Config.maindir, extractRelativePath)
    for (const ep of pyFcEntryPointArray || []) {
      let valFuncs = lookupFclos(fclosIndex, ep.filePath, ep.functionName)
      if (lodash.isEmpty(valFuncs)) continue
      valFuncs = lodash.uniqBy(valFuncs, (value: any) => value.ast?.fdef)
      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = ep.filePath
        entryPoint.functionName = ep.functionName
        entryPoint.attribute = ep.attribute
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        this.entryPoints.push(entryPoint)
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
      const fullFileEntrypoints = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...fullFileEntrypoints)
    }

    analyzer.entryPoints.push(...this.entryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  /**
   * 函数调用前触发：按 shell 标志与解释器感知逻辑检测命令注入汇点
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchCommandInjectionSink(node, callInfo)
    if (!matchedSink || matchedSink.targetArgs.length === 0) return

    if (matchedSink.astArg && isAstSanitizedForShell(matchedSink.astArg)) return
    const candidates = matchedSink.targetArgs.filter((arg) => !isCmdiSanitizedValue(arg))
    if (candidates.length === 0) return

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, candidates, null, TAINT_TAG_NAME, true, [])
    if (!matched) return

    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${CMDI_ATTR}`
    for (const item of matched) {
      if (isCmdiSanitizedValue(item.nd)) continue
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        item.nd,
        fclos,
        TAINT_TAG_NAME,
        ruleName,
        item.matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * 函数调用后触发：标记 shlex.quote / shlex.join / 数值强转的净化属性
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret, callInfo } = info
    if (!ret) return
    const qname = getQualifiedName(node?.callee) || ''
    const canonical = resolveCmdCanonicalPath(getSourceFile(node), node?.callee)
    const shortName = qname.split('.').pop() || ''
    const isShlexSafe = Boolean(canonical && (canonical === 'shlex.quote' || canonical === 'shlex.join'))
    const isNumericSafe = shortName === 'int' || shortName === 'float' || shortName === 'bool' || shortName === 'len'
    let isWrappedSafeStr = false
    if (shortName === 'str') {
      const firstArg = pickSingleArg(callInfo, 0, ['object'])
      isWrappedSafeStr = Boolean(firstArg && isCmdiSanitizedValue(firstArg))
    }
    if (isShlexSafe || isNumericSafe || isWrappedSafeStr) {
      ;(ret as UnknownRecord).__yasaCmdiSanitized = true
      ret.taint?.addSanitizerTag?.(CMDI_SANITIZER_TAG)
    }
  }
}

module.exports = PythonCmdiTaintChecker

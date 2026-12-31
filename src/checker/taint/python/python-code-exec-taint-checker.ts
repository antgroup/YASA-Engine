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
const CODE_EXEC_ATTR = 'PythonCodeExecution'
const CODE_EXEC_SANITIZER_TAG = 'PYTHON_CODE_EXEC_SANITIZED'

const CODE_EXEC_IMPORT_PREFIXES = ['builtins', 'importlib', 'runpy', 'code', 'ast']
const BARE_BUILTIN_EXEC_FUNCS = new Set(['eval', 'exec', 'compile', '__import__'])
const BUILTINS_EXEC_SINKS = new Set(['builtins.eval', 'builtins.exec', 'builtins.compile', 'builtins.__import__'])
const IMPORT_EXEC_SINKS = new Set([
  'importlib.import_module',
  'importlib.__import__',
  'runpy.run_module',
  'runpy.run_path',
])
const CODE_INTERPRETER_CLASSES = new Set(['InteractiveInterpreter', 'InteractiveConsole'])
const CODE_INTERPRETER_METHODS = new Set(['runsource', 'runcode', 'push'])
const SAFE_VALUE_CASTS = new Set(['int', 'float', 'bool', 'len'])
const ALLOWLIST_HINT_RE = /(allow|white|trusted|safe|valid).*(mod|module|plugin|func|expr|name|path)/i

type UnknownRecord = Record<string, unknown>

const fileCodeExecImportRegistry = new Map<string, Map<string, string>>()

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
 * 提取 AST 节点所属源文件路径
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
 * 判断模块路径是否属于动态代码执行或导入相关模块
 * @param modPath 模块路径
 * @returns {boolean} 是否命中
 */
function isCodeExecModule(modPath: string): boolean {
  return CODE_EXEC_IMPORT_PREFIXES.some((p) => modPath === p || modPath.startsWith(`${p}.`))
}

/**
 * 解析单条导入语句，记录本地标识符对应的模块路径（包括遮蔽内置名的非内置导入）
 * @param stmt AST 语句
 * @returns {[string, string] | undefined} [本地别名, 规范路径]
 */
function parseFileImport(stmt: unknown): [string, string] | undefined {
  const rec = asRecord(stmt)
  if (rec?.type !== 'VariableDeclaration') return undefined
  const init = asRecord(rec.init)
  if (init?.type !== 'ImportExpression') return undefined
  const local = getStringField(rec.id, 'name')
  if (!local) return undefined

  const fromVal = extractLiteralString(init.from)
  const impRec = asRecord(init.imported)
  const impName = getStringField(impRec, 'name') ?? extractLiteralString(impRec)
  if (!fromVal && impName) return [local, impName]
  if (fromVal) return [local, impName ? `${fromVal}.${impName}` : fromVal]
  return undefined
}

/**
 * 为全项目文件建立导入表（保留全部模块导入以便识别对内置 eval/exec 的遮蔽）
 * @param fileManager 分析器文件管理器
 * @param maindir 项目根目录
 */
function indexCodeExecImports(fileManager: Record<string, any>, maindir: string): void {
  fileCodeExecImportRegistry.clear()
  for (const filename in fileManager) {
    if (!Object.prototype.hasOwnProperty.call(fileManager, filename)) continue
    const body = fileManager[filename]?.astNode?.body
    if (!Array.isArray(body)) continue
    const imports = new Map<string, string>()
    for (const stmt of body) {
      const parsed = parseFileImport(stmt)
      if (parsed) imports.set(parsed[0], parsed[1])
    }
    if (imports.size === 0) continue
    fileCodeExecImportRegistry.set(normalizePath(filename), imports)
    const rel = extractRelativePath(filename, maindir)
    if (rel) fileCodeExecImportRegistry.set(normalizePath(rel), imports)
  }
}

/**
 * 查找文件对应的导入表
 * @param filePath 源文件路径
 * @returns {Map<string, string> | undefined} 导入表
 */
function getFileImports(filePath: string | undefined): Map<string, string> | undefined {
  if (!filePath) return undefined
  const norm = normalizePath(filePath)
  const direct = fileCodeExecImportRegistry.get(norm)
  if (direct) return direct
  for (const [k, v] of fileCodeExecImportRegistry.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`)) return v
  }
  return undefined
}

/**
 * 按最长点分前缀将调用表达式解析为规范符号路径
 * @param filePath 文件路径
 * @param callee callee AST 节点
 * @returns {string | undefined} 规范符号路径
 */
function resolveCanonicalImportPath(filePath: string | undefined, callee: unknown): string | undefined {
  const imports = getFileImports(filePath)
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
 * 判断符号值是否已标记为动态代码执行安全值
 * @param val 符号值
 * @returns {boolean} 是否已净化
 */
function isCodeExecSanitizedValue(val: unknown): boolean {
  const rec = asRecord(val)
  if (!rec) return false
  if (rec.__yasaCodeExecSanitized === true) return true
  const taint = asRecord(rec.taint)
  const tags = typeof taint?.getSanitizerTags === 'function' ? (taint.getSanitizerTags() as unknown[]) : []
  return Array.isArray(tags) && tags.includes(CODE_EXEC_SANITIZER_TAG)
}

/**
 * 校验 CallExpression AST 是否为数值强转或对安全值的 str() 包装
 * @param rec CallExpression 节点记录
 * @param depth 当前递归深度
 * @param checkArg 递归校验回调
 * @returns {boolean} 是否安全
 */
function isSafeCastCallAst(
  rec: UnknownRecord,
  depth: number,
  checkArg: (node: unknown, nextDepth: number) => boolean
): boolean {
  const shortName = (getQualifiedName(rec.callee) || '').split('.').pop() || ''
  if (SAFE_VALUE_CASTS.has(shortName)) return true
  if (shortName === 'str' && Array.isArray(rec.arguments) && rec.arguments.length > 0) {
    return rec.arguments.every((arg) => checkArg(arg, depth + 1))
  }
  return false
}

/**
 * 检查代码/模块名 AST 表达式是否全部由字面量或数值安全转换构成
 * @param astNode AST 节点
 * @param depth 递归深度
 * @returns {boolean} 是否安全
 */
function isAstSafeForCodeExec(astNode: unknown, depth = 0): boolean {
  if (!astNode || depth > 16) return false
  const rec = asRecord(astNode)
  if (!rec) return false
  if (rec.type === 'Literal') return true
  if (rec.type === 'CallExpression') return isSafeCastCallAst(rec, depth, isAstSafeForCodeExec)
  if (rec.type === 'BinaryExpression') {
    return isAstSafeForCodeExec(rec.left, depth + 1) && isAstSafeForCodeExec(rec.right, depth + 1)
  }
  if (rec.type === 'TemplateLiteral' && Array.isArray(rec.expressions)) {
    return rec.expressions.length > 0 && rec.expressions.every((e) => isAstSafeForCodeExec(e, depth + 1))
  }
  return false
}

/**
 * 沿作用域链查找包含当前调用的函数定义节点
 * @param scope 当前作用域
 * @returns {UnknownRecord | undefined} 函数定义 AST 节点
 */
function findEnclosingFunctionNode(scope: unknown): UnknownRecord | undefined {
  let cur = asRecord(scope)
  const visited = new Set<unknown>()
  while (cur && !visited.has(cur) && visited.size < 24) {
    visited.add(cur)
    const candidate = asRecord(asRecord(cur.ast)?.fdef) ?? asRecord(asRecord(cur.ast)?.node)
    if (candidate?.type === 'FunctionDefinition') return candidate
    cur = asRecord(cur.parent)
  }
  return undefined
}

/**
 * 判断 AST 节点起始行是否位于目标调用行及之后
 * @param rec AST 节点记录
 * @param callLine 调用行号
 * @returns {boolean} 是否应跳过
 */
function isAtOrAfterLine(rec: UnknownRecord, callLine: number): boolean {
  if (callLine <= 0) return false
  const line = asRecord(asRecord(rec.loc)?.start)?.line
  return typeof line === 'number' && line >= callLine
}

/**
 * 将 AST 节点的子对象压入遍历栈（跳过父指针与位置元信息）
 * @param rec AST 节点记录
 * @param stack 遍历栈
 */
function pushAstChildren(rec: UnknownRecord, stack: unknown[]): void {
  for (const [k, v] of Object.entries(rec)) {
    if (k !== 'parent' && k !== 'loc' && k !== '_meta' && v && typeof v === 'object') {
      stack.push(v)
    }
  }
}

/**
 * 判断 AST 节点是否为疑似模块白名单校验标识符
 * @param rec AST 节点记录
 * @returns {boolean} 是否匹配白名单命名
 */
function isAllowlistIdentifierNode(rec: UnknownRecord): boolean {
  return rec.type === 'Identifier' && ALLOWLIST_HINT_RE.test(getStringField(rec, 'name') || '')
}

/**
 * 检查动态导入所在函数内是否存在位于调用前的显式模块白名单校验
 * @param scope 当前作用域
 * @param callLine 当前调用行号
 * @returns {boolean} 是否存在前置白名单防护
 */
function hasEnclosingImportAllowlistGuard(scope: unknown, callLine: number): boolean {
  const fnNode = findEnclosingFunctionNode(scope)
  if (!fnNode) return false

  const flags = { hasIfCheck: false, hasAllowlistName: false }
  const stack: unknown[] = [fnNode.body]
  for (let steps = 0; stack.length > 0 && steps < 300; steps++) {
    const item = stack.pop()
    if (Array.isArray(item)) {
      stack.push(...item)
      continue
    }
    const rec = asRecord(item)
    if (!rec || isAtOrAfterLine(rec, callLine)) continue
    flags.hasIfCheck = flags.hasIfCheck || rec.type === 'IfStatement'
    flags.hasAllowlistName = flags.hasAllowlistName || isAllowlistIdentifierNode(rec)
    if (flags.hasIfCheck && flags.hasAllowlistName) return true
    pushAstChildren(rec, stack)
  }
  return false
}

/**
 * 解析调用接收者是否标记为 code.InteractiveInterpreter / InteractiveConsole 实例
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {string | undefined} 解释器类别名
 */
function resolveInterpreterReceiver(fclos: unknown, callInfo: any): string | undefined {
  const fclosRec = asRecord(fclos)
  const candidates = [callInfo?.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
  for (const c of candidates) {
    const rec = asRecord(c)
    if (typeof rec?.__yasaCodeInterpreterKind === 'string') return rec.__yasaCodeInterpreterKind
  }
  return undefined
}

/**
 * 匹配裸内置动态执行调用（eval / exec / compile / __import__），排除成员调用与被遮蔽导入
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param filePath 源文件路径
 * @param astArgs AST 实参列表
 * @returns {{ sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null} 命中结果或 null
 */
function matchBareBuiltinExecSink(
  node: any,
  callInfo: any,
  filePath: string | undefined,
  astArgs: unknown[]
): { sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null {
  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type !== 'Identifier') return null
  const fnName = getStringField(calleeRec, 'name') || ''
  if (!BARE_BUILTIN_EXEC_FUNCS.has(fnName)) return null

  const shadowed = getFileImports(filePath)?.get(fnName)
  if (shadowed && !shadowed.startsWith('builtins.')) return null

  const kwNames = fnName === '__import__' ? ['name'] : ['source', 'object', '__source', '__object']
  const arg = pickSingleArg(callInfo, 0, kwNames)
  return arg
    ? { sinkSig: `builtins.${fnName}`, targetArg: arg, astArg: astArgs[0], isDynamicImport: fnName === '__import__' }
    : null
}

/**
 * 匹配通过导入表解析的 builtins / importlib / runpy 汇点
 * @param canonical 规范导入路径
 * @param callInfo 调用参数信息
 * @param astArgs AST 实参列表
 * @returns {{ sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null} 命中结果或 null
 */
function matchImportedCodeExecSink(
  canonical: string,
  callInfo: any,
  astArgs: unknown[]
): { sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null {
  if (canonical === 'ast.literal_eval') return null
  if (BUILTINS_EXEC_SINKS.has(canonical)) {
    const isDynImp = canonical === 'builtins.__import__'
    const kwNames = isDynImp ? ['name'] : ['source', 'object', '__source', '__object']
    const arg = pickSingleArg(callInfo, 0, kwNames)
    return arg ? { sinkSig: canonical, targetArg: arg, astArg: astArgs[0], isDynamicImport: isDynImp } : null
  }
  if (IMPORT_EXEC_SINKS.has(canonical)) {
    const arg = pickSingleArg(callInfo, 0, ['name', 'mod_name', 'path_name'])
    return arg ? { sinkSig: canonical, targetArg: arg, astArg: astArgs[0], isDynamicImport: true } : null
  }
  return null
}

/**
 * 匹配 Python 动态代码执行与动态导入注入汇点
 * @param node CallExpression 节点
 * @param fclos 被调闭包
 * @param callInfo 调用参数信息
 * @returns {{ sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null} 命中结果或 null
 */
function matchCodeExecSink(
  node: any,
  fclos: any,
  callInfo: any
): { sinkSig: string; targetArg: unknown; astArg: unknown; isDynamicImport: boolean } | null {
  const filePath = getSourceFile(node)
  const astArgs = Array.isArray(node?.arguments) ? node.arguments : []

  const bareMatch = matchBareBuiltinExecSink(node, callInfo, filePath, astArgs)
  if (bareMatch) return bareMatch

  const canonical = resolveCanonicalImportPath(filePath, node?.callee)
  if (canonical && isCodeExecModule(canonical)) {
    const impMatch = matchImportedCodeExecSink(canonical, callInfo, astArgs)
    if (impMatch) return impMatch
  }

  const calleeRec = asRecord(node?.callee)
  if (calleeRec?.type !== 'MemberAccess') return null
  const methodName = getStringField(calleeRec.property, 'name') || ''
  const interpreterKind = resolveInterpreterReceiver(fclos, callInfo)
  if (!interpreterKind || !CODE_INTERPRETER_METHODS.has(methodName)) return null

  const arg = pickSingleArg(callInfo, 0, ['source', 'code', 'line'])
  return arg
    ? { sinkSig: `${interpreterKind}.${methodName}`, targetArg: arg, astArg: astArgs[0], isDynamicImport: false }
    : null
}

/**
 * Python 动态代码执行与导入注入检查器（CWE-94 / CWE-95）
 *
 * 覆盖 builtins.eval/exec/compile/__import__、importlib.import_module、runpy.run_module/run_path、
 * code.InteractiveInterpreter/InteractiveConsole；
 * 仅检查代码/模块名参数位（忽略 globals/locals/filename 等辅助参数），
 * 自动区分安全替代 ast.literal_eval、常量字面量、数值强转、模块白名单校验，
 * 并排除 PyTorch model.eval()、re.compile() 等非内置同名方法误报。
 */
class PythonCodeExecTaintChecker extends PythonTaintAbstractChecker {
  /**
   * 构造 Python 动态代码执行检查器
   * @param resultManager 结果管理器
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_code_exec_input')
    this.entryPoints = []
  }

  /**
   * 分析开始时建立项目导入索引、绑定 PYTHON_INPUT 标签，并在独立模式下准备入口点
   * @param analyzer Python 分析器实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files
    if (fileManager) indexCodeExecImports(fileManager, Config.maindir)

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
   * 独立运行 taint-flow-python-code-exec 规则包时收集 Python 框架入口与参数污点源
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
   * 函数调用前触发：按内置/导入门控与安全表达式感知逻辑检测动态代码执行与导入注入
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { fclos, callInfo } = info
    const matchedSink = matchCodeExecSink(node, fclos, callInfo)
    if (!matchedSink) return

    if (matchedSink.astArg && isAstSafeForCodeExec(matchedSink.astArg)) return
    if (isCodeExecSanitizedValue(matchedSink.targetArg)) return

    if (matchedSink.isDynamicImport) {
      const callLine = (asRecord(asRecord(node?.loc)?.start)?.line as number | undefined) ?? 0
      if (hasEnclosingImportAllowlistGuard(scope, callLine)) return
    }

    const matched = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      [matchedSink.targetArg],
      null,
      TAINT_TAG_NAME,
      true,
      []
    )
    if (!matched) return

    const ruleName = `${matchedSink.sinkSig}\nSINK Attribute: ${CODE_EXEC_ATTR}`
    for (const item of matched) {
      if (isCodeExecSanitizedValue(item.nd)) continue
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
   * 函数调用后触发：标记 code 解释器实例以及数值强转与安全 str() 包装的净化属性
   * @param analyzer 分析器实例
   * @param scope 当前作用域
   * @param node CallExpression 节点
   * @param state 分析状态
   * @param info 调用详情
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const { ret, callInfo } = info
    if (!ret) return

    const canonical = resolveCanonicalImportPath(getSourceFile(node), node?.callee)
    if (canonical && canonical.startsWith('code.')) {
      const tail = canonical.split('.').pop() || ''
      if (CODE_INTERPRETER_CLASSES.has(tail)) {
        ;(ret as UnknownRecord).__yasaCodeInterpreterKind = canonical
      }
    }

    const shortName = (getQualifiedName(node?.callee) || '').split('.').pop() || ''
    const isNumericSafe = SAFE_VALUE_CASTS.has(shortName)
    let isWrappedSafeStr = false
    if (shortName === 'str') {
      const firstArg = pickSingleArg(callInfo, 0, ['object'])
      isWrappedSafeStr = Boolean(firstArg && isCodeExecSanitizedValue(firstArg))
    }
    if (isNumericSafe || isWrappedSafeStr) {
      ;(ret as UnknownRecord).__yasaCodeExecSanitized = true
      ret.taint?.addSanitizerTag?.(CODE_EXEC_SANITIZER_TAG)
    }
  }
}

module.exports = PythonCodeExecTaintChecker

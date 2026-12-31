/* eslint-disable import/no-commonjs */
import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import type {
  AssignmentExpression,
  BaseNode,
  BinaryExpression,
  CallExpression,
  CompileUnit,
  Identifier,
  IfStatement,
  Literal,
  MemberAccess,
  NewExpression,
  Node,
  ObjectExpression,
  UnaryExpression,
  VariableDeclaration,
} from '../../../types/uast'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_js_cmd_option'
const CHECKER_DESC = 'OS Command & CLI Argument Injection (CWE-78 / CWE-88)'
const JS_ANALYZER_NAME = 'JavaScriptAnalyzer'
const TAINT_TAG_PRIMARY = 'JS_INPUT'
const TAINT_TAG_EXPRESS = 'EXPRESS_INPUT'
const SINK_ATTR_CWE78 = 'NodejsCommandInjection,CWE-78'
const SINK_ATTR_CWE88 = 'NodejsArgumentInjection,CWE-88'

const NODE_IDENTIFIER = 'Identifier'
const NODE_LITERAL = 'Literal'
const NODE_MEMBER = 'MemberAccess'
const NODE_CALL = 'CallExpression'
const NODE_NEW = 'NewExpression'
const NODE_BINARY = 'BinaryExpression'
const NODE_UNARY = 'UnaryExpression'
const NODE_OBJECT = 'ObjectExpression'
const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IF = 'IfStatement'
const NODE_FUNC_DEF = 'FunctionDefinition'
const NODE_COMPILE_UNIT = 'CompileUnit'
const NODE_SCOPED = 'ScopedStatement'
const NODE_SEQUENCE = 'Sequence'

const CHILD_PROCESS_RECEIVERS = new Set(['', 'child_process', 'node:child_process', 'cp', 'childProcess'])
const SHELL_COMMAND_FUNCTIONS = new Set(['exec', 'execSync', 'execaCommand', 'execaCommandSync'])
const STRUCTURED_EXEC_FUNCTIONS = new Set([
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'fork',
  'execa',
  'execaSync',
  'crossSpawn',
])

const NUMERIC_COERCION_CALLS = new Set(['Number', 'parseInt', 'parseFloat'])
const SHELL_INTERPRETER_BINARIES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'ash',
  'csh',
  'tcsh',
  'cmd',
  'powershell',
  'pwsh',
  'node',
  'nodejs',
  'deno',
  'bun',
  'python',
  'python2',
  'python3',
  'perl',
  'ruby',
  'php',
])
const INLINE_EXEC_FLAGS = new Set([
  '-c',
  '/c',
  '/k',
  '-e',
  '--eval',
  '-p',
  '--print',
  '-command',
  '-encodedcommand',
  '-enc',
])
const SHELL_SHORT_EXEC_FLAG_RE = /^-[a-z]*c$/i
const KNOWN_OPTION_OBJECT_KEYS = new Set([
  'shell',
  'cwd',
  'env',
  'timeout',
  'stdio',
  'encoding',
  'maxBuffer',
  'uid',
  'gid',
  'detached',
  'windowsHide',
  'windowsVerbatimArguments',
  'signal',
  'killSignal',
])
const EXIT_STMT_TYPES = new Set(['ReturnStatement', 'ThrowStatement', 'BreakStatement', 'ContinueStatement'])
const AST_SKIP_KEYS = new Set(['parent', '_meta', 'loc'])

const DEFAULT_SOURCE_PATHS = [
  'req.query',
  'req.body',
  'req.params',
  'req.headers',
  'req.cookies',
  'req.url',
  'request.query',
  'request.body',
  'request.params',
  'request.headers',
  'ctx.query',
  'ctx.queries',
  'ctx.params',
  'ctx.request.body',
  'ctx.request.query',
  'ctx.headers',
  'this.ctx.query',
  'this.ctx.params',
  'this.ctx.request.body',
  'process.argv',
  'input.command',
  'input.args',
  'input.cliArg',
  'args.command',
  'args.cliArg',
]

interface TaintCarrier {
  vtype?: string
  sid?: string
  qid?: string
  raw_value?: unknown
  value?: Record<string, unknown>
  _field?: Record<string, unknown>
  members?: Map<string, TaintCarrier>
  misc_?: Record<string, unknown>
  taint?: {
    isTainted?: boolean
    isTaintedRec?: boolean
    containsTag?: (tag: string) => boolean
    copyFrom?: (src: unknown) => void
    clear?: () => void
  }
}

interface CallArgEntry {
  index: number
  value?: TaintCarrier
  node?: Node
}

interface CallstackFrameLike {
  vtype?: string
  ast?: { node?: BaseNode; fdef?: BaseNode }
}

interface EvalStateLike {
  callstack?: CallstackFrameLike[]
  callsites?: unknown
}

interface MemberEvalInfo {
  res?: TaintCarrier
}

interface CallBeforeInfo {
  fclos?: TaintCarrier
  callInfo?: CallInfo
}

interface CallAfterInfo {
  fclos?: TaintCarrier
  ret?: TaintCarrier
  callInfo?: CallInfo
}

interface FindingWithTrace {
  trace?: Array<{ line?: unknown }>
}

interface AnalyzerLike {
  entryPoints?: unknown[]
  topScope?: unknown
  fileManager?: Record<string, { astNode?: CompileUnit } | string>
  symbolTable?: Map<string, { ast?: { node?: CompileUnit } }>
}

interface LocalBindings {
  varInitializers: Map<string, Node>
  allowlistLiterals: Map<string, string[]>
}

interface ArgGuardFacts {
  isStrictAllowlisted: boolean
  cannotStartWithDash: boolean
}

interface ArrayElementItem {
  expr: Node | undefined
  value: TaintCarrier | undefined
}

interface DominatingGuard {
  cond: Node
  whenTrue: boolean
}

interface SinkClassification {
  kind: 'shell' | 'structured'
  sinkRule: string
}

interface StructuredCheckContext {
  scope: unknown
  node: CallExpression
  state: EvalStateLike
  fclos: TaintCarrier | undefined
  sinkRule: string
  bindings: LocalBindings
  dominating: DominatingGuard[]
}

const EMPTY_ARG_FACTS: ArgGuardFacts = {
  isStrictAllowlisted: false,
  cannotStartWithDash: false,
}

/**
 * 判断节点是否为 Identifier
 * @param node - 待检查节点
 * @returns {boolean} 是否为 Identifier
 */
function isIdentifierNode(node: BaseNode | undefined): node is Identifier {
  return node?.type === NODE_IDENTIFIER
}

/**
 * 判断节点是否为 Literal
 * @param node - 待检查节点
 * @returns {boolean} 是否为 Literal
 */
function isLiteralNode(node: BaseNode | undefined): node is Literal {
  return node?.type === NODE_LITERAL
}

/**
 * 判断节点是否为 MemberAccess
 * @param node - 待检查节点
 * @returns {boolean} 是否为 MemberAccess
 */
function isMemberNode(node: BaseNode | undefined): node is MemberAccess {
  return node?.type === NODE_MEMBER
}

/**
 * 判断节点是否为 CallExpression
 * @param node - 待检查节点
 * @returns {boolean} 是否为 CallExpression
 */
function isCallNode(node: BaseNode | undefined): node is CallExpression {
  return node?.type === NODE_CALL
}

/**
 * 判断节点是否为 NewExpression
 * @param node - 待检查节点
 * @returns {boolean} 是否为 NewExpression
 */
function isNewNode(node: BaseNode | undefined): node is NewExpression {
  return node?.type === NODE_NEW
}

/**
 * 判断节点是否为 ObjectExpression
 * @param node - 待检查节点
 * @returns {boolean} 是否为 ObjectExpression
 */
function isObjectExprNode(node: BaseNode | undefined): node is ObjectExpression {
  return node?.type === NODE_OBJECT
}

/**
 * 提取属性或成员键节点的字符串名称
 * @param key - 属性键节点
 * @returns {string | undefined} 归一化属性名称
 */
function extractPropertyKeyName(key: BaseNode | undefined): string | undefined {
  if (isIdentifierNode(key)) return key.name
  if (isLiteralNode(key)) return String(key.value)
  return undefined
}

/**
 * 检测符号值上携带的有效污点标签（若已经过数值强转净化则视为无污点）
 * @param val - 符号值
 * @returns {string | undefined} 命中的污点标签
 */
function detectActiveTaintTag(val: TaintCarrier | undefined): string | undefined {
  if (!val?.taint || val.misc_?.cmdNumericSanitized === true) return undefined
  if (val.taint.containsTag?.(TAINT_TAG_PRIMARY)) return TAINT_TAG_PRIMARY
  if (val.taint.containsTag?.(TAINT_TAG_EXPRESS)) return TAINT_TAG_EXPRESS
  if (val.taint.isTaintedRec) return TAINT_TAG_PRIMARY
  return undefined
}

/**
 * 安全读取 ObjectValue 上的具名或索引字段（不触发惰性创建）
 * @param obj - 对象符号值
 * @param key - 属性键名
 * @returns {TaintCarrier | undefined} 字段符号值
 */
function readObjectField(obj: TaintCarrier | undefined, key: string): TaintCarrier | undefined {
  if (!obj || typeof obj !== 'object') return undefined
  if (obj.members instanceof Map && obj.members.has(key)) {
    return obj.members.get(key)
  }
  if (obj._field && Object.prototype.hasOwnProperty.call(obj._field, key)) {
    return obj._field[key] as TaintCarrier
  }
  if (obj.value && typeof obj.value === 'object' && Object.prototype.hasOwnProperty.call(obj.value, key)) {
    return obj.value[key] as TaintCarrier
  }
  return undefined
}

/**
 * 从 ObjectExpression AST 中读取具名属性表达式
 * @param objExpr - 对象字面量节点
 * @param propName - 属性名
 * @returns {Node | undefined} 属性值表达式
 */
function readObjectExprProp(objExpr: Node | undefined, propName: string): Node | undefined {
  if (!isObjectExprNode(objExpr)) return undefined
  const props = (objExpr as unknown as { properties?: Array<{ key?: Node; value?: Node }> }).properties
  if (!Array.isArray(props)) return undefined
  const matched = props.find((prop) => extractPropertyKeyName(prop?.key) === propName)
  return matched?.value
}

/**
 * 提取位置参数数组
 * @param node - 调用表达式
 * @param callInfo - 调用参数信息
 * @returns {CallArgEntry[]} 归一化参数列表
 */
function extractPositionalArgs(node: CallExpression, callInfo: CallInfo | undefined): CallArgEntry[] {
  const astArgs = Array.isArray(node.arguments) ? node.arguments : []
  const rawArgs = (callInfo as { callArgs?: { args?: CallArgEntry[] } } | undefined)?.callArgs?.args ?? []
  const count = Math.max(astArgs.length, rawArgs.length)
  const result: CallArgEntry[] = []
  for (let i = 0; i < count; i++) {
    const matched = rawArgs.find((entry) => entry.index === i) ?? rawArgs[i]
    result.push({
      index: i,
      value: matched?.value,
      node: astArgs[i] ?? (matched?.node as Node | undefined),
    })
  }
  return result
}

/**
 * 解析调用点接收者与方法名称
 * @param callee - 调用表达式 callee
 * @returns {{ receiverName: string; methodName: string }} 接收者与方法名
 */
function parseCalleeNames(callee: Node | undefined): { receiverName: string; methodName: string } {
  if (isIdentifierNode(callee)) {
    return { receiverName: '', methodName: callee.name }
  }
  if (isMemberNode(callee)) {
    const methodName = extractPropertyKeyName(callee.property) ?? ''
    const receiverName = isIdentifierNode(callee.object)
      ? callee.object.name
      : String(AstUtil.prettyPrint(callee.object) || '').trim()
    return { receiverName, methodName }
  }
  return { receiverName: '', methodName: '' }
}

/**
 * 提取常量字符串数组或 `new Set([...])` 字面量内容
 * @param expr - AST 表达式
 * @returns {string[] | undefined} 常量字符串列表
 */
function extractConstantStringCollection(expr: Node | undefined): string[] | undefined {
  if (!expr) return undefined
  if (isNewNode(expr) && isIdentifierNode(expr.callee) && expr.callee.name === 'Set') {
    return extractConstantStringCollection(expr.arguments?.[0])
  }
  if (!isObjectExprNode(expr)) return undefined
  const props = (expr as unknown as { properties?: Array<{ value?: Node }> }).properties ?? []
  const items: string[] = []
  for (const prop of props) {
    if (!isLiteralNode(prop?.value) || typeof prop.value.value !== 'string') return undefined
    items.push(prop.value.value)
  }
  return items
}

/**
 * 展开加法拼接表达式树（仅当局部变量的初始化式本身为加法拼接时才继续向下展开，保留叶层变量名以便守卫匹配）
 * @param expr - 待展开表达式
 * @param bindings - 变量绑定表
 * @param depth - 递归深度
 * @returns {Node[]} 顺序拼接子项
 */
function flattenConcatParts(expr: Node | undefined, bindings: LocalBindings, depth = 0): Node[] {
  if (!expr || depth > 6) return []
  if (isIdentifierNode(expr)) {
    const init = bindings.varInitializers.get(expr.name)
    if (init && init.type === NODE_BINARY && (init as BinaryExpression).operator === '+') {
      return flattenConcatParts(init, bindings, depth + 1)
    }
  }
  if (expr.type === NODE_BINARY && (expr as BinaryExpression).operator === '+') {
    const bin = expr as BinaryExpression
    return [...flattenConcatParts(bin.left, bindings, depth + 1), ...flattenConcatParts(bin.right, bindings, depth + 1)]
  }
  if (isLiteralNode(expr) && expr.value === '') return []
  return [expr]
}

/**
 * 判断表达式是否为数值强转（`Number(x)` / `parseInt(x)` / `parseFloat(x)`）或包裹在 `String(Number(x))` 中
 * @param expr - 待检查表达式
 * @param bindings - 局部变量绑定表
 * @param depth - 递归深度
 * @returns {boolean} 是否经过数值强转净化
 */
function isNumericCoercedExpr(expr: Node | undefined, bindings: LocalBindings, depth = 0): boolean {
  if (!expr || depth > 5) return false
  if (isLiteralNode(expr)) return true
  if (isIdentifierNode(expr)) {
    const init = bindings.varInitializers.get(expr.name)
    return Boolean(init && init !== expr && isNumericCoercedExpr(init, bindings, depth + 1))
  }
  if (!isCallNode(expr)) return false
  const { receiverName, methodName } = parseCalleeNames(expr.callee)
  if ((receiverName === '' || receiverName === 'Number') && NUMERIC_COERCION_CALLS.has(methodName)) {
    return true
  }
  if (receiverName === '' && methodName === 'String' && expr.arguments?.length === 1) {
    return isNumericCoercedExpr(expr.arguments[0], bindings, depth + 1)
  }
  return false
}

/**
 * 提取表达式中的常量字符串值（支持追踪局部常量绑定）
 * @param expr - AST 表达式
 * @param val - 符号值
 * @param bindings - 局部绑定表
 * @returns {string | undefined} 静态已知的常量字符串值
 */
function extractConstantString(
  expr: Node | undefined,
  val: TaintCarrier | undefined,
  bindings: LocalBindings
): string | undefined {
  if (val && detectActiveTaintTag(val)) return undefined
  if (isLiteralNode(expr) && typeof expr.value === 'string') return expr.value
  if (isIdentifierNode(expr)) {
    const init = bindings.varInitializers.get(expr.name)
    if (isLiteralNode(init) && typeof init.value === 'string') return init.value
  }
  if (val && typeof val.raw_value === 'string') {
    return val.raw_value
  }
  return undefined
}

/**
 * 归一化可执行程序名为不含目录前缀与 `.exe` 后缀的小写基名
 * @param binaryPath - 可执行文件路径或名称
 * @returns {string} 归一化后的程序基名
 */
function normalizeBinaryBasename(binaryPath: string): string {
  const normalized = binaryPath.trim().replace(/\\/g, '/')
  const base = normalized.split('/').pop() ?? normalized
  return base.toLowerCase().replace(/\.(exe|cmd|bat)$/i, '')
}

/**
 * 判断标志字符串是否属于 Shell 或脚本解释器的内联代码执行标志
 * @param flag - 命令行参数常量
 * @returns {boolean} 是否为内联代码执行标志
 */
function isInlineExecFlag(flag: string): boolean {
  const lower = flag.trim().toLowerCase()
  return INLINE_EXEC_FLAGS.has(lower) || SHELL_SHORT_EXEC_FLAG_RE.test(lower)
}

/**
 * 判断对象字面量属性键是否为非数值的具名配置键
 * @param key - 属性键节点
 * @returns {boolean} 是否为具名属性键
 */
function isNamedNonIndexPropertyKey(key: Node | undefined): boolean {
  if (isIdentifierNode(key)) return true
  return isLiteralNode(key) && typeof key.value === 'string' && !/^\d+$/.test(key.value)
}

/**
 * 判断运行时对象值是否含有已知子进程配置属性（如 `shell`/`cwd`/`timeout`）
 * @param objVal - 对象符号值
 * @returns {boolean} 是否包含已知配置字段
 */
function hasKnownRuntimeOptionKey(objVal: TaintCarrier | undefined): boolean {
  if (objVal?.vtype !== 'object') return false
  for (const optKey of KNOWN_OPTION_OBJECT_KEYS) {
    if (readObjectField(objVal, optKey) !== undefined) return true
  }
  return false
}

/**
 * 判断参数项是否明确为 `options` 配置对象，而非数组字面量
 * @param arg - 待判定参数项
 * @param bindings - 变量绑定表
 * @returns {boolean} 是否为普通配置选项对象
 */
function isPlainOptionsObjectArg(arg: CallArgEntry | undefined, bindings: LocalBindings): boolean {
  if (!arg) return false
  const rawNode = arg.node
  const targetExpr = isIdentifierNode(rawNode) ? (bindings.varInitializers.get(rawNode.name) ?? rawNode) : rawNode
  if (isObjectExprNode(targetExpr)) {
    const props = (targetExpr as unknown as { properties?: Array<{ key?: Node }> }).properties ?? []
    return props.some((prop) => isNamedNonIndexPropertyKey(prop?.key))
  }
  return hasKnownRuntimeOptionKey(arg.value)
}

/**
 * 判断常量值是否代表开启子进程 `shell` 选项（`true` 或非空字符串路径）
 * @param rawVal - 字面量或运行时原始值
 * @returns {boolean} 是否启用了 shell
 */
function isTruthyShellSetting(rawVal: unknown): boolean {
  return rawVal === true || (typeof rawVal === 'string' && rawVal.trim().length > 0)
}

/**
 * 检查 `options` 参数中是否启用了 `shell` 模式（`{ shell: true }`、`{ shell: '/bin/bash' }` 或受污染的 `shell` 属性）
 * @param optionsArg - options 参数项
 * @param bindings - 变量绑定表
 * @returns {{ enabled: boolean; taintedShellVal?: TaintCarrier }} shell 模式开启状态
 */
function inspectShellOption(
  optionsArg: CallArgEntry | undefined,
  bindings: LocalBindings
): { enabled: boolean; taintedShellVal?: TaintCarrier } {
  if (!optionsArg) return { enabled: false }
  const rawNode = optionsArg.node
  const optExpr = isIdentifierNode(rawNode) ? (bindings.varInitializers.get(rawNode.name) ?? rawNode) : rawNode
  const shellExpr = readObjectExprProp(optExpr, 'shell')
  const shellVal = readObjectField(optionsArg.value, 'shell')

  if (shellVal && detectActiveTaintTag(shellVal)) {
    return { enabled: true, taintedShellVal: shellVal }
  }
  if (isLiteralNode(shellExpr)) {
    return { enabled: isTruthyShellSetting(shellExpr.value) }
  }
  return { enabled: isTruthyShellSetting(shellVal?.raw_value) }
}

/**
 * 将 UAST 数组对象属性键解析为非负整数下标
 * @param key - 属性键节点
 * @returns {number} 数组下标，非数组数值键时返回 -1
 */
function parseNumericArrayKey(key: Node | undefined): number {
  if (!isLiteralNode(key)) return -1
  if (typeof key.value === 'number' && Number.isInteger(key.value) && key.value >= 0) {
    return key.value
  }
  if (typeof key.value === 'string' && /^\d+$/.test(key.value)) {
    return Number(key.value)
  }
  return -1
}

/**
 * 从 UAST 数值键 `ObjectExpression` 中提取有序数组元素
 * @param objExpr - 数值键 ObjectExpression
 * @param containerVal - 数组容器符号值
 * @returns {ArrayElementItem[] | undefined} 离散元素数组
 */
function extractElementsFromNumericObjectExpr(
  objExpr: ObjectExpression,
  containerVal: TaintCarrier | undefined
): ArrayElementItem[] | undefined {
  const props = (objExpr as unknown as { properties?: Array<{ key?: Node; value?: Node }> }).properties ?? []
  const indexed: Array<{ idx: number; expr: Node | undefined }> = []
  for (const prop of props) {
    const idx = parseNumericArrayKey(prop?.key)
    if (idx < 0) return undefined
    indexed.push({ idx, expr: prop?.value })
  }
  indexed.sort((a, b) => a.idx - b.idx)
  return indexed.map((item) => ({
    expr: item.expr,
    value: readObjectField(containerVal, String(item.idx)),
  }))
}

/**
 * 从数组参数中按序提取离散元素列表
 * @param argsArg - `args` 参数项
 * @param bindings - 变量绑定表
 * @returns {ArrayElementItem[] | undefined} 若可解析为离散数组元素则返回有序列表
 */
function extractDiscreteArrayElements(
  argsArg: CallArgEntry | undefined,
  bindings: LocalBindings
): ArrayElementItem[] | undefined {
  if (!argsArg) return []
  const rawNode = argsArg.node
  const arrExpr = isIdentifierNode(rawNode) ? (bindings.varInitializers.get(rawNode.name) ?? rawNode) : rawNode
  if (isObjectExprNode(arrExpr)) {
    return extractElementsFromNumericObjectExpr(arrExpr, argsArg.value)
  }
  const tupleElements = (arrExpr as unknown as { elements?: Node[] } | undefined)?.elements
  if (Array.isArray(tupleElements)) {
    return tupleElements.map((elem, idx) => ({
      expr: elem,
      value: readObjectField(argsArg.value, String(idx)),
    }))
  }
  return undefined
}

/**
 * 判断语句是否为无条件控制流退出语句（`return` / `throw` / `break` / `continue`）
 * @param stmt - 语句节点
 * @returns {boolean} 是否无条件退出当前块
 */
function isUnconditionalExitStmt(stmt: BaseNode | undefined): boolean {
  if (!stmt) return false
  if (EXIT_STMT_TYPES.has(stmt.type)) return true
  if (stmt.type === NODE_SCOPED) {
    const { body } = stmt as unknown as { body?: BaseNode[] }
    return Array.isArray(body) && body.some((item) => isUnconditionalExitStmt(item))
  }
  if (stmt.type === NODE_SEQUENCE) {
    const exprs = (stmt as unknown as { expressions?: BaseNode[] }).expressions
    return Array.isArray(exprs) && exprs.some((item) => isUnconditionalExitStmt(item))
  }
  if (stmt.type === NODE_IF) {
    const ifNode = stmt as IfStatement
    return isUnconditionalExitStmt(ifNode.consequent) && isUnconditionalExitStmt(ifNode.alternative ?? undefined)
  }
  return false
}

/**
 * 回溯父节点映射表构建从 root 到 target 的 AST 祖先链
 * @param target - 目标调用节点
 * @param parentMap - 子节点到父 AST 节点的映射表
 * @returns {BaseNode[]} 从外包根到 target 的节点数组
 */
function reconstructAstSpine(target: BaseNode, parentMap: Map<BaseNode, BaseNode>): BaseNode[] {
  const chain: BaseNode[] = [target]
  let cur: BaseNode | undefined = parentMap.get(target)
  while (cur) {
    chain.push(cur)
    cur = parentMap.get(cur)
  }
  chain.reverse()
  return chain
}

/**
 * 将当前记录或数组中的直接子对象入栈，并在遇到具名 AST 节点时登记父指针
 * @param container - 当前扫描的记录或数组
 * @param currentAstParent - 当前最近的外层 AST 节点
 * @param stack - 待扫描栈
 * @param parentMap - 父指针映射
 */
function enqueueSpineChildren(
  container: unknown,
  currentAstParent: BaseNode,
  stack: Array<{ item: unknown; astParent: BaseNode }>,
  parentMap: Map<BaseNode, BaseNode>
): void {
  if (Array.isArray(container)) {
    for (const child of container) {
      if (child && typeof child === 'object') {
        stack.push({ item: child, astParent: currentAstParent })
      }
    }
    return
  }
  const rec = container as Record<string, unknown>
  for (const [key, val] of Object.entries(rec)) {
    if (AST_SKIP_KEYS.has(key) || !val || typeof val !== 'object') continue
    const childRec = val as Record<string, unknown>
    if (typeof childRec.type === 'string' && !parentMap.has(val as BaseNode)) {
      parentMap.set(val as BaseNode, currentAstParent)
    }
    stack.push({ item: val, astParent: currentAstParent })
  }
}

/**
 * 判断运行期对象是否为具名 UAST 节点（非数组且具有字符串 `type` 字段）
 * @param item - 待检查对象
 * @returns {boolean} 是否为 UAST 节点
 */
function isNamedAstRecord(item: unknown): item is BaseNode {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return false
  return typeof (item as { type?: unknown }).type === 'string'
}

/**
 * 处理祖先搜索栈中的单个候选节点并决定是否匹配成功或继续扩展子节点
 * @param item - 当前候选节点
 * @param astParent - 外层父 AST 节点
 * @param root - 搜索起始根节点
 * @param target - 搜索目标节点
 * @param stack - 待访问栈
 * @param parentMap - 父指针映射表
 * @returns {boolean} 是否已命中 target
 */
function expandSpineCandidate(
  item: object,
  astParent: BaseNode,
  root: BaseNode,
  target: BaseNode,
  stack: Array<{ item: unknown; astParent: BaseNode }>,
  parentMap: Map<BaseNode, BaseNode>
): boolean {
  const isNestedAst = isNamedAstRecord(item) && item !== root
  if (isNestedAst && !parentMap.has(item)) {
    parentMap.set(item, astParent)
  }
  if (item === target) return true
  if (isNestedAst && item.type === NODE_FUNC_DEF) return false
  const nextParent = isNamedAstRecord(item) ? item : astParent
  enqueueSpineChildren(item, nextParent, stack, parentMap)
  return false
}

/**
 * 搜索从外包函数或编译单元到目标调用节点的 AST 祖先链
 * @param root - 起始函数或编译单元
 * @param target - 目标调用节点
 * @returns {BaseNode[] | undefined} 祖先路径数组
 */
function findAstSpineToTarget(root: BaseNode | undefined, target: BaseNode): BaseNode[] | undefined {
  if (!root) return undefined
  const parentMap = new Map<BaseNode, BaseNode>()
  const visited = new Set<unknown>()
  const stack: Array<{ item: unknown; astParent: BaseNode }> = [{ item: root, astParent: root }]

  while (stack.length > 0) {
    const { item, astParent } = stack.pop()!
    if (!item || typeof item !== 'object' || visited.has(item)) continue
    visited.add(item)
    if (expandSpineCandidate(item, astParent, root, target, stack, parentMap)) {
      return reconstructAstSpine(target, parentMap)
    }
  }
  return undefined
}

/**
 * 打平 UAST 语句序列中的 `Sequence` 包装节点
 * @param items - 原始语句数组
 * @returns {BaseNode[]} 打平后的语句列表
 */
function flattenStatementList(items: BaseNode[]): BaseNode[] {
  const flat: BaseNode[] = []
  for (const item of items) {
    if (item?.type === NODE_SEQUENCE) {
      const exprs = (item as unknown as { expressions?: BaseNode[] }).expressions
      if (Array.isArray(exprs)) {
        flat.push(...flattenStatementList(exprs))
        continue
      }
    }
    if (item) flat.push(item)
  }
  return flat
}

/**
 * 判断子树是否直接包含祖先链节点
 * @param subtree - 待检查节点
 * @param spineNode - 祖先链节点
 * @returns {boolean} 是否包含
 */
function subtreeContainsNode(subtree: unknown, spineNode: BaseNode): boolean {
  if (!subtree || typeof subtree !== 'object') return false
  if (subtree === spineNode) return true
  if (Array.isArray(subtree)) return subtree.some((item) => subtreeContainsNode(item, spineNode))
  const rec = subtree as Record<string, unknown>
  if (rec.type === NODE_SEQUENCE) return subtreeContainsNode(rec.expressions, spineNode)
  return false
}

/**
 * 提取容器节点内的语句列表
 * @param node - 容器节点
 * @returns {BaseNode[] | undefined} 原始语句数组
 */
function extractContainerStatements(node: BaseNode): BaseNode[] | undefined {
  if (node.type === NODE_SCOPED) return (node as unknown as { body?: BaseNode[] }).body
  if (node.type === NODE_COMPILE_UNIT) return (node as CompileUnit).body
  if (node.type === NODE_SEQUENCE) return (node as unknown as { expressions?: BaseNode[] }).expressions
  return undefined
}

/**
 * 从外包 `IfStatement` 提取分支条件极性
 * @param ifStmt - IfStatement 节点
 * @param nextSpineNode - 祖先链下一跳节点
 * @returns {DominatingGuard | undefined} 命中的分支守卫
 */
function extractEnclosingIfGuard(ifStmt: IfStatement, nextSpineNode: BaseNode): DominatingGuard | undefined {
  if (ifStmt.consequent === nextSpineNode || subtreeContainsNode(ifStmt.consequent, nextSpineNode)) {
    return { cond: ifStmt.test, whenTrue: true }
  }
  if (
    ifStmt.alternative &&
    (ifStmt.alternative === nextSpineNode || subtreeContainsNode(ifStmt.alternative, nextSpineNode))
  ) {
    return { cond: ifStmt.test, whenTrue: false }
  }
  return undefined
}

/**
 * 从先序早退 `IfStatement` 语句提取取反守卫条件
 * @param stmts - 同级语句列表
 * @param limit - 扫描上界
 * @returns {DominatingGuard[]} 早退守卫列表
 */
function extractPrecedingEarlyExitGuards(stmts: BaseNode[], limit: number): DominatingGuard[] {
  const guards: DominatingGuard[] = []
  for (let j = 0; j < limit; j++) {
    const sibling = stmts[j]
    if (sibling.type !== NODE_IF) continue
    const ifSib = sibling as IfStatement
    const thenExits = isUnconditionalExitStmt(ifSib.consequent)
    const elseExits = isUnconditionalExitStmt(ifSib.alternative ?? undefined)
    if (thenExits && !elseExits) {
      guards.push({ cond: ifSib.test, whenTrue: false })
    } else if (!thenExits && elseExits) {
      guards.push({ cond: ifSib.test, whenTrue: true })
    }
  }
  return guards
}

/**
 * 收集在 sink 处必然成立的所有支配条件
 * @param spine - AST 祖先链
 * @returns {DominatingGuard[]} 支配条件数组
 */
function collectDominatingConditions(spine: BaseNode[]): DominatingGuard[] {
  const guards: DominatingGuard[] = []
  for (let i = 0; i < spine.length - 1; i++) {
    const curr = spine[i]
    const next = spine[i + 1]
    if (curr.type === NODE_IF) {
      const branchGuard = extractEnclosingIfGuard(curr as IfStatement, next)
      if (branchGuard) guards.push(branchGuard)
      continue
    }
    const rawList = extractContainerStatements(curr)
    if (!Array.isArray(rawList)) continue
    const stmts = flattenStatementList(rawList)
    const idx = stmts.findIndex((s) => s === next || spine.includes(s))
    const limit = idx >= 0 ? idx : stmts.length
    guards.push(...extractPrecedingEarlyExitGuards(stmts, limit))
  }
  return guards
}

/**
 * 记录单个变量名与其初始化表达式及常量白名单集合
 * @param bindings - 局部绑定表
 * @param name - 变量名
 * @param rhs - 初始化表达式
 */
function recordSingleVarBinding(bindings: LocalBindings, name: string, rhs: Node | undefined): void {
  if (!name || !rhs) return
  bindings.varInitializers.set(name, rhs)
  const collection = extractConstantStringCollection(rhs)
  if (collection) {
    bindings.allowlistLiterals.set(name, collection)
  }
}

/**
 * 从单个 AST 记录节点提取变量声明或赋值绑定
 * @param bindings - 局部绑定表
 * @param rec - AST 记录对象
 */
function extractVarBindingFromRecord(bindings: LocalBindings, rec: Record<string, unknown>): void {
  if (rec.type === NODE_VAR_DECL) {
    const decl = rec as unknown as VariableDeclaration
    if (isIdentifierNode(decl.id) && decl.init) {
      recordSingleVarBinding(bindings, decl.id.name, decl.init)
    }
  } else if (rec.type === NODE_ASSIGN) {
    const assign = rec as unknown as AssignmentExpression
    if (isIdentifierNode(assign.left) && assign.right) {
      recordSingleVarBinding(bindings, assign.left.name, assign.right)
    }
  }
}

/**
 * 将记录节点的子对象压入遍历栈
 * @param rec - AST 记录对象
 * @param stack - 遍历栈
 */
function pushChildObjectsToStack(rec: Record<string, unknown>, stack: unknown[]): void {
  for (const [k, v] of Object.entries(rec)) {
    if (!AST_SKIP_KEYS.has(k) && v && typeof v === 'object') {
      stack.push(v)
    }
  }
}

/**
 * 扫描单个作用域中位于 `sinkLine` 之前的变量声明与赋值（跳过嵌套子函数）
 * @param bindings - 绑定表
 * @param root - 作用域根节点
 * @param sinkLine - 行号上界
 */
function scanScopeForVarBindings(bindings: LocalBindings, root: BaseNode | undefined, sinkLine: number): void {
  if (!root) return
  const stack: unknown[] = [root]
  const visited = new Set<unknown>()
  while (stack.length > 0) {
    const cur = stack.pop()
    if (!cur || typeof cur !== 'object' || visited.has(cur)) continue
    visited.add(cur)
    if (Array.isArray(cur)) {
      stack.push(...cur)
      continue
    }
    const rec = cur as Record<string, unknown>
    if (cur !== root && rec.type === NODE_FUNC_DEF) continue
    const line = (rec.loc as BaseNode['loc'] | undefined)?.start?.line ?? 0
    if (sinkLine > 0 && line > sinkLine) continue
    extractVarBindingFromRecord(bindings, rec)
    pushChildObjectsToStack(rec, stack)
  }
}

/**
 * 收集编译单元与当前函数在 `sinkLine` 之前的局部变量绑定与常量白名单集合
 * @param unitAst - 编译单元 AST
 * @param funcAst - 外包函数 AST
 * @param sinkLine - sink 调用行号
 * @returns {LocalBindings} 局部绑定表
 */
function collectLocalBindings(
  unitAst: CompileUnit | undefined,
  funcAst: BaseNode | undefined,
  sinkLine: number
): LocalBindings {
  const bindings: LocalBindings = {
    varInitializers: new Map(),
    allowlistLiterals: new Map(),
  }
  scanScopeForVarBindings(bindings, unitAst, sinkLine)
  if (funcAst && funcAst !== unitAst) {
    scanScopeForVarBindings(bindings, funcAst, sinkLine)
  }
  return bindings
}

/**
 * 收集目标表达式及其正反向局部赋值溯源涉及的所有等价标识符与成员访问文本集合
 * @param expr - 待分析的参数表达式
 * @param bindings - 变量绑定表
 * @returns {Set<string>} 等价变量与成员访问文本集合
 */
function collectTargetAliasTexts(expr: Node | undefined, bindings: LocalBindings): Set<string> {
  const aliases = new Set<string>()
  let cur = expr
  let depth = 0
  while (cur && depth < 5) {
    const text = String(AstUtil.prettyPrint(cur) || '').trim()
    if (text) aliases.add(text)
    if (!isIdentifierNode(cur)) break
    aliases.add(cur.name)
    const next = bindings.varInitializers.get(cur.name)
    if (!next || next === cur) break
    cur = next
    depth += 1
  }
  for (const [varName, rhs] of bindings.varInitializers.entries()) {
    const rhsText = String(AstUtil.prettyPrint(rhs) || '').trim()
    if (rhsText && aliases.has(rhsText)) {
      aliases.add(varName)
    }
  }
  return aliases
}

/**
 * 判断节点是否命中目标变量别名集合
 * @param node - 待检查表达式
 * @param aliases - 目标变量别名集合
 * @returns {boolean} 是否指向同一受控输入值
 */
function matchesTargetAlias(node: Node | undefined, aliases: Set<string>): boolean {
  if (!node || aliases.size === 0) return false
  if (isIdentifierNode(node) && aliases.has(node.name)) return true
  const text = String(AstUtil.prettyPrint(node) || '').trim()
  return Boolean(text && aliases.has(text))
}

/**
 * 判断表达式是否为读取目标变量首字符（`arg[0]`、`arg.charAt(0)` 或 `arg.at(0)`）
 * @param expr - 待检查表达式
 * @param aliases - 目标变量别名集合
 * @returns {boolean} 是否为首字符读取表达式
 */
function isFirstCharAccessExpr(expr: Node, aliases: Set<string>): boolean {
  if (isMemberNode(expr) && matchesTargetAlias(expr.object, aliases)) {
    return isLiteralNode(expr.property) && Number(expr.property.value) === 0
  }
  if (!isCallNode(expr) || !isMemberNode(expr.callee)) return false
  const method = extractPropertyKeyName(expr.callee.property) ?? ''
  const arg0 = expr.arguments?.[0]
  const isCharMethod = method === 'charAt' || method === 'at'
  return (
    isCharMethod && matchesTargetAlias(expr.callee.object, aliases) && isLiteralNode(arg0) && Number(arg0.value) === 0
  )
}

/**
 * 评估正向相等断言（如 `arg === 'status'`）对目标参数的白名单守卫事实
 * @param bin - 二元比较表达式
 * @param aliases - 目标变量别名集合
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluatePositiveArgEquality(bin: BinaryExpression, aliases: Set<string>): ArgGuardFacts {
  let other: Node | undefined
  if (matchesTargetAlias(bin.left, aliases)) {
    other = bin.right
  } else if (matchesTargetAlias(bin.right, aliases)) {
    other = bin.left
  }
  if (other && isLiteralNode(other) && typeof other.value === 'string') {
    return { isStrictAllowlisted: true, cannotStartWithDash: !other.value.startsWith('-') }
  }
  return EMPTY_ARG_FACTS
}

/**
 * 评估不等断言（如 `arg[0] !== '-'`）是否排除了前导连字符
 * @param bin - 二元比较表达式
 * @param aliases - 目标变量别名集合
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluateNegativeDashCharCheck(bin: BinaryExpression, aliases: Set<string>): ArgGuardFacts {
  const leftIsZeroChar = isFirstCharAccessExpr(bin.left, aliases) && isLiteralNode(bin.right) && bin.right.value === '-'
  const rightIsZeroChar = isFirstCharAccessExpr(bin.right, aliases) && isLiteralNode(bin.left) && bin.left.value === '-'
  if (leftIsZeroChar || rightIsZeroChar) {
    return { isStrictAllowlisted: false, cannotStartWithDash: true }
  }
  return EMPTY_ARG_FACTS
}

/**
 * 评估二元相等/不等条件对目标参数提供的白名单或首字符非连字符守卫事实
 * @param bin - 二元表达式
 * @param aliases - 目标变量别名集合
 * @param whenTrue - 条件极性
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluateBinaryArgGuard(bin: BinaryExpression, aliases: Set<string>, whenTrue: boolean): ArgGuardFacts {
  const isEq = bin.operator === '===' || bin.operator === '=='
  const isNeq = bin.operator === '!==' || bin.operator === '!='
  if (!isEq && !isNeq) return EMPTY_ARG_FACTS
  const effectiveEq = (isEq && whenTrue) || (isNeq && !whenTrue)
  return effectiveEq ? evaluatePositiveArgEquality(bin, aliases) : evaluateNegativeDashCharCheck(bin, aliases)
}

/**
 * 评估 `arg.startsWith(prefix)` 在给定极性下是否排除了前导 `-` 注入
 * @param prefixArg - `startsWith` 的首参节点
 * @param whenTrue - 条件极性
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluateStartsWithPrefixFact(prefixArg: Node | undefined, whenTrue: boolean): ArgGuardFacts {
  if (!isLiteralNode(prefixArg) || typeof prefixArg.value !== 'string') return EMPTY_ARG_FACTS
  const prefix = prefixArg.value
  const blocksDash = (!whenTrue && prefix === '-') || (whenTrue && prefix.length > 0 && !prefix.startsWith('-'))
  return { isStrictAllowlisted: false, cannotStartWithDash: blocksDash }
}

/**
 * 评估白名单集合成员检查（`ALLOWED.includes(arg)` / `ALLOWED.has(arg)`）提供的参数守卫事实
 * @param receiver - 集合接收者节点
 * @param aliases - 目标变量别名集合
 * @param bindings - 局部绑定表
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluateAllowlistMembershipFact(receiver: Node, aliases: Set<string>, bindings: LocalBindings): ArgGuardFacts {
  if (matchesTargetAlias(receiver, aliases)) return EMPTY_ARG_FACTS
  const items =
    extractConstantStringCollection(receiver) ??
    (isIdentifierNode(receiver) ? bindings.allowlistLiterals.get(receiver.name) : undefined)
  if (!Array.isArray(items) && !isIdentifierNode(receiver)) return EMPTY_ARG_FACTS
  const noDashItems = Array.isArray(items) ? items.every((item) => !item.startsWith('-')) : true
  return { isStrictAllowlisted: true, cannotStartWithDash: noDashItems }
}

/**
 * 评估函数调用条件（如 `arg.startsWith('-')`、`arg.startsWith('https://')`、`ALLOWED.includes(arg)`）提供的守卫事实
 * @param callExpr - 调用表达式
 * @param aliases - 目标变量别名集合
 * @param bindings - 局部绑定表
 * @param whenTrue - 条件极性
 * @returns {ArgGuardFacts} 守卫事实
 */
function evaluateCallArgGuard(
  callExpr: CallExpression,
  aliases: Set<string>,
  bindings: LocalBindings,
  whenTrue: boolean
): ArgGuardFacts {
  if (!isMemberNode(callExpr.callee)) {
    const calleeName = isIdentifierNode(callExpr.callee) ? callExpr.callee.name : ''
    const isNumericGuard =
      whenTrue && NUMERIC_COERCION_CALLS.has(calleeName) && matchesTargetAlias(callExpr.arguments?.[0], aliases)
    return isNumericGuard ? { isStrictAllowlisted: true, cannotStartWithDash: true } : EMPTY_ARG_FACTS
  }

  const method = extractPropertyKeyName(callExpr.callee.property) ?? ''
  const receiver = callExpr.callee.object
  const arg0 = callExpr.arguments?.[0]

  if (method === 'startsWith' && matchesTargetAlias(receiver, aliases)) {
    return evaluateStartsWithPrefixFact(arg0, whenTrue)
  }
  if (whenTrue && (method === 'includes' || method === 'has') && matchesTargetAlias(arg0, aliases)) {
    return evaluateAllowlistMembershipFact(receiver, aliases, bindings)
  }
  return EMPTY_ARG_FACTS
}

/**
 * 合并逻辑与/逻辑或两侧子式的参数守卫事实
 * @param left - 左子式事实
 * @param right - 右子式事实
 * @param isConjunctive - 当前极性下是否为合取
 * @returns {ArgGuardFacts} 合并后的守卫事实
 */
function mergeLogicalArgFacts(left: ArgGuardFacts, right: ArgGuardFacts, isConjunctive: boolean): ArgGuardFacts {
  if (isConjunctive) {
    return {
      isStrictAllowlisted: left.isStrictAllowlisted || right.isStrictAllowlisted,
      cannotStartWithDash: left.cannotStartWithDash || right.cannotStartWithDash,
    }
  }
  return {
    isStrictAllowlisted: left.isStrictAllowlisted && right.isStrictAllowlisted,
    cannotStartWithDash: left.cannotStartWithDash && right.cannotStartWithDash,
  }
}

/**
 * 基于德摩根定律递归提取布尔条件在 `whenTrue` 极性下对目标参数蕴含的守卫事实
 * @param cond - 条件表达式
 * @param aliases - 目标变量别名集合
 * @param bindings - 局部绑定表
 * @param whenTrue - 条件极性
 * @returns {ArgGuardFacts} 证明成立的参数守卫事实
 */
function extractArgFactsFromCondition(
  cond: Node | undefined,
  aliases: Set<string>,
  bindings: LocalBindings,
  whenTrue: boolean
): ArgGuardFacts {
  if (!cond || aliases.size === 0) return EMPTY_ARG_FACTS
  if (cond.type === NODE_UNARY && (cond as UnaryExpression).operator === '!') {
    return extractArgFactsFromCondition((cond as UnaryExpression).argument, aliases, bindings, !whenTrue)
  }
  if (cond.type === NODE_BINARY) {
    const bin = cond as BinaryExpression
    if (bin.operator === '&&' || bin.operator === '||') {
      const left = extractArgFactsFromCondition(bin.left, aliases, bindings, whenTrue)
      const right = extractArgFactsFromCondition(bin.right, aliases, bindings, whenTrue)
      const isConjunctive = (bin.operator === '&&' && whenTrue) || (bin.operator === '||' && !whenTrue)
      return mergeLogicalArgFacts(left, right, isConjunctive)
    }
    return evaluateBinaryArgGuard(bin, aliases, whenTrue)
  }
  if (isCallNode(cond)) {
    return evaluateCallArgGuard(cond, aliases, bindings, whenTrue)
  }
  return EMPTY_ARG_FACTS
}

/**
 * 识别直接匹配的子进程函数名与接收者类型
 * @param receiverName - 接收者名称
 * @param methodName - 方法名
 * @returns {SinkClassification | undefined} 命中的子进程调用分类
 */
function matchStaticChildProcessSink(receiverName: string, methodName: string): SinkClassification | undefined {
  if (CHILD_PROCESS_RECEIVERS.has(receiverName) && SHELL_COMMAND_FUNCTIONS.has(methodName)) {
    return { kind: 'shell', sinkRule: receiverName ? `${receiverName}.${methodName}` : methodName }
  }
  const isExecaCmd = receiverName === 'execa' && (methodName === 'command' || methodName === 'commandSync')
  const isShellJs = receiverName === 'shelljs' && methodName === 'exec'
  if (isExecaCmd || isShellJs) {
    return { kind: 'shell', sinkRule: `${receiverName}.${methodName}` }
  }
  if (CHILD_PROCESS_RECEIVERS.has(receiverName) && STRUCTURED_EXEC_FUNCTIONS.has(methodName)) {
    return { kind: 'structured', sinkRule: receiverName ? `${receiverName}.${methodName}` : methodName }
  }
  if (receiverName === 'crossSpawn' && methodName === 'sync') {
    return { kind: 'structured', sinkRule: 'crossSpawn.sync' }
  }
  return undefined
}

/**
 * 从调用栈帧中定位覆盖指定源文件与行号的最内层函数 AST 节点
 * @param frames - 调用栈帧列表
 * @param node - 目标调用节点
 * @returns {BaseNode | undefined} 命中的外包函数节点
 */
function findEnclosingAstFromCallstack(frames: CallstackFrameLike[], node: BaseNode): BaseNode | undefined {
  const targetFile = node.loc?.sourcefile
  const targetLine = node.loc?.start?.line ?? 0
  for (let i = frames.length - 1; i >= 0; i--) {
    const candidate = frames[i]?.ast?.fdef ?? frames[i]?.ast?.node
    const loc = candidate?.loc
    if (!candidate || !loc) continue
    const sameFile = !targetFile || !loc.sourcefile || loc.sourcefile === targetFile
    const inRange = targetLine >= (loc.start?.line ?? 0) && targetLine <= (loc.end?.line ?? 0)
    if (sameFile && inRange) return candidate
  }
  return undefined
}

/**
 * JavaScript / TypeScript Shell 标志与 CLI 选项注入污点检查器（CWE-78 / CWE-88）
 */
class JsCmdOptionTaintChecker extends JsTaintChecker {
  private readonly reportedKeys = new Set<string>()

  /**
   * 构造命令与参数选项注入检查器并注入默认输入源
   * @param resultManager - 结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = CHECKER_DESC
    this.ensureDefaultTaintSources()
  }

  /**
   * 初始化内置默认 Web / CLI 污点源配置
   */
  private ensureDefaultTaintSources(): void {
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const existing: Array<{ path?: string; scopeFile?: string; scopeFunc?: string }> = Array.isArray(
      this.checkerRuleConfigContent.sources.TaintSource
    )
      ? this.checkerRuleConfigContent.sources.TaintSource
      : []
    const seen = new Set(existing.map((item) => item?.path).filter(Boolean))
    for (const srcPath of DEFAULT_SOURCE_PATHS) {
      if (!seen.has(srcPath)) {
        existing.push({ path: srcPath, scopeFile: 'all', scopeFunc: 'all' })
      }
    }
    this.checkerRuleConfigContent.sources.TaintSource = existing
    this.sourceScope = { complete: false, value: [], fillLineValues: [] }
    CommonUtil.initSourceScope(this.sourceScope, existing)
  }

  /**
   * 分析启动钩子：清空已报告缓存并准备入口点
   * @param analyzer - 分析器实例
   * @param scope - 作用域
   * @param node - AST 节点
   * @param state - 执行状态
   * @param info - 附加信息
   */
  triggerAtStartOfAnalyze(analyzer: AnalyzerLike, scope: unknown, node: unknown, state: unknown, info: unknown): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    this.reportedKeys.clear()
    this.entryPoints = []
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  /**
   * 成员访问钩子：确保 `req.*`、`request.*`、`ctx.*`、`process.argv[...]` 等属性读取稳定携带污点源标记
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - MemberAccess 节点
   * @param state - 执行状态
   * @param info - 成员访问结果信息
   */
  triggerAtMemberAccess(
    analyzer: unknown,
    scope: unknown,
    node: MemberAccess,
    state: unknown,
    info: MemberEvalInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    super.triggerAtMemberAccess(analyzer, scope, node, state, info)
    const res = info?.res
    if (!res || detectActiveTaintTag(res)) return
    const printed = String(AstUtil.prettyPrint(node) || '').trim()
    const matched = DEFAULT_SOURCE_PATHS.some(
      (src) => printed === src || printed.startsWith(`${src}.`) || printed.startsWith(`${src}[`)
    )
    if (matched) {
      IntroduceTaint.markTaintSource(res, { path: node, kind: TAINT_TAG_PRIMARY })
    }
  }

  /**
   * 函数调用后钩子：处理 `Number`/`parseInt`/`parseFloat` 数值强转净化、`process.argv.slice` 派生污点以及 `util.promisify` 包装映射
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param state - 执行状态
   * @param info - 调用返回信息
   */
  triggerAtFunctionCallAfter(
    analyzer: unknown,
    scope: unknown,
    node: CallExpression,
    state: unknown,
    info: CallAfterInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const ret = info?.ret
    if (!ret) return

    const { receiverName, methodName } = parseCalleeNames(node.callee)
    if ((receiverName === '' || receiverName === 'Number') && NUMERIC_COERCION_CALLS.has(methodName)) {
      this.markValueNumericSanitized(ret)
      return
    }
    if (receiverName === '' && methodName === 'String') {
      const firstArgVal = extractPositionalArgs(node, info.callInfo)[0]?.value
      if (firstArgVal?.misc_?.cmdNumericSanitized === true) {
        this.markValueNumericSanitized(ret)
      }
      return
    }
    if (receiverName === 'process.argv' && (methodName === 'slice' || methodName === 'at')) {
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_PRIMARY })
      return
    }
    if ((receiverName === '' || receiverName === 'util') && methodName === 'promisify') {
      this.recordPromisifiedTarget(node.arguments?.[0], ret)
    }
  }

  /**
   * 函数调用前钩子：区分 Shell 字符串执行（CWE-78）、结构化子进程危险模式（CWE-78）与 CLI 参数选项注入（CWE-88）
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @param state - 执行状态
   * @param info - 调用参数与函数闭包信息
   */
  triggerAtFunctionCallBefore(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    info: CallBeforeInfo
  ): void {
    if (Config.analyzer !== JS_ANALYZER_NAME) return
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(
      (fclos as { object?: unknown } | undefined)?.object,
      node,
      callInfo,
      funcCallArgTaintSource
    )

    const sinkMatch = this.classifyChildProcessCall(scope, node)
    if (sinkMatch) {
      const args = extractPositionalArgs(node, callInfo)
      if (sinkMatch.kind === 'shell') {
        this.checkShellCommandSink(analyzer, scope, node, state, fclos, sinkMatch.sinkRule, args[0])
      } else {
        this.checkStructuredProcessSink(analyzer, scope, node, state, fclos, sinkMatch.sinkRule, args)
      }
      return
    }
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * 将返回值标记为已经过数值强转净化并清除底层污点
   * @param target - 目标返回值符号
   */
  private markValueNumericSanitized(target: TaintCarrier): void {
    target.misc_ = { ...(target.misc_ || {}), cmdNumericSanitized: true }
    target.taint?.clear?.()
  }

  /**
   * 在 `util.promisify(fn)` 返回值上记录被包装的子进程 sink 类别
   * @param targetArg - `promisify` 的首个参数节点
   * @param ret - `promisify` 的返回函数符号
   */
  private recordPromisifiedTarget(targetArg: Node | undefined, ret: TaintCarrier): void {
    const { methodName } = parseCalleeNames(targetArg)
    if (SHELL_COMMAND_FUNCTIONS.has(methodName)) {
      ret.misc_ = { ...(ret.misc_ || {}), promisifiedCmdKind: 'shell' }
    } else if (STRUCTURED_EXEC_FUNCTIONS.has(methodName)) {
      ret.misc_ = { ...(ret.misc_ || {}), promisifiedCmdKind: 'structured' }
    }
  }

  /**
   * 识别当前调用是否属于 Shell 命令执行类或结构化子进程调用类 sink
   * @param scope - 当前作用域
   * @param node - CallExpression 节点
   * @returns {SinkClassification | undefined} 命中的子进程调用分类
   */
  private classifyChildProcessCall(scope: unknown, node: CallExpression): SinkClassification | undefined {
    if (isIdentifierNode(node.callee)) {
      const calleeVal = this.lookupScopeIdentifierValue(scope, node.callee)
      const promisifiedKind = calleeVal?.misc_?.promisifiedCmdKind
      if (promisifiedKind === 'shell' || promisifiedKind === 'structured') {
        return { kind: promisifiedKind, sinkRule: node.callee.name }
      }
    }
    const { receiverName, methodName } = parseCalleeNames(node.callee)
    return matchStaticChildProcessSink(receiverName, methodName)
  }

  /**
   * 检测直接启动 Shell 的命令执行调用（`exec` / `execSync` / `execaCommand`）：排除数值强转与严格白名单相等守卫后上报 CWE-78
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - 调用节点
   * @param state - 执行状态
   * @param fclos - 被调闭包
   * @param sinkRule - sink 规则名
   * @param cmdArg - `arg[0]` 命令字符串参数
   */
  private checkShellCommandSink(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    fclos: TaintCarrier | undefined,
    sinkRule: string,
    cmdArg: CallArgEntry | undefined
  ): void {
    const taintTag = detectActiveTaintTag(cmdArg?.value)
    if (!taintTag || !cmdArg?.value) return

    const ctx = this.buildCheckContext(analyzer, scope, node, state, fclos, sinkRule)
    if (this.isCommandExprSanitizedForShell(cmdArg.node, ctx.bindings, ctx.dominating)) return
    this.emitFinding(ctx, cmdArg.value, taintTag, SINK_ATTR_CWE78)
  }

  /**
   * 构建单次 sink 检查所需的上下文（局部绑定表与支配守卫条件）
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - 调用节点
   * @param state - 执行状态
   * @param fclos - 函数闭包
   * @param sinkRule - sink 规则名
   * @returns {StructuredCheckContext} 检查上下文
   */
  private buildCheckContext(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    fclos: TaintCarrier | undefined,
    sinkRule: string
  ): StructuredCheckContext {
    const unitAst = this.findCompileUnit(analyzer, node)
    const funcAst = this.findEnclosingFuncOrUnit(analyzer, node, state)
    const bindings = collectLocalBindings(unitAst, funcAst, node.loc?.start?.line ?? 0)
    const spine = findAstSpineToTarget(funcAst, node)
    const dominating = spine ? collectDominatingConditions(spine) : []
    return { scope, node, state, fclos, sinkRule, bindings, dominating }
  }

  /**
   * 检测结构化子进程调用（`spawn` / `execFile` / `fork` / `execa`）的四类风险模式（CWE-78 与 CWE-88）
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param node - 调用节点
   * @param state - 执行状态
   * @param fclos - 被调闭包
   * @param sinkRule - sink 规则名
   * @param args - 位置参数数组
   */
  private checkStructuredProcessSink(
    analyzer: AnalyzerLike,
    scope: unknown,
    node: CallExpression,
    state: EvalStateLike,
    fclos: TaintCarrier | undefined,
    sinkRule: string,
    args: CallArgEntry[]
  ): void {
    const fileArg = args[0]
    if (!fileArg) return

    const ctx = this.buildCheckContext(analyzer, scope, node, state, fclos, sinkRule)
    const secondIsOptions = isPlainOptionsObjectArg(args[1], ctx.bindings)
    const argsArg = secondIsOptions ? undefined : args[1]
    const optionsArg = secondIsOptions ? args[1] : args[2]

    // 模式 1：可执行二进制路径 arg[0] 受污染（CVE-2025-49596 模式） -> CWE-78
    if (this.tryReportTaintedBinary(ctx, fileArg)) return

    // 模式 2：options.shell 开启（true 或自定义 shell 路径）且参数受污染 -> CWE-78
    const discreteItems = extractDiscreteArrayElements(argsArg, ctx.bindings)
    if (this.tryReportShellOptionMode(ctx, argsArg, optionsArg, discreteItems)) return

    // 模式 3：Shell / 脚本解释器配合内联执行标志（如 bash -c、cmd /c、node -e、python3 -c） -> CWE-78
    const constBinary = extractConstantString(fileArg.node, fileArg.value, ctx.bindings)
    const binaryBase = constBinary ? normalizeBinaryBasename(constBinary) : ''
    if (
      binaryBase &&
      SHELL_INTERPRETER_BINARIES.has(binaryBase) &&
      discreteItems &&
      this.checkInterpreterInlineExec(ctx, discreteItems)
    ) {
      return
    }

    // 模式 4：安全常量二进制（shell 未开启），检查 CWE-88 CLI 选项注入
    this.checkCliOptionInjection(ctx, argsArg, discreteItems)
  }

  /**
   * 检查结构化子进程的首参（可执行程序）是否受污染并上报 CWE-78
   * @param ctx - 检查上下文
   * @param fileArg - 首参可执行文件项
   * @returns {boolean} 若已检出并处理则返回 true
   */
  private tryReportTaintedBinary(ctx: StructuredCheckContext, fileArg: CallArgEntry): boolean {
    const fileTaintTag = detectActiveTaintTag(fileArg.value)
    if (!fileTaintTag || !fileArg.value) return false
    if (this.isCommandExprSanitizedForShell(fileArg.node, ctx.bindings, ctx.dominating)) return false
    this.emitFinding(ctx, fileArg.value, fileTaintTag, SINK_ATTR_CWE78)
    return true
  }

  /**
   * 检查 `options.shell` 开启模式并在存在污点参数时上报 CWE-78
   * @param ctx - 检查上下文
   * @param argsArg - 参数数组项
   * @param optionsArg - 配置选项项
   * @param discreteItems - 离散参数列表
   * @returns {boolean} 若 `options.shell` 开启（已按 shell 模式处理完毕）则返回 true
   */
  private tryReportShellOptionMode(
    ctx: StructuredCheckContext,
    argsArg: CallArgEntry | undefined,
    optionsArg: CallArgEntry | undefined,
    discreteItems: ArrayElementItem[] | undefined
  ): boolean {
    const shellStatus = inspectShellOption(optionsArg, ctx.bindings)
    if (shellStatus.taintedShellVal) {
      const shellTag = detectActiveTaintTag(shellStatus.taintedShellVal) ?? TAINT_TAG_PRIMARY
      this.emitFinding(ctx, shellStatus.taintedShellVal, shellTag, SINK_ATTR_CWE78)
      return true
    }
    if (!shellStatus.enabled) return false
    this.checkShellEnabledArgs(ctx, argsArg, discreteItems)
    return true
  }

  /**
   * 当 `{ shell: true }` 启用时，检查 `args` 中任何未经数值/白名单净化的污点参数并上报 CWE-78
   * @param ctx - 检查上下文
   * @param argsArg - `args` 参数项
   * @param discreteItems - 离散参数元素列表
   */
  private checkShellEnabledArgs(
    ctx: StructuredCheckContext,
    argsArg: CallArgEntry | undefined,
    discreteItems: ArrayElementItem[] | undefined
  ): void {
    if (discreteItems) {
      for (const item of discreteItems) {
        const tag = detectActiveTaintTag(item.value)
        if (tag && item.value && !this.isCommandExprSanitizedForShell(item.expr, ctx.bindings, ctx.dominating)) {
          this.emitFinding(ctx, item.value, tag, SINK_ATTR_CWE78)
          return
        }
      }
      return
    }
    const wholeTag = detectActiveTaintTag(argsArg?.value)
    if (wholeTag && argsArg?.value) {
      this.emitFinding(ctx, argsArg.value, wholeTag, SINK_ATTR_CWE78)
    }
  }

  /**
   * 检查解释器二进制（`bash`/`sh`/`cmd`/`powershell`/`node`/`python`）是否携带 `-c`/`/c`/`-e` 等标志执行受污染代码
   * @param ctx - 检查上下文
   * @param discreteItems - 离散参数列表
   * @returns {boolean} 若已检出并上报 CWE-78 则返回 true
   */
  private checkInterpreterInlineExec(ctx: StructuredCheckContext, discreteItems: ArrayElementItem[]): boolean {
    let seenExecFlag = false
    for (const item of discreteItems) {
      const constStr = extractConstantString(item.expr, item.value, ctx.bindings)
      if (!seenExecFlag && constStr && isInlineExecFlag(constStr)) {
        seenExecFlag = true
        continue
      }
      if (!seenExecFlag) continue
      const tag = detectActiveTaintTag(item.value)
      if (tag && item.value && !this.isCommandExprSanitizedForShell(item.expr, ctx.bindings, ctx.dominating)) {
        this.emitFinding(ctx, item.value, tag, SINK_ATTR_CWE78)
        return true
      }
    }
    return false
  }

  /**
   * 检查常量可执行程序在 `shell` 关闭时的 CWE-88 参数/选项注入（识别 `'--'` 选项终止符、`!arg.startsWith('-')` 守卫与数值强转抑制误报）
   * @param ctx - 检查上下文
   * @param argsArg - `args` 参数项
   * @param discreteItems - 离散参数列表
   */
  private checkCliOptionInjection(
    ctx: StructuredCheckContext,
    argsArg: CallArgEntry | undefined,
    discreteItems: ArrayElementItem[] | undefined
  ): void {
    if (!discreteItems) {
      const wholeTag = detectActiveTaintTag(argsArg?.value)
      if (wholeTag && argsArg?.value) {
        this.emitFinding(ctx, argsArg.value, wholeTag, SINK_ATTR_CWE88)
      }
      return
    }

    let seenEndOfOptionsDelimiter = false
    for (const item of discreteItems) {
      const constStr = extractConstantString(item.expr, item.value, ctx.bindings)
      if (constStr === '--') {
        seenEndOfOptionsDelimiter = true
        continue
      }
      if (seenEndOfOptionsDelimiter) continue

      const tag = detectActiveTaintTag(item.value)
      if (!tag || !item.value) continue
      if (this.isArgProtectedAgainstOptionInjection(item.expr, ctx.bindings, ctx.dominating)) continue

      this.emitFinding(ctx, item.value, tag, SINK_ATTR_CWE88)
      return
    }
  }

  /**
   * 判断动态命令表达式的所有非字面量子项是否均已被数值强转或严格白名单相等守卫净化（用于 CWE-78）
   * @param expr - 命令参数 AST 表达式
   * @param bindings - 变量绑定表
   * @param dominating - 支配条件列表
   * @returns {boolean} 是否已完全净化
   */
  private isCommandExprSanitizedForShell(
    expr: Node | undefined,
    bindings: LocalBindings,
    dominating: DominatingGuard[]
  ): boolean {
    if (!expr) return false
    const parts = flattenConcatParts(expr, bindings)
    if (parts.length === 0) return false
    return parts.every((part) => {
      if (isLiteralNode(part) || isNumericCoercedExpr(part, bindings)) return true
      const aliases = collectTargetAliasTexts(part, bindings)
      return dominating.some(
        ({ cond, whenTrue }) => extractArgFactsFromCondition(cond, aliases, bindings, whenTrue).isStrictAllowlisted
      )
    })
  }

  /**
   * 判断单个 CLI 数组元素是否无法注入前导 `-` 标志
   * @param expr - 参数元素表达式
   * @param bindings - 变量绑定表
   * @param dominating - 支配条件列表
   * @returns {boolean} 是否安全免于 CWE-88 选项注入
   */
  private isArgProtectedAgainstOptionInjection(
    expr: Node | undefined,
    bindings: LocalBindings,
    dominating: DominatingGuard[]
  ): boolean {
    if (!expr) return false
    if (isNumericCoercedExpr(expr, bindings)) return true

    const parts = flattenConcatParts(expr, bindings)
    if (parts.length > 0 && isLiteralNode(parts[0])) {
      const firstVal = String(parts[0].value)
      if (firstVal.length > 0 && !firstVal.startsWith('-')) return true
    }

    const aliases = collectTargetAliasTexts(expr, bindings)
    return dominating.some(({ cond, whenTrue }) => {
      const facts = extractArgFactsFromCondition(cond, aliases, bindings, whenTrue)
      return facts.cannotStartWithDash || facts.isStrictAllowlisted
    })
  }

  /**
   * 构建并向 ResultManager 提交去重后的污点发现记录
   * @param ctx - 检查上下文
   * @param taintedVal - 携带污点的符号值
   * @param taintTag - 污点标签
   * @param sinkAttribute - CWE 风险分类属性
   */
  private emitFinding(
    ctx: StructuredCheckContext,
    taintedVal: TaintCarrier,
    taintTag: string,
    sinkAttribute: string
  ): void {
    const ndResults = SanitizerChecker.findTagAndMatchedSanitizer(
      ctx.node,
      ctx.fclos,
      [taintedVal],
      ctx.scope,
      taintTag,
      true,
      []
    ) as Array<{ nd?: TaintCarrier; matchedSanitizerTags?: unknown }> | undefined
    if (!Array.isArray(ndResults) || ndResults.length === 0) return

    const ruleName = `${ctx.sinkRule}\nSINK Attribute: ${sinkAttribute}`
    for (const item of ndResults) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        ctx.node,
        item.nd,
        ctx.fclos,
        taintTag,
        ruleName,
        item.matchedSanitizerTags,
        ctx.state?.callstack,
        ctx.state?.callsites
      )
      if (!finding) continue
      const dedupKey = this.buildFindingDedupKey(ctx.node, ctx.sinkRule, sinkAttribute, finding as FindingWithTrace)
      if (this.reportedKeys.has(dedupKey)) continue
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.reportedKeys.add(dedupKey)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * 在作用域链上查找标识符绑定的符号值
   * @param scope - 当前作用域
   * @param targetNode - 标识符节点
   * @returns {TaintCarrier | undefined} 查找到的符号值
   */
  private lookupScopeIdentifierValue(scope: unknown, targetNode: Node | undefined): TaintCarrier | undefined {
    if (!isIdentifierNode(targetNode) || !scope || typeof scope !== 'object') return undefined
    let cur: Record<string, unknown> | undefined = scope as Record<string, unknown>
    let depth = 0
    while (cur && depth < 12) {
      const found = readObjectField(cur as unknown as TaintCarrier, targetNode.name)
      if (found) return found
      cur = cur.parent as Record<string, unknown> | undefined
      depth += 1
    }
    return undefined
  }

  /**
   * 查找目标节点所在文件的顶层 CompileUnit AST
   * @param analyzer - 分析器实例
   * @param node - 目标节点
   * @returns {CompileUnit | undefined} 编译单元
   */
  private findCompileUnit(analyzer: AnalyzerLike, node: BaseNode): CompileUnit | undefined {
    const sourcefile = node.loc?.sourcefile
    const entry = sourcefile ? analyzer?.fileManager?.[sourcefile] : undefined
    if (entry && typeof entry === 'object' && entry.astNode?.type === NODE_COMPILE_UNIT) {
      return entry.astNode
    }
    if (typeof entry === 'string') {
      const sym = analyzer.symbolTable?.get(entry)
      if (sym?.ast?.node?.type === NODE_COMPILE_UNIT) return sym.ast.node
    }
    let cur: BaseNode | null | undefined = node
    while (cur) {
      if (cur.type === NODE_COMPILE_UNIT) return cur as CompileUnit
      cur = cur.parent
    }
    return undefined
  }

  /**
   * 查找包裹目标调用节点的最内层函数或编译单元 AST
   * @param analyzer - 分析器实例
   * @param node - 调用节点
   * @param state - 执行状态
   * @returns {BaseNode | undefined} 外包函数或编译单元节点
   */
  private findEnclosingFuncOrUnit(analyzer: AnalyzerLike, node: BaseNode, state: EvalStateLike): BaseNode | undefined {
    let cur: BaseNode | null | undefined = node.parent
    while (cur) {
      if (cur.type === NODE_FUNC_DEF || cur.type === NODE_COMPILE_UNIT) return cur
      cur = cur.parent
    }
    const fromStack = findEnclosingAstFromCallstack(state?.callstack ?? [], node)
    return fromStack ?? this.findCompileUnit(analyzer, node)
  }

  /**
   * 构建跨入口点去重键
   * @param sinkNode - sink 调用节点
   * @param sinkRule - sink 规则签名
   * @param sinkAttribute - CWE 属性标签
   * @param finding - 污点发现对象
   * @returns {string} 去重键
   */
  private buildFindingDedupKey(
    sinkNode: CallExpression,
    sinkRule: string,
    sinkAttribute: string,
    finding: FindingWithTrace
  ): string {
    const file = sinkNode.loc?.sourcefile ?? ''
    const line = sinkNode.loc?.start?.line ?? 0
    const col = sinkNode.loc?.start?.column ?? 0
    const srcLine = Array.isArray(finding.trace) && finding.trace.length > 0 ? String(finding.trace[0]?.line ?? '') : ''
    return `${file}:${line}:${col}:${sinkRule}:${sinkAttribute}:${srcLine}`
  }
}

export = JsCmdOptionTaintChecker

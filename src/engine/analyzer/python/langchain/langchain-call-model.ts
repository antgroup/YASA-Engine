import lodash from 'lodash'
import type { Value } from '../../../../types/analyzer'
import type { TraceItem } from '../../../../util/finding-util'
import type { CallArg, CallArgKind, CallInfo } from '../../common/call-args'
import type { PythonFrameworkCallContext } from '../framework-call-model'
import {
  LANGCHAIN_EXEC_METHODS,
  LANGCHAIN_MODIFIER_METHODS,
  LANGCHAIN_PROPAGATING_METHODS,
  asRecord,
  classifyLangChainConstructor,
  extractBooleanKeywordArg,
  extractLiteralString,
  getAstQualifiedName,
  getStringField,
  isLangChainSymbolValue,
  isMarkedLangChainFile,
  resolveExprToLangChainPath,
  type LangChainObjectKind,
} from './langchain-common'

const { lodashCloneWithTag } = require('../../../../util/clone-util')
const AstUtil = require('../../../../util/ast-util')
const { ObjectValue, SymbolValue, UndefinedValue } = require('../../../util/value-util').ValueUtil

const MAX_PIPELINE_DEPTH = 24
const activeCallNodes = new WeakSet<object>()

export type LangChainPipelineSinkReporter = (
  kind: LangChainObjectKind,
  sinkName: string,
  taintedArg: Value,
  node: unknown,
  fclos: Value,
  state: unknown
) => void

let pipelineSinkReporter: LangChainPipelineSinkReporter | null = null

/**
 * 注册 LCEL / AgentExecutor 内部内置危险 Tool/Chain sink 上报回调
 * @param reporter 上报回调函数，传 null 可清空
 */
export function setLangChainPipelineSinkReporter(reporter: LangChainPipelineSinkReporter | null): void {
  pipelineSinkReporter = reporter
}

interface LangChainCarrier extends Record<string, unknown> {
  __yasaLangChainKind?: LangChainObjectKind
  __yasaLangChainName?: string
  __yasaLangChainPipeline?: Value[]
  __yasaLangChainLambdaFn?: Value
  __yasaLangChainToolFn?: Value
  __yasaLangChainToolCoro?: Value
  __yasaLangChainAgentTools?: Value[]
  __yasaLangChainItemGetterKey?: string
}

const SINK_STAGE_KINDS = new Set<LangChainObjectKind>([
  'code_exec_tool',
  'code_exec_chain',
  'cmd_exec_tool',
  'sql_tool',
  'sql_chain',
  'ssrf_tool',
  'file_tool',
])

/**
 * 读取 AST 节点所属源文件路径
 * @param node AST 节点
 * @returns {string | undefined} 文件路径
 */
function getSourceFile(node: unknown): string | undefined {
  const loc = asRecord(asRecord(node)?.loc)
  return typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined
}

/**
 * 提取 CallExpression 的被调用方法名（MemberAccess 属性名或 Identifier 名）
 * @param node CallExpression 节点
 * @returns {string | undefined} 方法名或函数名
 */
function getCalleeMethodName(node: unknown): string | undefined {
  const callee = asRecord(asRecord(node)?.callee)
  if (!callee) return undefined
  if (callee.type === 'MemberAccess') {
    return getStringField(callee.property, 'name') ?? extractLiteralString(callee.property)
  }
  if (callee.type === 'Identifier') {
    return getStringField(callee, 'name')
  }
  return undefined
}

/**
 * 从符号值中读取 LangChain 元数据载体
 * @param value 符号值
 * @returns {LangChainCarrier | undefined} 载体记录
 */
function getCarrier(value: unknown): LangChainCarrier | undefined {
  return asRecord(value) as LangChainCarrier | undefined
}

/**
 * 将源对象上的 LangChain 运行时元数据复制到目标对象
 * @param src 源符号值
 * @param dst 目标符号值
 */
function copyLangChainMetadata(src: unknown, dst: unknown): void {
  const s = getCarrier(src)
  const d = getCarrier(dst)
  if (!s || !d) return
  if (s.__yasaLangChainKind) d.__yasaLangChainKind = s.__yasaLangChainKind
  if (s.__yasaLangChainName) d.__yasaLangChainName = s.__yasaLangChainName
  if (Array.isArray(s.__yasaLangChainPipeline)) d.__yasaLangChainPipeline = [...s.__yasaLangChainPipeline]
  if (s.__yasaLangChainLambdaFn) d.__yasaLangChainLambdaFn = s.__yasaLangChainLambdaFn
  if (s.__yasaLangChainToolFn) d.__yasaLangChainToolFn = s.__yasaLangChainToolFn
  if (s.__yasaLangChainToolCoro) d.__yasaLangChainToolCoro = s.__yasaLangChainToolCoro
  if (Array.isArray(s.__yasaLangChainAgentTools)) d.__yasaLangChainAgentTools = [...s.__yasaLangChainAgentTools]
  if (s.__yasaLangChainItemGetterKey) d.__yasaLangChainItemGetterKey = s.__yasaLangChainItemGetterKey
}

/**
 * 提取 Python 列表/元组符号值中的元素列表
 * @param listVal 列表符号值
 * @returns {Value[]} 元素数组
 */
function extractSequenceElements(listVal: unknown): Value[] {
  const rec = asRecord(listVal)
  if (!rec) return []
  const { value: rawValue, members } = rec
  if (Array.isArray(rawValue)) return rawValue as Value[]
  const valRec = asRecord(rawValue)
  if (valRec) {
    const numericKeys = Object.keys(valRec)
      .filter((k) => /^\d+$/.test(k))
      .sort((a, b) => Number(a) - Number(b))
    if (numericKeys.length > 0) {
      return numericKeys.map((k) => valRec[k] as Value)
    }
  }
  if (members instanceof Map && members.size > 0) {
    const numericKeys = [...members.keys()]
      .filter((k): k is string => typeof k === 'string' && /^\d+$/.test(k))
      .sort((a, b) => Number(a) - Number(b))
    if (numericKeys.length > 0) {
      return numericKeys.map((k) => members.get(k) as Value)
    }
  }
  return []
}

/**
 * 向键值条目列表安全追加非内部键
 * @param key 键名
 * @param value 对应符号值
 * @param seen 已收集键集合
 * @param entries 目标条目数组
 */
function pushEntryIfValid(key: unknown, value: unknown, seen: Set<string>, entries: Array<[string, Value]>): void {
  if (typeof key !== 'string' || key.startsWith('__yasa') || seen.has(key)) return
  if (!value || typeof value !== 'object') return
  seen.add(key)
  entries.push([key, value as Value])
}

/**
 * 提取字典/对象符号值中的键值条目
 * @param objVal 字典符号值
 * @returns {Array<[string, Value]>} 键值对数组
 */
function extractDictEntries(objVal: unknown): Array<[string, Value]> {
  const rec = asRecord(objVal)
  if (!rec) return []
  const entries: Array<[string, Value]> = []
  const seen = new Set<string>()

  if (rec.members instanceof Map) {
    for (const [k, v] of rec.members.entries()) {
      pushEntryIfValid(k, v, seen, entries)
    }
  }
  const valRec = asRecord(rec.value)
  if (valRec && !Array.isArray(rec.value)) {
    for (const [k, v] of Object.entries(valRec)) {
      pushEntryIfValid(k, v, seen, entries)
    }
  }
  return entries
}

/**
 * 按 key 从字典符号值中读取对应成员值
 * @param objVal 字典符号值
 * @param key 键名
 * @returns {Value | undefined} 成员值或 undefined
 */
function lookupDictKey(objVal: unknown, key: string): Value | undefined {
  const rec = asRecord(objVal)
  if (!rec) return undefined
  if (rec.members instanceof Map && rec.members.has(key)) {
    return rec.members.get(key) as Value
  }
  const valRec = asRecord(rec.value)
  if (valRec && Object.prototype.hasOwnProperty.call(valRec, key)) {
    return valRec[key] as Value
  }
  return undefined
}

/**
 * 判断符号值是否为表示 LCEL 管道的 BinaryExprValue (operator === '|')
 * @param value 符号值
 * @returns {boolean} 是否为 '|' 二元表达式值
 */
function isPipeBinaryExpr(value: unknown): boolean {
  const rec = asRecord(value)
  return Boolean(rec && rec.operator === '|' && ('left' in rec || '_leftRef' in rec))
}

/**
 * 递归展开 LCEL 管道（BinaryExprValue '|' 与 __yasaLangChainPipeline）为有序阶段数组
 * @param value 管道或单阶段符号值
 * @param depth 当前递归深度
 * @returns {Value[]} 有序阶段列表
 */
function flattenPipelineStages(value: unknown, depth = 0): Value[] {
  if (!value || depth > MAX_PIPELINE_DEPTH) return []
  const carrier = getCarrier(value)
  if (Array.isArray(carrier?.__yasaLangChainPipeline) && carrier.__yasaLangChainPipeline.length > 0) {
    const stages: Value[] = []
    for (const item of carrier.__yasaLangChainPipeline) {
      stages.push(...flattenPipelineStages(item, depth + 1))
    }
    return stages
  }
  if (isPipeBinaryExpr(value)) {
    const rec = asRecord(value)
    return [...flattenPipelineStages(rec?.left, depth + 1), ...flattenPipelineStages(rec?.right, depth + 1)]
  }
  return [value as Value]
}

/**
 * 判断阶段列表是否包含至少一个可确认的 LangChain 阶段，排除普通整数按位或
 * @param stages 展开后的阶段列表
 * @returns {boolean} 是否确认为 LCEL 管道
 */
function hasLangChainStageEvidence(stages: Value[]): boolean {
  for (const stage of stages) {
    if (isLangChainSymbolValue(stage)) return true
    const carrier = getCarrier(stage)
    if (carrier?.__yasaLangChainKind || carrier?.__yasaLangChainLambdaFn || carrier?.__yasaLangChainToolFn) {
      return true
    }
    if (carrier?.__yasaLangChainItemGetterKey) return true
    for (const [, val] of extractDictEntries(stage)) {
      const subCarrier = getCarrier(val)
      if (subCarrier?.__yasaLangChainKind || subCarrier?.__yasaLangChainItemGetterKey || isLangChainSymbolValue(val)) {
        return true
      }
    }
  }
  return false
}

/**
 * 从调用信息中提取指定关键字参数或位置参数的符号值
 * @param callInfo 调用参数信息
 * @param argvalues 位置/平铺实参数组
 * @param posIndex 默认位置下标
 * @param kwNames 允许的关键字名列表
 * @returns {Value | undefined} 命中的实参值
 */
function extractArgByPosOrKeyword(
  callInfo: CallInfo,
  argvalues: Value[],
  posIndex: number,
  kwNames: string[]
): Value | undefined {
  const args = callInfo.callArgs?.args
  if (Array.isArray(args)) {
    for (const arg of args) {
      if (arg.kind === 'keyword' && arg.name && kwNames.includes(arg.name)) {
        return arg.value
      }
    }
    const pos = args.find((a) => a.kind === 'positional' && a.index === posIndex)
    if (pos) return pos.value
  }
  return argvalues[posIndex]
}

/**
 * 检查实参列表并收集全部携带污点的参数值
 * @param callInfo 调用参数信息
 * @param argvalues 平铺实参数组
 * @returns {Value[]} 携带污点的实参列表
 */
function collectTaintedCallArgs(callInfo: CallInfo, argvalues: Value[]): Value[] {
  const tainted: Value[] = []
  const seen = new Set<unknown>()
  const addIfTainted = (val: unknown): void => {
    if (!val || typeof val !== 'object' || seen.has(val)) return
    const rec = asRecord(val)
    const taint = asRecord(rec?.taint)
    if (taint?.isTaintedRec) {
      seen.add(val)
      tainted.push(val as Value)
    }
  }
  if (Array.isArray(callInfo.callArgs?.args)) {
    for (const arg of callInfo.callArgs.args) {
      addIfTainted(arg.value)
    }
  }
  for (const v of argvalues) {
    addIfTainted(v)
  }
  return tainted
}

/**
 * 合并污点到目标符号值（不破坏已有 tag）
 * @param target 目标符号值
 * @param sources 待合并的污点源列表
 */
function mergeTaintIntoTarget(target: Value | undefined, sources: Value[]): void {
  if (!target?.taint || sources.length === 0) return
  target.taint.mergeFrom(sources)
}

/**
 * 构造单位置参数的合成 CallInfo
 * @param argVal 输入参数值
 * @returns {CallInfo} 合成调用参数信息
 */
function buildSingleArgCallInfo(argVal: Value): CallInfo {
  const callArgs: CallArg[] = [
    {
      index: 0,
      value: argVal,
      kind: 'positional' as CallArgKind,
    },
  ]
  return { callArgs: { args: callArgs } }
}

/**
 * 构造带有 PYTHON_INPUT 标签与 SOURCE 轨迹的合成污点值（用于 LangServe 路由入口）
 * @param node 触发入口的 AST 节点
 * @param label 来源描述标签
 * @returns {Value} 合成污点符号值
 */
function createSyntheticTaintedInput(node: unknown, label: string): Value {
  const sym = new SymbolValue(label, { sid: label, qid: label }) as Value
  if (sym.taint) {
    sym.taint.addTag('PYTHON_INPUT')
    const loc = asRecord(asRecord(node)?.loc)
    const startLine = asRecord(loc?.start)?.line as number | undefined
    const endLine = asRecord(loc?.end)?.line as number | undefined
    const tline =
      typeof startLine === 'number' && typeof endLine === 'number' && startLine !== endLine
        ? lodash.range(startLine, endLine + 1)
        : startLine
    const traceItem: TraceItem = {
      file: typeof loc?.sourcefile === 'string' ? loc.sourcefile : undefined,
      line: tline,
      node: node as TraceItem['node'],
      tag: 'SOURCE: ',
      affectedNodeName: AstUtil.prettyPrint(node) || label,
    }
    sym.taint.setAllTraces([traceItem])
  }
  return sym
}

/**
 * 在对象或其原型类成员上查找指定名称的可调用方法闭包
 * @param obj 对象或类符号值
 * @param methodNames 候选方法名列表
 * @returns {Value | undefined} 方法闭包
 */
function findMethodClosure(obj: unknown, methodNames: string[]): Value | undefined {
  const rec = asRecord(obj)
  if (!rec) return undefined
  const containers = [
    rec.members,
    asRecord(rec.value)?.members,
    asRecord(rec._proto)?.members,
    asRecord(rec._base)?.members,
  ]
  for (const map of containers) {
    if (!(map instanceof Map)) continue
    for (const name of methodNames) {
      const m = map.get(name)
      if (m && typeof m === 'object' && asRecord(m)?.vtype === 'fclos') {
        return m as Value
      }
    }
  }
  return undefined
}

/**
 * 解析阶段对应的直接可调用 Python 函数闭包（RunnableLambda / Tool / fclos / 自定义子类方法）
 * @param stage 阶段符号值
 * @param carrier 阶段元数据载体
 * @returns {Value | undefined} 可调用闭包
 */
function resolveStageCallable(stage: Value, carrier: LangChainCarrier | undefined): Value | undefined {
  const candidate =
    carrier?.__yasaLangChainLambdaFn ??
    carrier?.__yasaLangChainToolFn ??
    (asRecord(stage)?.vtype === 'fclos' ? stage : undefined) ??
    findMethodClosure(stage, ['_run', '_arun', '_call', '_acall', 'invoke', 'ainvoke'])
  return candidate && asRecord(candidate)?.vtype === 'fclos' ? candidate : undefined
}

/**
 * 尝试处理叶子阶段（内置危险 sink 工具、RunnablePassthrough、itemgetter、直接 Python 闭包）
 * @param context 框架调用上下文
 * @param stage 当前阶段符号值
 * @param carrier 阶段元数据载体
 * @param inputVal 当前阶段输入值
 * @returns {{ handled: boolean; output: Value }} 命中标记与输出值
 */
function tryExecuteLeafStage(
  context: PythonFrameworkCallContext,
  stage: Value,
  carrier: LangChainCarrier | undefined,
  inputVal: Value
): { handled: boolean; output: Value } {
  const { analyzer, node, state, scope, fclos } = context
  const kind = carrier?.__yasaLangChainKind

  if (kind && SINK_STAGE_KINDS.has(kind)) {
    if (inputVal?.taint?.isTaintedRec && pipelineSinkReporter) {
      pipelineSinkReporter(kind, carrier.__yasaLangChainName || kind, inputVal, node, fclos, state)
    }
    return { handled: true, output: inputVal }
  }
  if (kind === 'passthrough') return { handled: true, output: inputVal }
  if (carrier?.__yasaLangChainItemGetterKey) {
    return { handled: true, output: lookupDictKey(inputVal, carrier.__yasaLangChainItemGetterKey) ?? inputVal }
  }

  const callableTarget = resolveStageCallable(stage, carrier)
  if (!callableTarget) return { handled: false, output: inputVal }
  const out = analyzer.executeCall(node, callableTarget, state, scope, buildSingleArgCallInfo(inputVal)) as
    | Value
    | undefined
  return { handled: true, output: out && typeof out === 'object' ? out : inputVal }
}

/**
 * 执行 LCEL 字典字面量或 RunnableParallel 分支映射，保留按 key 精细污点
 * @param scope 当前作用域
 * @param dictEntries 键值分支列表
 * @param inputVal 当前输入值
 * @param stepBranch 单分支执行回调
 * @returns {Value} 分支输出对象
 */
function executeParallelDictEntries(
  scope: PythonFrameworkCallContext['scope'],
  dictEntries: Array<[string, Value]>,
  inputVal: Value,
  stepBranch: (branchStage: Value, val: Value) => Value
): Value {
  const outObj = new ObjectValue(scope.qid, { sid: '<lcel_parallel>', qid: `${scope.qid}.<lcel_parallel>` }) as Value
  const taintedBranches: Value[] = []
  for (const [k, branchStage] of dictEntries) {
    const branchOut = stepBranch(branchStage, inputVal)
    if (outObj.members instanceof Map) outObj.members.set(k, branchOut)
    const rawOut = asRecord(outObj.value)
    if (rawOut) rawOut[k] = branchOut
    if (branchOut?.taint?.isTaintedRec) taintedBranches.push(branchOut)
  }
  mergeTaintIntoTarget(outObj, taintedBranches)
  return outObj
}

/**
 * 执行单步 LCEL 阶段并返回阶段输出值
 * @param context 框架调用上下文
 * @param stage 当前阶段符号值
 * @param inputVal 当前阶段输入值
 * @param depth 嵌套深度
 * @returns {Value} 当前阶段输出值
 */
function executePipelineStage(
  context: PythonFrameworkCallContext,
  stage: Value,
  inputVal: Value,
  depth: number
): Value {
  if (!stage || depth > MAX_PIPELINE_DEPTH) return inputVal
  const carrier = getCarrier(stage)
  const leaf = tryExecuteLeafStage(context, stage, carrier, inputVal)
  if (leaf.handled) return leaf.output

  if (isPipeBinaryExpr(stage) || Array.isArray(carrier?.__yasaLangChainPipeline)) {
    let subVal = inputVal
    for (const subStage of flattenPipelineStages(stage, depth + 1)) {
      subVal = executePipelineStage(context, subStage, subVal, depth + 1)
    }
    return subVal
  }

  const dictEntries = extractDictEntries(stage)
  if (dictEntries.length > 0 && (carrier?.__yasaLangChainKind === 'parallel' || !carrier?.__yasaLangChainKind)) {
    return executeParallelDictEntries(context.scope, dictEntries, inputVal, (branch, val) =>
      executePipelineStage(context, branch, val, depth + 1)
    )
  }

  return inputVal?.taint?.isTaintedRec ? (lodashCloneWithTag(inputVal) as Value) : inputVal
}

/**
 * 顺序执行 LCEL 管道中的所有阶段
 * @param context 框架调用上下文
 * @param stages 展开后的阶段数组
 * @param initialInput 管道输入值
 * @param depth 递归深度
 * @returns {Value} 管道最终输出值
 */
function executePipelineStages(
  context: PythonFrameworkCallContext,
  stages: Value[],
  initialInput: Value,
  depth = 0
): Value {
  let current = initialInput
  for (const stage of stages) {
    current = executePipelineStage(context, stage, current, depth)
  }
  return current
}

/**
 * 为 RunnableSequence 构造器收集有序阶段列表
 * @param callInfo 调用参数信息
 * @param argvalues 实参数组
 * @returns {Value[]} 阶段数组
 */
function collectRunnableSequenceStages(callInfo: CallInfo, argvalues: Value[]): Value[] {
  const stages: Value[] = []
  const first = extractArgByPosOrKeyword(callInfo, argvalues, 0, ['first'])
  const middle = extractArgByPosOrKeyword(callInfo, argvalues, 1, ['middle'])
  const last = extractArgByPosOrKeyword(callInfo, argvalues, 2, ['last'])
  if (first) stages.push(first)
  if (middle) {
    const midList = extractSequenceElements(middle)
    stages.push(...(midList.length > 0 ? midList : [middle]))
  }
  if (last) stages.push(last)
  return stages
}

/**
 * 将 RunnableParallel 映射与关键字参数写入返回对象成员表
 * @param res 返回对象符号值
 * @param callInfo 调用参数信息
 * @param argvalues 实参数组
 */
function attachRunnableParallelMembers(res: Value, callInfo: CallInfo, argvalues: Value[]): void {
  if (!(res.members instanceof Map)) return
  const mappingArg = extractArgByPosOrKeyword(callInfo, argvalues, 0, ['steps__'])
  if (mappingArg) {
    for (const [k, v] of extractDictEntries(mappingArg)) {
      res.members.set(k, v)
    }
  }
  const args = callInfo.callArgs?.args
  if (!Array.isArray(args)) return
  for (const arg of args) {
    if (arg.kind === 'keyword' && arg.name && arg.value) {
      res.members.set(arg.name, arg.value)
    }
  }
}

/**
 * 为 Tool / StructuredTool.from_function 构造返回值挂载底层函数与协程回调
 * @param carrier 返回值元数据载体
 * @param shortName 构造器短名
 * @param callInfo 调用参数信息
 * @param argvalues 实参数组
 */
function attachToolFactoryMetadata(
  carrier: LangChainCarrier,
  shortName: string,
  callInfo: CallInfo,
  argvalues: Value[]
): void {
  const fn = extractArgByPosOrKeyword(callInfo, argvalues, shortName === 'from_function' ? 0 : 1, ['func'])
  const coro = extractArgByPosOrKeyword(callInfo, argvalues, -1, ['coroutine'])
  carrier.__yasaLangChainKind = 'tool_instance'
  if (fn) carrier.__yasaLangChainToolFn = fn
  if (coro) carrier.__yasaLangChainToolCoro = coro
}

/**
 * 为具体 LangChain 构造类别挂载回调、工具列表或阶段元数据
 * @param carrier 返回值元数据载体
 * @param kind 对象类别
 * @param shortName 构造器短名
 * @param res 返回符号值
 * @param callInfo 调用参数信息
 * @param argvalues 实参数组
 */
function populateKindMetadata(
  carrier: LangChainCarrier,
  kind: LangChainObjectKind,
  shortName: string,
  res: Value,
  callInfo: CallInfo,
  argvalues: Value[]
): void {
  if (kind === 'lambda') {
    const fn = extractArgByPosOrKeyword(callInfo, argvalues, 0, ['func', 'afunc'])
    if (fn) carrier.__yasaLangChainLambdaFn = fn
    return
  }
  if (kind === 'tool_factory') {
    attachToolFactoryMetadata(carrier, shortName, callInfo, argvalues)
    return
  }
  if (kind === 'sequence') {
    const stages = collectRunnableSequenceStages(callInfo, argvalues)
    if (stages.length > 0) carrier.__yasaLangChainPipeline = stages
    return
  }
  if (kind === 'agent_executor') {
    const toolsArg = extractArgByPosOrKeyword(callInfo, argvalues, shortName === 'initialize_agent' ? 0 : 1, ['tools'])
    const toolList = extractSequenceElements(toolsArg)
    if (toolList.length > 0) carrier.__yasaLangChainAgentTools = toolList
    return
  }
  if (kind === 'parallel') attachRunnableParallelMembers(res, callInfo, argvalues)
}

/**
 * 标记 LangChain 构造器/工厂调用返回的符号值元数据
 * @param context 框架调用上下文
 * @param canonicalPath 规范 LangChain 路径
 * @returns {boolean} 是否命中并处理了构造器/工厂调用
 */
function tagLangChainConstruction(context: PythonFrameworkCallContext, canonicalPath: string): boolean {
  const { node, res, argvalues, callInfo } = context
  const kind = classifyLangChainConstructor(canonicalPath)
  const carrier = res ? getCarrier(res) : undefined
  if (!kind || !res || !carrier) return false

  const shortName = canonicalPath.split('.').pop() || kind
  if (kind === 'code_exec_chain' && extractBooleanKeywordArg(node, callInfo, 'allow_dangerous_code') === false) {
    carrier.__yasaLangChainKind = 'runnable'
    carrier.__yasaLangChainName = shortName
    return true
  }

  carrier.__yasaLangChainKind = kind
  carrier.__yasaLangChainName = shortName
  populateKindMetadata(carrier, kind, shortName, res, callInfo, argvalues)
  return true
}

/**
 * 解析调用的接收者对象（支持 MemberAccess 接收者或直接调用对象）
 * @param context 框架调用上下文
 * @returns {Value | undefined} 接收者符号值
 */
function resolveLangChainReceiver(context: PythonFrameworkCallContext): Value | undefined {
  const { node, fclos, callInfo } = context
  const fclosRec = asRecord(fclos)
  if (node.callee?.type === 'MemberAccess') {
    const candidates = [callInfo.callArgs?.receiver, fclosRec?._this, fclosRec?.object, fclosRec?.parent]
    for (const c of candidates) {
      if (!c) continue
      const carrier = getCarrier(c)
      if (
        carrier?.__yasaLangChainKind ||
        Array.isArray(carrier?.__yasaLangChainPipeline) ||
        Array.isArray(carrier?.__yasaLangChainAgentTools) ||
        carrier?.__yasaLangChainToolFn ||
        carrier?.__yasaLangChainLambdaFn ||
        isPipeBinaryExpr(c) ||
        isLangChainSymbolValue(c)
      ) {
        return c as Value
      }
    }
    return (callInfo.callArgs?.receiver ?? fclosRec?._this ?? fclosRec?.object) as Value | undefined
  }
  return fclos
}

/**
 * 处理 langserve.add_routes(app, runnable, path=...) 调用，对暴露的链/工具注入合成污点输入
 * @param context 框架调用上下文
 */
function handleLangServeAddRoutes(context: PythonFrameworkCallContext): void {
  const { node, argvalues, callInfo } = context
  const runnable = extractArgByPosOrKeyword(callInfo, argvalues, 1, ['runnable'])
  if (!runnable || activeCallNodes.has(node)) return

  const syntheticInput = createSyntheticTaintedInput(node, 'langserve_request')
  activeCallNodes.add(node)
  try {
    const stages = flattenPipelineStages(runnable)
    if (stages.length > 1 && hasLangChainStageEvidence(stages)) {
      executePipelineStages(context, stages, syntheticInput)
    } else {
      executePipelineStage(context, runnable, syntheticInput, 0)
    }
  } finally {
    activeCallNodes.delete(node)
  }
}

/**
 * 处理 AgentExecutor / initialize_agent 的工具分发调用
 * @param context 框架调用上下文
 * @param receiver AgentExecutor 符号值
 * @param inputVal 调用输入值
 */
function dispatchAgentTools(context: PythonFrameworkCallContext, receiver: Value, inputVal: Value): void {
  const tools = getCarrier(receiver)?.__yasaLangChainAgentTools
  if (!Array.isArray(tools) || tools.length === 0) return
  for (const tool of tools) {
    executePipelineStage(context, tool, inputVal, 0)
  }
}

/**
 * 解析 batch / abatch 的首元素样本输入并保留外层列表污点
 * @param methodName 调用方法名
 * @param inputVal 原始输入值
 * @returns {Value} 解包后的有效输入值
 */
function resolveEffectiveExecInput(methodName: string | undefined, inputVal: Value): Value {
  if (methodName !== 'batch' && methodName !== 'abatch') return inputVal
  const elems = extractSequenceElements(inputVal)
  if (elems.length === 0) return inputVal
  const [firstElem] = elems
  if (!firstElem?.taint?.isTaintedRec && inputVal?.taint?.isTaintedRec) {
    mergeTaintIntoTarget(firstElem, [inputVal])
  }
  return firstElem
}

/**
 * 处理 .pipe(next) 与 .with_config / .bind 等修饰器方法调用
 * @param context 框架调用上下文
 * @param receiver 接收者对象
 * @param methodName 方法名
 * @returns {boolean} 是否已处理
 */
function handlePipeOrModifierMethod(
  context: PythonFrameworkCallContext,
  receiver: Value,
  methodName: string | undefined
): boolean {
  const { res, argvalues, callInfo } = context
  if (!res || !methodName) return false

  if (methodName === 'pipe') {
    const nextStage = extractArgByPosOrKeyword(callInfo, argvalues, 0, ['others'])
    const resCarrier = nextStage ? getCarrier(res) : undefined
    if (nextStage && resCarrier) {
      resCarrier.__yasaLangChainKind = 'sequence'
      resCarrier.__yasaLangChainPipeline = [...flattenPipelineStages(receiver), ...flattenPipelineStages(nextStage)]
    }
    return true
  }

  if (LANGCHAIN_MODIFIER_METHODS.has(methodName)) {
    copyLangChainMetadata(receiver, res)
    mergeTaintIntoTarget(res, collectTaintedCallArgs(callInfo, argvalues))
    return true
  }
  return false
}

/**
 * 执行 LCEL 管道、RunnableLambda、Tool 实例或 AgentExecutor 调用
 * @param context 框架调用上下文
 * @param receiver 接收者对象
 * @param effectiveInput 本次调用输入值
 * @returns {boolean} 若已作为管道或可调用封装体执行完毕则返回 true
 */
function executeLangChainRunnable(
  context: PythonFrameworkCallContext,
  receiver: Value,
  effectiveInput: Value
): boolean {
  const { node, res } = context
  if (activeCallNodes.has(node)) return false

  const stages = flattenPipelineStages(receiver)
  if (stages.length > 1 && hasLangChainStageEvidence(stages)) {
    activeCallNodes.add(node)
    try {
      const finalOut = executePipelineStages(context, stages, effectiveInput)
      if (res && finalOut?.taint?.isTaintedRec) mergeTaintIntoTarget(res, [finalOut])
    } finally {
      activeCallNodes.delete(node)
    }
    return true
  }

  const carrier = getCarrier(receiver)
  if (!carrier) return false
  if (carrier.__yasaLangChainLambdaFn || carrier.__yasaLangChainToolFn) {
    activeCallNodes.add(node)
    try {
      const out = executePipelineStage(context, receiver, effectiveInput, 0)
      if (res && out?.taint?.isTaintedRec) mergeTaintIntoTarget(res, [out])
    } finally {
      activeCallNodes.delete(node)
    }
    return true
  }

  if (carrier.__yasaLangChainKind === 'agent_executor') {
    activeCallNodes.add(node)
    try {
      dispatchAgentTools(context, receiver, effectiveInput)
    } finally {
      activeCallNodes.delete(node)
    }
  }
  return false
}

/**
 * 处理 LCEL / Runnable / Tool / AgentExecutor / Prompt 方法调用与污点传播
 * @param context 框架调用上下文
 * @param receiver 接收者符号值
 * @param methodName 调用方法名
 */
function handleLangChainMethodCall(
  context: PythonFrameworkCallContext,
  receiver: Value,
  methodName: string | undefined
): void {
  if (handlePipeOrModifierMethod(context, receiver, methodName)) return

  const { node, res, argvalues, callInfo } = context
  const isDirectCallable = node.callee?.type !== 'MemberAccess'
  const isExecCall = isDirectCallable || (methodName !== undefined && LANGCHAIN_EXEC_METHODS.has(methodName))
  const rawInput =
    extractArgByPosOrKeyword(callInfo, argvalues, 0, ['input', 'inputs', 'query', 'question', 'tool_input']) ??
    new UndefinedValue()

  if (isExecCall && executeLangChainRunnable(context, receiver, resolveEffectiveExecInput(methodName, rawInput))) {
    return
  }

  const carrier = getCarrier(receiver)
  const shouldPropagate = isExecCall || (methodName !== undefined && LANGCHAIN_PROPAGATING_METHODS.has(methodName))
  if (res && shouldPropagate && (carrier?.__yasaLangChainKind || isLangChainSymbolValue(receiver))) {
    mergeTaintIntoTarget(res, collectTaintedCallArgs(callInfo, argvalues))
    if (receiver?.taint?.isTaintedRec) mergeTaintIntoTarget(res, [receiver])
  }
}

/**
 * 识别 operator.itemgetter("k") 调用并记录键名供 LCEL dict 管道使用
 * @param node CallExpression 节点
 * @param res 返回值符号
 * @returns {boolean} 是否命中 itemgetter
 */
function tryTagItemGetterCall(node: PythonFrameworkCallContext['node'], res: Value | undefined): boolean {
  if (!res) return false
  const calleeName = getAstQualifiedName(node.callee)
  if (calleeName !== 'itemgetter' && calleeName !== 'operator.itemgetter') return false
  const firstAstArg = Array.isArray(node.arguments) ? node.arguments[0] : undefined
  const key = extractLiteralString(firstAstArg)
  const resCarrier = key ? getCarrier(res) : undefined
  if (key && resCarrier) resCarrier.__yasaLangChainItemGetterKey = key
  return true
}

/**
 * LangChain 框架调用模型主入口（挂载于 handlePythonFrameworkCall）
 *
 * 仅对已识别为 LangChain 的文件或携带 LangChain 符号元数据的对象激活，
 * 非 LangChain 代码以 O(1) 快速返回。
 *
 * @param context Python 框架调用上下文
 */
export function handleLangChainCall(context: PythonFrameworkCallContext): void {
  const { node, fclos, res, callInfo, argvalues } = context
  const sourceFile = getSourceFile(node)
  const inLangChainFile = isMarkedLangChainFile(sourceFile)
  const receiver = resolveLangChainReceiver(context)

  if (!inLangChainFile && !isLangChainSymbolValue(fclos) && !isLangChainSymbolValue(receiver)) {
    return
  }
  if (inLangChainFile && tryTagItemGetterCall(node, res)) return

  const canonicalPath = resolveExprToLangChainPath(sourceFile, node.callee)
  if (canonicalPath) {
    if (classifyLangChainConstructor(canonicalPath) === 'langserve_add_routes') {
      handleLangServeAddRoutes(context)
      return
    }
    if (tagLangChainConstruction(context, canonicalPath)) {
      mergeTaintIntoTarget(res, collectTaintedCallArgs(callInfo, argvalues))
      return
    }
  }

  if (receiver) {
    const methodName = node.callee?.type === 'MemberAccess' ? getCalleeMethodName(node) : undefined
    handleLangChainMethodCall(context, receiver, methodName)
  }
}

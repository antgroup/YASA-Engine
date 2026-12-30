import lodash from 'lodash'
import type { Value } from '../../../../types/analyzer'
import type { TraceItem } from '../../../../util/finding-util'
import type { CallArg, CallArgKind, CallInfo } from '../../common/call-args'
import type { PythonFrameworkCallContext } from '../framework-call-model'
import {
  STREAMLIT_CALLBACK_WIDGETS,
  STREAMLIT_CONTAINER_METHODS,
  STREAMLIT_HTTP_SOURCE_CALLS,
  STREAMLIT_INPUT_WIDGETS,
  STREAMLIT_MULTI_CONTAINER_METHODS,
  asRecord,
  extractLiteralString,
  getStringField,
  hasStreamlitWidgetKey,
  isStreamlitContainerVar,
  isStreamlitModuleValue,
  registerStreamlitWidgetKey,
} from './streamlit-common'

const { lodashCloneWithTag } = require('../../../../util/clone-util')
const AstUtil = require('../../../../util/ast-util')
const { UndefinedValue } = require('../../../util/value-util').ValueUtil
const BasicRuleHandler = require('../../../../checker/common/rules-basic-handler')
const entryPointConfig = require('../../common/entrypoint/current-entrypoint')

type StreamlitContainerCarrier = Value & { __yasaStreamlitContainer?: boolean }

const MAX_MULTI_CONTAINERS = 16
const DEFAULT_MULTI_CONTAINERS = 6
const activeCallbackNodes = new WeakSet<object>()

/**
 * 读取对象指定嵌套属性
 * @param value 目标对象
 * @param field 属性名
 * @returns {unknown} 属性值
 */
function getNestedField(value: unknown, field: string): unknown {
  return asRecord(value)?.[field]
}

/**
 * 从 AST loc 对象提取源文件路径
 * @param loc AST 位置信息
 * @returns {string | undefined} 源文件路径
 */
function getSourceFileFromLoc(loc: unknown): string | undefined {
  const sourcefile = asRecord(loc)?.sourcefile
  return typeof sourcefile === 'string' ? sourcefile : undefined
}

/**
 * 归一化污点轨迹节点
 * @param node AST 节点
 * @returns {TraceItem['node']} 归一化后的轨迹节点
 */
function normalizeTraceNode(node: unknown): TraceItem['node'] {
  const record = asRecord(node)
  if (!record) return undefined
  const loc = asRecord(record.loc)
  if (!loc) return record as TraceItem['node']
  return {
    ...record,
    loc: {
      ...loc,
      sourcefile: getSourceFileFromLoc(loc),
    },
  } as TraceItem['node']
}

/**
 * 提取标识符名称或字符串字面量值
 * @param value AST 节点
 * @returns {string | undefined} 名称或字面量
 */
function getIdentifierOrLiteralName(value: unknown): string | undefined {
  return getStringField(value, 'name') ?? getStringField(value, 'value')
}

/**
 * 判断函数闭包的接收者是否属于 Streamlit 模块或容器
 * @param fclos 函数闭包对象
 * @returns {boolean} 是否为 Streamlit 接收者
 */
function isStreamlitCallReceiver(fclos: unknown): boolean {
  return (
    isStreamlitModuleValue(getNestedField(fclos, '_this')) ||
    isStreamlitModuleValue(getNestedField(fclos, 'object')) ||
    isStreamlitModuleValue(getNestedField(fclos, 'parent'))
  )
}

/**
 * 提取当前调用对应的 Streamlit API 方法名
 * @param context 框架调用上下文
 * @returns {string | undefined} Streamlit 方法名
 */
function getStreamlitMethodName(context: PythonFrameworkCallContext): string | undefined {
  const { node, fclos } = context
  if (node.callee?.type === 'MemberAccess') {
    const methodName = getIdentifierOrLiteralName(node.callee.property)
    if (!methodName) return undefined
    if (isStreamlitCallReceiver(fclos)) {
      return methodName
    }
    const objName = getStringField(node.callee.object, 'name')
    if (objName && isStreamlitContainerVar(getSourceFileFromLoc(node.loc), objName)) {
      return methodName
    }
    return undefined
  }
  if (
    node.callee?.type === 'Identifier' &&
    typeof node.callee.name === 'string' &&
    (isStreamlitModuleValue(getNestedField(fclos, 'parent')) || isStreamlitModuleValue(fclos))
  ) {
    return node.callee.name
  }
  return undefined
}

/**
 * 从符号序列值（tuple/list）中提取按索引排列的元素列表
 * @param seqValue 序列符号值
 * @returns {unknown[]} 元素列表
 */
function extractSequenceElements(seqValue: unknown): unknown[] {
  const record = asRecord(seqValue)
  if (!record) return []
  const rawValue = record.value
  const valueRecord = asRecord(rawValue)
  if (valueRecord && !Array.isArray(rawValue)) {
    const { length: rawLength } = record
    const len =
      typeof rawLength === 'number'
        ? rawLength
        : Object.keys(valueRecord).filter((key: string) => /^\d+$/.test(key)).length
    const result: unknown[] = []
    for (let i = 0; i < len; i++) {
      result.push(valueRecord[i] ?? new UndefinedValue())
    }
    return result
  }
  if (Array.isArray(rawValue)) {
    return [...rawValue]
  }
  const { members } = record
  if (members instanceof Map && members.size > 0) {
    const numericKeys = [...members.keys()]
      .filter((key: unknown): key is string => typeof key === 'string' && /^\d+$/.test(key))
      .sort((a: string, b: string) => Number(a) - Number(b))
    return numericKeys.map((key: string) => members.get(key))
  }
  return []
}

/**
 * 从符号字典值中提取键值对列表
 * @param dictValue 字典符号值
 * @returns {Array<[string, unknown]>} 键值对数组
 */
function extractDictEntries(dictValue: unknown): Array<[string, unknown]> {
  const record = asRecord(dictValue)
  if (!record) return []
  const entries: Array<[string, unknown]> = []
  const { members } = record
  if (members instanceof Map && members.size > 0) {
    for (const [k, v] of members.entries()) {
      if (typeof k === 'string') entries.push([k, v])
    }
    return entries
  }
  const rawValue = asRecord(record.value)
  if (rawValue && !Array.isArray(rawValue)) {
    for (const [k, v] of Object.entries(rawValue)) {
      if (!k.startsWith('_')) entries.push([k, v])
    }
  }
  return entries
}

/**
 * 从 AST 参数节点提取组件 key="..." 字面量
 * @param args AST 参数列表
 * @returns {string | undefined} key 字面量
 */
function extractWidgetKeyFromAst(args: unknown): string | undefined {
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    const rec = asRecord(arg)
    if (rec?.type === 'VariableDeclaration' && getStringField(rec.id, 'name') === 'key') {
      const lit = extractLiteralString(rec.init)
      if (lit) return lit
    }
  }
  return undefined
}

/**
 * 从 CallInfo 关键字参数中提取组件 key="..." 字面量
 * @param callInfo 调用参数信息
 * @returns {string | undefined} key 字面量
 */
function extractWidgetKeyFromCallInfo(callInfo: CallInfo): string | undefined {
  const callArgs = callInfo.callArgs?.args
  if (!callArgs) return undefined
  for (const arg of callArgs) {
    if (arg.kind !== 'keyword' || arg.name !== 'key') continue
    const valRec = asRecord(arg.value)
    if (typeof valRec?.value === 'string') return valRec.value
    const astNode = asRecord(asRecord(valRec?.ast)?.node)
    const lit = extractLiteralString(astNode)
    if (lit) return lit
  }
  return undefined
}

/**
 * 提取 Streamlit 组件调用的 key 字面量
 * @param context 框架调用上下文
 * @returns {string | undefined} 组件 key 名称
 */
function extractWidgetKeyLiteral(context: PythonFrameworkCallContext): string | undefined {
  return extractWidgetKeyFromAst(context.node.arguments) ?? extractWidgetKeyFromCallInfo(context.callInfo)
}

/**
 * 从 AST 首参推断多容器数量（如 st.columns(3) 或 st.tabs(["A", "B"])）
 * @param firstAst 首个参数 AST 节点
 * @returns {number | undefined} 推断出的容器个数
 */
function inferContainerCountFromAst(firstAst: Record<string, unknown> | undefined): number | undefined {
  if (!firstAst) return undefined
  if (firstAst.type === 'Literal' && typeof firstAst.value === 'number' && firstAst.value > 0) {
    return Math.min(Math.floor(firstAst.value), MAX_MULTI_CONTAINERS)
  }
  if (
    (firstAst.type === 'ArrayExpression' || firstAst.type === 'TupleExpression') &&
    Array.isArray(firstAst.elements)
  ) {
    return firstAst.elements.length > 0 ? Math.min(firstAst.elements.length, MAX_MULTI_CONTAINERS) : undefined
  }
  if (firstAst.type === 'ObjectExpression' && Array.isArray(firstAst.properties)) {
    return firstAst.properties.length > 0 ? Math.min(firstAst.properties.length, MAX_MULTI_CONTAINERS) : undefined
  }
  return undefined
}

/**
 * 推断 st.columns / st.tabs 返回的子容器数量
 * @param context 框架调用上下文
 * @returns {number} 子容器数量
 */
function inferContainerCount(context: PythonFrameworkCallContext): number {
  const { node, argvalues } = context
  const firstAst = Array.isArray(node.arguments) ? asRecord(node.arguments[0]) : undefined
  const astCount = inferContainerCountFromAst(firstAst)
  if (astCount !== undefined) return astCount

  if (argvalues.length > 0) {
    const firstVal = asRecord(argvalues[0])
    if (typeof firstVal?.value === 'number' && firstVal.value > 0) {
      return Math.min(Math.floor(firstVal.value), MAX_MULTI_CONTAINERS)
    }
    const seq = extractSequenceElements(firstVal)
    if (seq.length > 0) return Math.min(seq.length, MAX_MULTI_CONTAINERS)
  }
  return DEFAULT_MULTI_CONTAINERS
}

/**
 * 标记容器返回值并展开多容器序列，支持 col1, col2 = st.columns(2) 拆包
 * @param context 框架调用上下文
 * @param methodName 容器 API 名称
 */
function markContainerReturnValue(context: PythonFrameworkCallContext, methodName: string): void {
  const { res } = context
  if (!res || typeof res !== 'object') return
  const carrier = res as StreamlitContainerCarrier
  carrier.__yasaStreamlitContainer = true

  if (!STREAMLIT_MULTI_CONTAINER_METHODS.has(methodName)) return

  const count = inferContainerCount(context)
  const resRecord = asRecord(res)
  if (!resRecord) return
  if (!(resRecord.members instanceof Map)) {
    resRecord.members = new Map<string, unknown>()
  }
  const membersMap = resRecord.members as Map<string, unknown>
  const children: StreamlitContainerCarrier[] = []
  for (let i = 0; i < count; i++) {
    const key = String(i)
    const child = lodashCloneWithTag(res) as StreamlitContainerCarrier
    child.__yasaStreamlitContainer = true
    children.push(child)
    membersMap.set(key, child)
    if (typeof resRecord.setFieldValue === 'function') {
      ;(resRecord.setFieldValue as (k: string, v: unknown) => void)(key, child)
    }
  }
  // PythonAnalyzer.handleTupleAssign 读取 Array.isArray(rightVal.value) 拆包 col1, col2 = st.columns(2)
  resRecord.value = children
}

/**
 * 计算源节点行号范围
 * @param startLine 起始行
 * @param endLine 结束行
 * @returns {number | number[] | undefined} 行号或行号数组
 */
function buildTraceLine(startLine: number | undefined, endLine: number | undefined): number | number[] | undefined {
  if (startLine === endLine) return startLine
  if (startLine && endLine) return lodash.range(startLine, endLine + 1)
  return startLine
}

/**
 * 在 symbolInterpret 阶段为 Streamlit 输入组件 / HTTP API 返回值打上 PYTHON_INPUT 污点源与轨迹
 * @param res 返回符号值
 * @param node 调用表达式 AST 节点
 */
export function markStreamlitSourceWithTrace(res: Value | undefined, node: PythonFrameworkCallContext['node']): void {
  if (!BasicRuleHandler.getPreprocessReady() || !entryPointConfig.getCurrentEntryPoint()) return
  if (!res?.taint) return
  res.taint.addTag('PYTHON_INPUT')
  if (res.taint.hasTraces()) return
  const tline = buildTraceLine(node.loc?.start?.line, node.loc?.end?.line)
  const sourceOwnerEp = entryPointConfig.getEntryPointOwnerKey()
  const traceItem: TraceItem = {
    file: getSourceFileFromLoc(node.loc),
    line: tline,
    node: normalizeTraceNode(node),
    tag: 'SOURCE: ',
    affectedNodeName: AstUtil.prettyPrint(node),
    ...(sourceOwnerEp ? { source_owner_ep: sourceOwnerEp } : {}),
  }
  res.taint.setAllTraces([traceItem])
}

/**
 * 从组件关键字参数中提取回调闭包及其 args/kwargs
 * @param callInfo 调用参数信息
 * @returns {{ callbackVal?: Value; argsSeqVal?: unknown; kwargsDictVal?: unknown }} 回调配置
 */
function extractCallbackSpec(callInfo: CallInfo): {
  callbackVal?: Value
  argsSeqVal?: unknown
  kwargsDictVal?: unknown
} {
  let callbackVal: Value | undefined
  let argsSeqVal: unknown
  let kwargsDictVal: unknown

  for (const arg of callInfo.callArgs?.args ?? []) {
    if (arg.kind !== 'keyword') continue
    if (arg.name === 'on_click' || arg.name === 'on_change') {
      callbackVal = arg.value
    } else if (arg.name === 'args') {
      argsSeqVal = arg.value
    } else if (arg.name === 'kwargs') {
      kwargsDictVal = arg.value
    }
  }
  return { callbackVal, argsSeqVal, kwargsDictVal }
}

/**
 * 构造传递给 on_click / on_change 回调的合成实参列表
 * @param argsSeqVal args 元组/列表符号值
 * @param kwargsDictVal kwargs 字典符号值
 * @returns {CallArg[]} 合成实参列表
 */
function buildSyntheticCallbackArgs(argsSeqVal: unknown, kwargsDictVal: unknown): CallArg[] {
  const syntheticCallArgs: CallArg[] = []
  const posElements = extractSequenceElements(argsSeqVal)
  for (let i = 0; i < posElements.length; i++) {
    const elem = posElements[i]
    const cloned = asRecord(elem)?.taint ? (lodashCloneWithTag(elem) as Value) : (elem as Value)
    syntheticCallArgs.push({
      index: i,
      value: cloned,
      kind: 'positional' as CallArgKind,
    })
  }

  const kwEntries = extractDictEntries(kwargsDictVal)
  for (let i = 0; i < kwEntries.length; i++) {
    const [k, v] = kwEntries[i]
    const cloned = asRecord(v)?.taint ? (lodashCloneWithTag(v) as Value) : (v as Value)
    syntheticCallArgs.push({
      index: posElements.length + i,
      name: k,
      value: cloned,
      kind: 'keyword' as CallArgKind,
    })
  }
  return syntheticCallArgs
}

/**
 * 分发组件上的 on_click / on_change 回调函数调用
 * @param context 框架调用上下文
 * @param methodName 组件 API 名称
 */
function dispatchStreamlitWidgetCallback(context: PythonFrameworkCallContext, methodName: string): void {
  if (!BasicRuleHandler.getPreprocessReady() || !entryPointConfig.getCurrentEntryPoint()) return
  if (!STREAMLIT_CALLBACK_WIDGETS.has(methodName)) return
  const { analyzer, scope, node, state, callInfo } = context
  if (!callInfo.callArgs?.args || callInfo.callArgs.args.length === 0) return

  const { callbackVal, argsSeqVal, kwargsDictVal } = extractCallbackSpec(callInfo)
  if (!callbackVal || typeof callbackVal !== 'object' || !('vtype' in callbackVal)) return
  if (activeCallbackNodes.has(node)) return

  const syntheticCallInfo: CallInfo = {
    callArgs: { args: buildSyntheticCallbackArgs(argsSeqVal, kwargsDictVal) },
  }
  activeCallbackNodes.add(node)
  try {
    analyzer.executeCall(node, callbackVal, state, scope, syntheticCallInfo)
  } finally {
    activeCallbackNodes.delete(node)
  }
}

/**
 * 清空单个符号值的污点状态
 * @param val 目标符号值
 */
function clearValueTaint(val: unknown): void {
  const taintObj = asRecord(asRecord(val)?.taint)
  if (typeof taintObj?.clear === 'function') {
    ;(taintObj as { clear: () => void }).clear()
  }
}

/**
 * 检查 session_state 上指定键是否曾被显式赋入 PYTHON_INPUT 污点值
 * @param fclos session_state.get 方法闭包
 * @param keyLit 键名字面量
 * @returns {boolean} 该键是否已携带 PYTHON_INPUT 污点
 */
function isSessionStateFieldTainted(fclos: unknown, keyLit: string): boolean {
  const receiver = asRecord(getNestedField(fclos, '_this')) ?? asRecord(getNestedField(fclos, 'object'))
  const fieldVal =
    (receiver?.members instanceof Map ? receiver.members.get(keyLit) : undefined) ?? asRecord(receiver?.value)?.[keyLit]
  const fieldTaint = asRecord(asRecord(fieldVal)?.taint)
  if (typeof fieldTaint?.containsTag === 'function') {
    return (fieldTaint as { containsTag: (tag: string) => boolean }).containsTag('PYTHON_INPUT')
  }
  return false
}

/**
 * 提取 session_state.get(key, ...) 的首个字面量键名
 * @param context 框架调用上下文
 * @returns {{ keyLit?: string; firstArgAst?: unknown; firstCallArgVal?: unknown }} 键名与参数节点
 */
function extractSessionStateGetKey(context: PythonFrameworkCallContext): {
  keyLit?: string
  firstArgAst?: unknown
  firstCallArgVal?: unknown
} {
  const { node, callInfo } = context
  const firstArgAst = Array.isArray(node.arguments) && node.arguments.length > 0 ? node.arguments[0] : undefined
  const firstCallArg = callInfo.callArgs?.args?.find((a) => a.kind === 'positional' && a.index === 0)
  const firstCallArgVal = firstCallArg?.value
  let keyLit = firstArgAst ? extractLiteralString(firstArgAst) : undefined
  if (!keyLit) {
    const valRec = asRecord(firstCallArgVal)
    if (typeof valRec?.value === 'string') keyLit = valRec.value
  }
  return { keyLit, firstArgAst, firstCallArgVal }
}

/**
 * 抑制 st.session_state.get("internal_safe_key") 上的误传播污点，同时保留第 2 个 default 参数的真实污点
 * @param context 框架调用上下文
 * @param methodName 调用方法名
 */
function sanitizeNonWidgetSessionStateGet(context: PythonFrameworkCallContext, methodName: string): void {
  if (methodName !== 'get') return
  const { node, fclos, res, argvalues } = context
  if (!res?.taint || node.callee?.type !== 'MemberAccess') return
  const objAst = asRecord(node.callee.object)
  const objProp = objAst?.type === 'MemberAccess' ? getIdentifierOrLiteralName(objAst.property) : undefined
  if (objProp !== 'session_state') return

  const { keyLit, firstArgAst, firstCallArgVal } = extractSessionStateGetKey(context)
  if (!keyLit) return
  if (hasStreamlitWidgetKey(getSourceFileFromLoc(node.loc), keyLit)) return
  if (isSessionStateFieldTainted(fclos, keyLit)) return

  // 1) 清除因 receiver.isTaintedRec 导致的返回值跨键误传播
  clearValueTaint(res)
  // 2) 清除 rule_config_python.json 中通用 FuncCallArgTaintSource(fsig="get", args=["0"])
  //    对静态字面量键名打上的误污点，同时保留第 2 个 default 参数（若存在）的真实污点
  if (asRecord(firstArgAst)?.type === 'Literal') {
    clearValueTaint(argvalues[0])
    clearValueTaint(firstCallArgVal)
  }
  // 3) 若返回符号携带含其他脏键的 session_state receiver 引用，避免 satisfy 沿 callee/expression.object 串键
  const resRec = asRecord(res)
  if (resRec && '_calleeRef' in resRec) {
    resRec._calleeRef = null
  }
  if (resRec && resRec.expression === fclos) {
    resRec.expression = null
  }
  // 4) 清除 python-analyzer 通过 addElementToBuffer(res, receiver) 挂载到 misc_.buffer 的 session_state 引用
  if (typeof resRec?.setMisc === 'function') {
    ;(resRec as { setMisc: (k: string, v: unknown) => void }).setMisc('buffer', [])
  }
}

/**
 * Streamlit 框架运行时调用建模主入口：
 *   1. 布局容器传播（st.columns / st.tabs / st.container / st.expander / st.form / st.popover 等）
 *   2. 用户输入组件与 HTTP API 返回值污点标记（PYTHON_INPUT）及 key="..." 动态登记
 *   3. session_state.get 安全键误传播抑制与组件 on_click / on_change 回调分发
 * @param context Python 框架调用上下文
 */
export function handleStreamlitCall(context: PythonFrameworkCallContext): void {
  const methodName = getStreamlitMethodName(context)
  if (!methodName) return

  if (STREAMLIT_CONTAINER_METHODS.has(methodName)) {
    markContainerReturnValue(context, methodName)
  }

  if (STREAMLIT_INPUT_WIDGETS.has(methodName)) {
    markStreamlitSourceWithTrace(context.res, context.node)
    const widgetKey = extractWidgetKeyLiteral(context)
    if (widgetKey) {
      registerStreamlitWidgetKey(getSourceFileFromLoc(context.node.loc), widgetKey)
    }
  } else if (STREAMLIT_HTTP_SOURCE_CALLS.has(methodName)) {
    markStreamlitSourceWithTrace(context.res, context.node)
  }

  sanitizeNonWidgetSessionStateGet(context, methodName)
  dispatchStreamlitWidgetCallback(context, methodName)
}

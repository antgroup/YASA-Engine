import type { Scope, Value } from '../../../../types/analyzer'
import type { CallExpression, Node, UnaryExpression } from '../../../../types/uast'
import type { GoFrameworkCallContext } from '../framework-call-model'

const AstUtil = require('../../../../util/ast-util')
const SourceLine = require('../../common/source-line')
const { shallowCopyValue } = require('../../../../util/clone-util')
const {
  ValueUtil: { ObjectValue, PrimitiveValue, UndefinedValue, UnionValue },
} = require('../../../util/value-util')

export const GO_CONTEXT_VALUE_FIELD = '__yasa_go_context_value'
export const GO_CONTEXT_PARENT_FIELD = '__yasa_go_context_parent'
export const GO_CONTEXT_KEY_FIELD = '__yasa_go_context_key'
export const GO_HTTP_REQUEST_CONTEXT_FIELD = '__yasa_go_http_request_context'

export const GO_SYNC_MAP_ENTRIES_FIELD = '__yasa_go_sync_map_entries'
export const GO_CHAN_BOX_FIELD = '__yasa_go_chan_box'

const MAX_CHANNEL_STORED_VALUES = 16
const DYNAMIC_KEY_BUCKET = '__yasa_dynamic_key__'

const GO_CONTEXT_DERIVED_METHODS = new Set([
  'WithCancel',
  'WithTimeout',
  'WithDeadline',
  'WithCancelCause',
  'WithTimeoutCause',
  'WithDeadlineCause',
])

const GO_CONTEXT_SINGLE_DERIVED_METHODS = new Set(['WithoutCancel'])

const GO_SYNC_MAP_METHODS = new Set([
  'Store',
  'Load',
  'LoadOrStore',
  'LoadAndDelete',
  'Delete',
  'Swap',
  'CompareAndSwap',
  'CompareAndDelete',
  'Range',
])

const GO_CONCURRENCY_METHODS = new Set<string>([
  'WithValue',
  'Value',
  'WithContext',
  'Context',
  ...GO_CONTEXT_DERIVED_METHODS,
  ...GO_CONTEXT_SINGLE_DERIVED_METHODS,
  ...GO_SYNC_MAP_METHODS,
])

const GENERIC_PRIMITIVE_TYPES = new Set([
  '',
  'string',
  'int',
  'int8',
  'int16',
  'int32',
  'int64',
  'uint',
  'uint8',
  'uint16',
  'uint32',
  'uint64',
  'uintptr',
  'float32',
  'float64',
  'bool',
  'byte',
  'rune',
  'any',
  'interface{}',
  'DynamicType',
])

interface SyncMapEntry {
  key: Value
  value: Value
}

interface GoChannelBox {
  values: Value[]
}

// ============================================================================
// 1. context.Context 精确 key 隔离建模（不向 members 写入，绝不污染 ctx 本体）
// ============================================================================

/**
 * 仅在 misc_ 中写入 context 元数据（不写入 members），确保 ctx.taint.isTaintedRec
 * 不会被所存业务值污染，避免 exec.CommandContext(ctx, ...) 等误报。
 * @param target 目标 context 符号值
 * @param fieldName 元数据键名
 * @param value 元数据值
 */
export function setGoContextMeta(
  target: Value | null | undefined,
  fieldName: string,
  value: Value | null | undefined
): void {
  if (!target || !value) return
  if (!target.misc_) target.misc_ = {}
  target.misc_[fieldName] = value
}

/**
 * 读取 context 对象上保存的元数据（优先 misc_，兼容历史 members 存储）
 * @param target 目标 context 符号值
 * @param fieldName 元数据键名
 * @returns {Value | undefined} 元数据值
 */
export function getGoContextMeta(target: Value | null | undefined, fieldName: string): Value | undefined {
  return target?.misc_?.[fieldName] ?? target?.members?.get(fieldName)
}

/**
 * 判断符号值是否代表标准库 context 包
 * @param value 待检查符号值
 * @returns {boolean} 是否为 context 包对象
 */
export function isGoContextPackage(value: Value | null | undefined): boolean {
  if (!value || value.vtype !== 'package') return false
  const id = `${value.qid ?? ''}.${value.sid ?? ''}.${value.name ?? ''}`
  return /(^|\.)context(\.|$)/.test(id)
}

/**
 * 判断接收者是否为 *http.Request 实例
 * @param value 接收者符号值
 * @returns {boolean} 是否为 net/http.Request
 */
function isGoHttpRequestReceiver(value: Value | null | undefined): boolean {
  if (!value || typeof value !== 'object') return false
  const qid = typeof value.qid === 'string' ? value.qid : ''
  if (/(^|\.)net\/http\.Request(<instance_|\.|$)/.test(qid)) return true
  const rawType = value.rtype?.definiteType ?? value.rtype
  if (!rawType) return false
  const printed = typeof rawType === 'string' ? rawType : AstUtil.prettyPrint(rawType)
  return printed === '*http.Request' || printed === 'http.Request' || printed === '*net/http.Request'
}

/**
 * 判断符号值是否带有 Go context 键值链或父链元数据
 * @param value 候选符号值
 * @returns {boolean} 是否存在 context 链
 */
export function hasGoContextChain(value: Value | null | undefined): boolean {
  if (!value) return false
  return Boolean(getGoContextMeta(value, GO_CONTEXT_VALUE_FIELD) || getGoContextMeta(value, GO_CONTEXT_PARENT_FIELD))
}

/**
 * 递归收集值及其 UnionValue 全部分支中携带 Go context 链的对象
 * @param value 候选符号值（可为单值或嵌套 UnionValue）
 * @param visited 循环引用防护集合
 * @returns {Value[]} 所有带 Go context 链的对象列表
 */
export function collectGoContextObjects(value: Value | null | undefined, visited: Set<Value> = new Set()): Value[] {
  if (!value || typeof value !== 'object' || visited.has(value)) return []
  visited.add(value)

  if (value.vtype === 'union' && Array.isArray(value.value)) {
    const out: Value[] = []
    for (const item of value.value) {
      for (const found of collectGoContextObjects(item, visited)) {
        if (!out.includes(found)) {
          out.push(found)
        }
      }
    }
    return out
  }

  return hasGoContextChain(value) ? [value] : []
}

/**
 * 查找首个携带 Go context 链的对象（向后兼容旧 API）
 * @param value 候选符号值
 * @returns {Value | null} 首个匹配的 context 对象
 */
export function findGoContextObject(value: Value | null | undefined): Value | null {
  const objects = collectGoContextObjects(value)
  return objects.length > 0 ? objects[0] : null
}

/**
 * 去除 Go 字符串字面量外层双引号或反引号
 * @param text 原始文本
 * @returns {string} 去除引号后的内容
 */
function stripGoQuotes(text: string): string {
  if (
    text.length >= 2 &&
    ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith('`') && text.endsWith('`')))
  ) {
    return text.slice(1, -1)
  }
  return text
}

/**
 * 规范化 Go context key 文本（剥离实例后缀与复制后缀）
 * @param value 原始类型或标识文本
 * @returns {string} 规范化后的字符串
 */
export function normalizeGoContextKeyText(value: string): string {
  return value
    .replace(/<instance_[^>]*>/g, '')
    .replace(/<copied_[^>]*>/g, '')
    .replace(/\.\d+(?=\.|$)/g, '')
    .replace(/\.+/g, '.')
    .replace(/^\.|\.$/g, '')
}

/**
 * 提取类型节点或符号对象的文本表示
 * @param value 类型节点或字符串
 * @returns {string} 提取出的文本
 */
export function extractGoContextKeyText(value: unknown): string {
  if (!value) return ''
  if (typeof value === 'string') return value
  if (typeof value !== 'object') return AstUtil.prettyPrint(value)
  const namedValue = value as { name?: unknown; qid?: unknown; sid?: unknown }
  if (typeof namedValue.name === 'string') return namedValue.name
  if (typeof namedValue.qid === 'string') return namedValue.qid
  if (typeof namedValue.sid === 'string') return namedValue.sid
  return AstUtil.prettyPrint(value)
}

/**
 * 获取并规范化 Go context key 的类型名
 * @param value key 符号值
 * @returns {string} 规范化后的类型名
 */
export function normalizeGoContextKeyType(value: Value | undefined): string {
  const rawType = value?.rtype?.definiteType ?? value?.rtype ?? value?._meta?.type ?? value?.definiteType
  const typeName = extractGoContextKeyText(rawType)
  return normalizeGoContextKeyText(typeName)
}

/**
 * 获取并规范化 Go context key 的符号标识
 * @param value key 符号值
 * @returns {string} 规范化后的标识串
 */
export function normalizeGoContextKeyId(value: Value | undefined): string {
  const idParts = [value?.qid, value?.sid, value?.name].filter(
    (part): part is string => typeof part === 'string' && part.length > 0
  )
  return normalizeGoContextKeyText(idParts.join('.'))
}

/**
 * 将基础字面量标量规范化为带类型前缀的键字符串
 * @param rawVal JS 原始标量值
 * @returns {string | null} 规范化标量键
 */
function formatScalarKeyValue(rawVal: unknown): string | null {
  if (typeof rawVal === 'string') return `str:${stripGoQuotes(rawVal)}`
  if (typeof rawVal === 'number') return `num:${rawVal}`
  if (typeof rawVal === 'boolean') return `bool:${rawVal}`
  return null
}

/**
 * 提取字面量或常量键的底层标量值（区分 "user" vs "other"、const k1 = "a" vs const k2 = "b"）
 * @param value key 符号值
 * @returns {string | null} 规范化标量键，非标量时返回 null
 */
export function extractGoPrimitiveKeyValue(value: Value | undefined): string | null {
  if (!value || typeof value !== 'object') return null
  if (value.vtype === 'primitive') {
    const formatted = formatScalarKeyValue(value.value)
    if (formatted !== null) return formatted
  }
  const rawAst = (value as any).ast?.node ?? value
  if (rawAst?.type === 'Literal') {
    const formatted = formatScalarKeyValue(rawAst.value)
    if (formatted !== null) return formatted
  }
  if (
    typeof value.sid === 'string' &&
    ((value.sid.startsWith('"') && value.sid.endsWith('"')) || (value.sid.startsWith('`') && value.sid.endsWith('`')))
  ) {
    return `str:${stripGoQuotes(value.sid)}`
  }
  return null
}

/**
 * 判断符号值是否为匿名结构体字面量实例（如 contextKey{}）
 * @param value key 符号值
 * @returns {boolean} 是否为结构体字面量实例
 */
function isAnonymousStructKeyInstance(value: Value | undefined): boolean {
  const sid = typeof value?.sid === 'string' ? value.sid : ''
  const qid = typeof value?.qid === 'string' ? value.qid : ''
  return sid.includes('<instance_') || qid.includes('<instance_')
}

/**
 * 判断规范化类型名是否为自定义非基础类型
 * @param typeName 规范化类型名
 * @returns {boolean} 是否为自定义类型
 */
function isCustomContextKeyType(typeName: string): boolean {
  return Boolean(typeName && !GENERIC_PRIMITIVE_TYPES.has(typeName))
}

/**
 * 比对同自定义类型的两个非标量 key 是否相同
 * @param left 左侧 key
 * @param right 右侧 key
 * @returns {boolean} 是否匹配
 */
function isSameCustomNonScalarKey(left: Value, right: Value): boolean {
  if (isAnonymousStructKeyInstance(left) && isAnonymousStructKeyInstance(right)) {
    return true
  }
  const leftSid = normalizeGoContextKeyText(typeof left.sid === 'string' ? left.sid : '')
  const rightSid = normalizeGoContextKeyText(typeof right.sid === 'string' ? right.sid : '')
  if (leftSid && rightSid) {
    return leftSid === rightSid
  }
  return true
}

/**
 * 精确判断两个 Go context key 是否匹配：
 * 1. 字符串/数字/布尔字面量与具值常量按真实标量值比对，严格隔离自定义类型与纯 string/基础类型
 * 2. 自定义空结构体类型键（如 type contextKey struct{}; contextKey{}）支持跨实例同类型匹配
 * 3. 同类型但不同命名的变量/常量键严格隔离，不产生误报
 * @param left 存储时的 key 符号值
 * @param right 查询时的 key 符号值
 * @returns {boolean} 两个 key 是否等价
 */
export function isSameGoContextKey(left: Value | undefined, right: Value | undefined): boolean {
  if (!left || !right) return false
  if (left === right) return true

  const leftPrim = extractGoPrimitiveKeyValue(left)
  const rightPrim = extractGoPrimitiveKeyValue(right)
  const leftType = normalizeGoContextKeyType(left)
  const rightType = normalizeGoContextKeyType(right)
  const leftCustom = isCustomContextKeyType(leftType)
  const rightCustom = isCustomContextKeyType(rightType)

  if ((leftCustom || rightCustom) && leftType !== rightType) {
    return false
  }

  if (leftPrim !== null || rightPrim !== null) {
    return leftPrim !== null && leftPrim === rightPrim
  }

  if (leftCustom && rightCustom) {
    return isSameCustomNonScalarKey(left, right)
  }

  const leftId = normalizeGoContextKeyId(left)
  const rightId = normalizeGoContextKeyId(right)
  return leftId !== '' && leftId === rightId
}

/**
 * 为命中的 context 污点值附加 Context Value 源码行追踪信息
 * @param storedValue 命中的值
 * @param key 查询 key
 * @param callNode 调用点 AST 节点
 * @returns {Value} 带追踪信息的值
 */
function attachGoContextTrace(storedValue: Value, key: Value | undefined, callNode?: Node): Value {
  if (!callNode || !storedValue.taint?.isTaintedRec) return storedValue
  const traced = SourceLine.addSrcLineInfo(
    storedValue,
    callNode,
    callNode.loc?.sourcefile,
    'Context Value: ',
    typeof key?.sid === 'string' ? key.sid : 'ctx.Value'
  )
  return traced ?? storedValue
}

/**
 * 沿 context 父链及嵌套 UnionValue 全部分支收集匹配 key 的所有非空结果
 * @param ctx 起始 context 符号值
 * @param key 查询 key
 * @param callNode 调用点 AST 节点
 * @param visited 已访问 context 集合
 * @returns {Value[]} 命中的所有值数组
 */
function collectResolvedGoContextValues(
  ctx: Value | undefined,
  key: Value | undefined,
  callNode: Node | undefined,
  visited: Set<Value>
): Value[] {
  if (!ctx || visited.has(ctx)) return []
  visited.add(ctx)

  if (ctx.vtype === 'union' && Array.isArray(ctx.value)) {
    const merged: Value[] = []
    for (const branch of ctx.value) {
      for (const hit of collectResolvedGoContextValues(branch, key, callNode, visited)) {
        if (!merged.includes(hit)) merged.push(hit)
      }
    }
    return merged
  }

  const storedKey = getGoContextMeta(ctx, GO_CONTEXT_KEY_FIELD)
  const storedValue = getGoContextMeta(ctx, GO_CONTEXT_VALUE_FIELD)
  if (storedValue && isSameGoContextKey(storedKey, key)) {
    return [attachGoContextTrace(storedValue, key, callNode)]
  }

  const parent = getGoContextMeta(ctx, GO_CONTEXT_PARENT_FIELD)
  return collectResolvedGoContextValues(parent, key, callNode, visited)
}

/**
 * 合并多分支 ctx.Value(key) 命中结果：过滤 UndefinedValue，单值直接返回，多值打包为 UnionValue
 * @param candidates 命中结果列表
 * @param callNode 调用点 AST 节点
 * @param scope 当前作用域
 * @returns {Value} 合并后的查询结果
 */
function mergeResolvedContextValues(candidates: Value[], callNode?: Node, scope?: Scope): Value {
  const valid: Value[] = []
  for (const item of candidates) {
    if (item && item.vtype !== 'undefine' && !valid.includes(item)) {
      valid.push(item)
    }
  }
  if (valid.length === 0) return new UndefinedValue()
  if (valid.length === 1) return valid[0]
  const line = callNode?.loc?.start?.line ?? 'x'
  const col = callNode?.loc?.start?.column ?? 'x'
  return new UnionValue(valid, undefined, `${scope?.qid ?? ''}.<go_context_value_union_${line}_${col}>`, callNode)
}

/**
 * 沿 context 父链（含 UnionValue 多分支）按 key 精确查找对应值；找不到时返回干净 UndefinedValue。
 * @param ctx context 对象或 UnionValue
 * @param key 查询 key
 * @param callNode 调用点 AST 节点
 * @param visited 已访问 context 集合
 * @param scope 当前作用域
 * @returns {Value} 解析出的值或 UndefinedValue
 */
export function resolveGoContextValue(
  ctx: Value,
  key: Value | undefined,
  callNode?: Node,
  visited: Set<Value> = new Set(),
  scope?: Scope
): Value {
  const hits = collectResolvedGoContextValues(ctx, key, callNode, visited)
  return mergeResolvedContextValues(hits, callNode, scope)
}

/**
 * 构造派生 Go context 符号对象并挂接父链元数据
 * @param scope 当前作用域
 * @param node 调用表达式 AST 节点
 * @param sid 符号短名
 * @param tagPrefix qid 前缀标记
 * @param parent 父 context
 * @returns {Value} 新建派生 context 对象
 */
function createDerivedContextObject(
  scope: Scope,
  node: CallExpression,
  sid: string,
  tagPrefix: string,
  parent: Value | undefined
): Value {
  const ctx = new ObjectValue(scope.qid, {
    sid,
    qid: `${scope.qid}.<${tagPrefix}_${node.loc?.start?.line ?? 'x'}_${node.loc?.start?.column ?? 'x'}>`,
    parent: scope,
    loc: node.loc,
    ast: node,
  })
  if (parent) {
    setGoContextMeta(ctx, GO_CONTEXT_PARENT_FIELD, parent)
  }
  return ctx
}

/**
 * 构造 Go 多返回值二元组 UnionValue（isTuple=true）
 * @param scope 当前作用域
 * @param node AST 节点
 * @param tag 元组标记
 * @param elements 元素列表
 * @returns {Value} 元组 UnionValue
 */
function makeTupleUnion(scope: Scope, node: Node, tag: string, elements: Value[]): Value {
  const tupleValue = new UnionValue(
    elements,
    undefined,
    `${scope.qid}.<tuple_${tag}_${node.loc?.start?.line ?? 'x'}_${node.loc?.start?.column ?? 'x'}>`,
    node
  )
  tupleValue.isTuple = true
  return tupleValue
}

/**
 * 构造洁净布尔字面量值（用于 comma-ok 的第二个返回值）
 * @param scope 当前作用域
 * @param node AST 节点
 * @param flag 布尔值
 * @returns {Value} 洁净布尔 PrimitiveValue
 */
function makeCleanBooleanValue(scope: Scope, node: Node, flag: boolean): Value {
  return new PrimitiveValue(scope.qid, flag ? 'true' : 'false', flag, 'BOOLEAN', 'Literal', node.loc)
}

/**
 * 处理 context 包构造类调用（WithValue / WithCancel / WithTimeout / WithDeadline / WithoutCancel）
 * @param context 框架调用上下文
 * @returns {Value | null} 构造结果，不匹配时返回 null
 */
function processGoContextPackageCall(context: GoFrameworkCallContext): Value | null {
  const { scope, node, methodName, receiver, argvalues } = context
  if (!isGoContextPackage(receiver)) return null

  if (methodName === 'WithValue' && argvalues.length >= 3) {
    const ctx = createDerivedContextObject(
      scope,
      node,
      `WithValue(${argvalues[0]?.sid ?? 'parent'}, ${argvalues[1]?.sid ?? 'key'}, ${argvalues[2]?.sid ?? 'value'})`,
      'go_context_with_value',
      argvalues[0]
    )
    setGoContextMeta(ctx, GO_CONTEXT_KEY_FIELD, argvalues[1])
    setGoContextMeta(ctx, GO_CONTEXT_VALUE_FIELD, argvalues[2])
    return ctx
  }

  if (GO_CONTEXT_DERIVED_METHODS.has(methodName) && argvalues.length >= 1) {
    const derived = createDerivedContextObject(
      scope,
      node,
      `${methodName}(${argvalues[0]?.sid ?? 'parent'})`,
      `go_context_${methodName.toLowerCase()}`,
      argvalues[0]
    )
    return makeTupleUnion(scope, node, methodName.toLowerCase(), [derived, new UndefinedValue()])
  }

  if (GO_CONTEXT_SINGLE_DERIVED_METHODS.has(methodName) && argvalues.length >= 1) {
    return createDerivedContextObject(
      scope,
      node,
      `${methodName}(${argvalues[0]?.sid ?? 'parent'})`,
      `go_context_${methodName.toLowerCase()}`,
      argvalues[0]
    )
  }

  return null
}

/**
 * 处理 *http.Request 的 WithContext / Context 调用
 * @param context 框架调用上下文
 * @returns {Value | null} 建模结果，不匹配时返回 null
 */
function processGoHttpRequestContextCall(context: GoFrameworkCallContext): Value | null {
  const { methodName, receiver, argvalues } = context
  if (!isGoHttpRequestReceiver(receiver)) return null

  if (methodName === 'WithContext' && argvalues.length >= 1) {
    const clonedReq = shallowCopyValue(receiver)
    if (!clonedReq.misc_) clonedReq.misc_ = {}
    clonedReq.misc_ = { ...clonedReq.misc_, [GO_HTTP_REQUEST_CONTEXT_FIELD]: argvalues[0] }
    return clonedReq
  }

  if (methodName === 'Context') {
    return receiver?.misc_?.[GO_HTTP_REQUEST_CONTEXT_FIELD] ?? null
  }

  return null
}

/**
 * 处理 context.WithValue / ctx.Value / context.WithCancel / WithTimeout / WithDeadline / WithoutCancel
 * 以及 *http.Request 的 WithContext / Context 链。
 * @param context 框架调用上下文
 * @returns {Value | null} 处理结果，不匹配时返回 null
 */
export function processGoContextCall(context: GoFrameworkCallContext): Value | null {
  const pkgResult = processGoContextPackageCall(context)
  if (pkgResult) return pkgResult

  const reqResult = processGoHttpRequestContextCall(context)
  if (reqResult) return reqResult

  if (context.methodName === 'Value') {
    const contextBranches = collectGoContextObjects(context.receiver)
    if (contextBranches.length === 0) return null
    const mergedHits: Value[] = []
    for (const branchCtx of contextBranches) {
      const resolved = resolveGoContextValue(branchCtx, context.argvalues[0], context.node, new Set(), context.scope)
      if (resolved.vtype === 'union' && Array.isArray(resolved.value)) {
        mergedHits.push(...resolved.value)
      } else {
        mergedHits.push(resolved)
      }
    }
    return mergeResolvedContextValues(mergedHits, context.node, context.scope)
  }

  return null
}

// ============================================================================
// 2. sync.Map 精确 key 隔离建模（Store / Load / LoadOrStore / LoadAndDelete / Delete / Swap / Range）
// ============================================================================

/**
 * 判断接收者是否为 sync.Map 或 *sync.Map 实例
 * @param receiver 接收者符号值
 * @returns {boolean} 是否为 sync.Map
 */
export function isGoSyncMapReceiver(receiver: Value | null | undefined): boolean {
  if (!receiver || typeof receiver !== 'object') return false
  if (receiver.misc_?.[GO_SYNC_MAP_ENTRIES_FIELD] instanceof Map) return true
  const qid = typeof receiver.qid === 'string' ? receiver.qid : ''
  if (/(^|\.)sync\.Map(<instance_|\.|$)/.test(qid)) return true
  const rawType = receiver.rtype?.definiteType ?? receiver.rtype
  if (rawType) {
    const printed = typeof rawType === 'string' ? rawType : AstUtil.prettyPrint(rawType)
    if (printed === 'sync.Map' || printed === '*sync.Map') return true
  }
  return false
}

/**
 * 获取或初始化 sync.Map 实例的底层键值映射表
 * @param receiver sync.Map 符号值
 * @returns {Map<string, SyncMapEntry>} 键值映射表
 */
function getOrCreateSyncMapEntries(receiver: Value): Map<string, SyncMapEntry> {
  if (!receiver.misc_) receiver.misc_ = {}
  let entries = receiver.misc_[GO_SYNC_MAP_ENTRIES_FIELD]
  if (!(entries instanceof Map)) {
    entries = new Map<string, SyncMapEntry>()
    receiver.misc_[GO_SYNC_MAP_ENTRIES_FIELD] = entries
  }
  return entries as Map<string, SyncMapEntry>
}

/**
 * 构造 sync.Map 的隔离查找键（区分自定义类型与纯字符串）
 * @param keyVal key 符号值
 * @returns {string} 规范化查找键
 */
function buildSyncMapLookupKey(keyVal: Value | undefined): string {
  if (!keyVal) return DYNAMIC_KEY_BUCKET
  const prim = extractGoPrimitiveKeyValue(keyVal)
  if (prim !== null) {
    const keyType = normalizeGoContextKeyType(keyVal)
    if (isCustomContextKeyType(keyType)) {
      return `typed:${keyType}:${prim}`
    }
    return prim
  }
  const normalizedId = normalizeGoContextKeyId(keyVal)
  return normalizedId ? `sym:${normalizedId}` : DYNAMIC_KEY_BUCKET
}

/**
 * 为 sync.Map 读出的污点值附加源码行追踪
 * @param val 读出的符号值
 * @param node 调用表达式 AST 节点
 * @param methodName 方法名
 * @param keyVal 键符号值
 * @returns {Value} 带追踪信息的值
 */
function addSyncMapTrace(val: Value, node: CallExpression, methodName: string, keyVal: Value | undefined): Value {
  if (!val?.taint?.isTaintedRec) return val
  const traced = SourceLine.addSrcLineInfo(
    val,
    node,
    node.loc?.sourcefile,
    `sync.Map.${methodName}: `,
    typeof keyVal?.sid === 'string' ? keyVal.sid : methodName
  )
  return traced ?? val
}

/**
 * 构造 sync.Map 二元组返回（value, ok），确保 ok 恒洁净
 * @param scope 当前作用域
 * @param node 调用表达式 AST 节点
 * @param tag 元组标记
 * @param val 第 0 个返回值
 * @param ok 第 1 个布尔返回值
 * @returns {Value} 二元组 UnionValue
 */
function makeSyncMapResultTuple(scope: Scope, node: CallExpression, tag: string, val: Value, ok: boolean): Value {
  return makeTupleUnion(scope, node, tag, [val, makeCleanBooleanValue(scope, node, ok)])
}

/**
 * 处理 sync.Map.LoadOrStore
 * @param context 框架调用上下文
 * @param entries sync.Map 键值表
 * @param key 规范化查找键
 * @returns {Value} 二元组 UnionValue
 */
function processSyncMapLoadOrStore(
  context: GoFrameworkCallContext,
  entries: Map<string, SyncMapEntry>,
  key: string
): Value {
  const { scope, node, argvalues } = context
  const existing = entries.get(key)
  if (existing) {
    const val = addSyncMapTrace(existing.value, node, 'LoadOrStore', argvalues[0])
    return makeSyncMapResultTuple(scope, node, 'syncmap_load_or_store', val, true)
  }
  entries.set(key, { key: argvalues[0], value: argvalues[1] })
  const val = addSyncMapTrace(argvalues[1], node, 'LoadOrStore', argvalues[0])
  return makeSyncMapResultTuple(scope, node, 'syncmap_load_or_store', val, false)
}

/**
 * 处理 sync.Map.Swap
 * @param context 框架调用上下文
 * @param entries sync.Map 键值表
 * @param key 规范化查找键
 * @returns {Value} 二元组 UnionValue
 */
function processSyncMapSwap(context: GoFrameworkCallContext, entries: Map<string, SyncMapEntry>, key: string): Value {
  const { scope, node, argvalues } = context
  const previous = entries.get(key)
  entries.set(key, { key: argvalues[0], value: argvalues[1] })
  if (!previous) {
    return makeSyncMapResultTuple(scope, node, 'syncmap_swap', new UndefinedValue(), false)
  }
  const val = addSyncMapTrace(previous.value, node, 'Swap', argvalues[0])
  return makeSyncMapResultTuple(scope, node, 'syncmap_swap', val, true)
}

/**
 * 处理 sync.Map 读写与交换方法（Load / LoadOrStore / LoadAndDelete / Swap）
 * @param context 框架调用上下文
 * @param entries sync.Map 键值表
 * @returns {Value | null} 处理结果
 */
function processSyncMapValueTupleOp(context: GoFrameworkCallContext, entries: Map<string, SyncMapEntry>): Value | null {
  const { scope, node, methodName, argvalues } = context
  const key = buildSyncMapLookupKey(argvalues[0])

  if (methodName === 'Load' && argvalues.length >= 1) {
    const found = entries.get(key)
    const val = found ? addSyncMapTrace(found.value, node, 'Load', argvalues[0]) : new UndefinedValue()
    return makeSyncMapResultTuple(scope, node, 'syncmap_load', val, Boolean(found))
  }

  if (methodName === 'LoadOrStore' && argvalues.length >= 2) {
    return processSyncMapLoadOrStore(context, entries, key)
  }

  if (methodName === 'LoadAndDelete' && argvalues.length >= 1) {
    const existing = entries.get(key)
    if (!existing) {
      return makeSyncMapResultTuple(scope, node, 'syncmap_load_and_delete', new UndefinedValue(), false)
    }
    entries.delete(key)
    const val = addSyncMapTrace(existing.value, node, 'LoadAndDelete', argvalues[0])
    return makeSyncMapResultTuple(scope, node, 'syncmap_load_and_delete', val, true)
  }

  if (methodName === 'Swap' && argvalues.length >= 2) {
    return processSyncMapSwap(context, entries, key)
  }

  return null
}

/**
 * 处理 sync.Map.Range 回调遍历
 * @param context 框架调用上下文
 * @param entries sync.Map 键值表
 * @returns {Value} UndefinedValue
 */
function processSyncMapRange(context: GoFrameworkCallContext, entries: Map<string, SyncMapEntry>): Value {
  const { scope, node, argvalues, state } = context
  const callback = argvalues[0]
  const fullAnalyzer = context.analyzer as any
  if (callback?.vtype === 'fclos' && typeof fullAnalyzer?.executeCall === 'function') {
    for (const entry of entries.values()) {
      const callArgs =
        typeof fullAnalyzer.buildCallArgs === 'function'
          ? { callArgs: fullAnalyzer.buildCallArgs(node, [entry.key, entry.value], callback) }
          : undefined
      fullAnalyzer.executeCall(node, callback, state, scope, callArgs)
    }
  }
  return new UndefinedValue()
}

/**
 * 处理 sync.Map 全量方法调用（Store / Load / LoadOrStore / LoadAndDelete / Delete / Swap / CompareAndSwap / CompareAndDelete / Range）
 * @param context 框架调用上下文
 * @returns {Value | null} 处理结果，不匹配时返回 null
 */
export function processGoSyncMapCall(context: GoFrameworkCallContext): Value | null {
  const { scope, node, methodName, receiver, argvalues } = context
  if (!GO_SYNC_MAP_METHODS.has(methodName) || !isGoSyncMapReceiver(receiver) || !receiver) return null

  const entries = getOrCreateSyncMapEntries(receiver)
  const tupleOpResult = processSyncMapValueTupleOp(context, entries)
  if (tupleOpResult) return tupleOpResult

  if (methodName === 'Store' && argvalues.length >= 2) {
    entries.set(buildSyncMapLookupKey(argvalues[0]), { key: argvalues[0], value: argvalues[1] })
    return new UndefinedValue()
  }

  if (methodName === 'Delete' && argvalues.length >= 1) {
    entries.delete(buildSyncMapLookupKey(argvalues[0]))
    return new UndefinedValue()
  }

  if (methodName === 'CompareAndSwap' && argvalues.length >= 3) {
    entries.set(buildSyncMapLookupKey(argvalues[0]), { key: argvalues[0], value: argvalues[2] })
    return makeCleanBooleanValue(scope, node, true)
  }

  if (methodName === 'CompareAndDelete' && argvalues.length >= 2) {
    const existed = entries.delete(buildSyncMapLookupKey(argvalues[0]))
    return makeCleanBooleanValue(scope, node, existed)
  }

  if (methodName === 'Range' && argvalues.length >= 1) {
    return processSyncMapRange(context, entries)
  }

  return null
}

/**
 * 判断方法名是否属于 Go 上下文与并发原语建模集合
 * @param methodName 调用方法名
 * @returns {boolean} 是否支持建模
 */
export function canProcessGoConcurrencyMethod(methodName: string): boolean {
  return GO_CONCURRENCY_METHODS.has(methodName)
}

/**
 * 统一处理 Go context / sync.Map / *http.Request.WithContext 并发与上下文原语调用
 * @param context 框架调用上下文
 * @returns {Value | null} 建模结果值，不适用时返回 null
 */
export function processGoConcurrencyCall(context: GoFrameworkCallContext): Value | null {
  const contextResult = processGoContextCall(context)
  if (contextResult) return contextResult

  return processGoSyncMapCall(context)
}

// ============================================================================
// 3. Go Channel 槽位传播建模（make(chan T) / ch <- x / <-ch / v, ok := <-ch / for v := range ch）
// ============================================================================

/**
 * 为 make(chan T) 创建带独立槽位容器的 channel 符号值
 * @param scope 当前作用域
 * @param node CallExpression AST 节点
 * @param chanTypeAst ChanType AST 节点
 * @returns {Value} channel 符号对象
 */
export function createGoChannelValue(scope: Scope, node: CallExpression, chanTypeAst: any): Value {
  const line = node.loc?.start?.line ?? 'unknown'
  const col = node.loc?.start?.column ?? '0'
  const chanObj = new ObjectValue(scope.qid, {
    sid: `<make_chan_${line}_${col}>`,
    qid: `${scope.qid}.<make_chan_${line}_${col}>`,
    parent: scope,
    loc: node.loc,
    ast: node,
  })
  chanObj.rtype = chanTypeAst
  chanObj.misc_ = {
    [GO_CHAN_BOX_FIELD]: { values: [] } as GoChannelBox,
  }
  return chanObj
}

/**
 * 判断符号值是否为 Go channel 对象
 * @param value 候选符号值
 * @returns {boolean} 是否为 channel 值
 */
export function isGoChannelValue(value: Value | null | undefined): boolean {
  if (!value || typeof value !== 'object') return false
  if (value.misc_?.[GO_CHAN_BOX_FIELD]) return true
  const rtype = value.rtype?.definiteType ?? value.rtype
  return rtype?.type === 'ChanType'
}

/**
 * 获取或创建 channel 上的槽位容器
 * @param channelVal channel 符号对象
 * @returns {GoChannelBox} 槽位容器
 */
function getOrCreateChannelBox(channelVal: Value): GoChannelBox {
  if (!channelVal.misc_) channelVal.misc_ = {}
  let box = channelVal.misc_[GO_CHAN_BOX_FIELD] as GoChannelBox | undefined
  if (!box || !Array.isArray(box.values)) {
    box = { values: [] }
    channelVal.misc_[GO_CHAN_BOX_FIELD] = box
  }
  return box
}

/**
 * 处理 Go channel 发送语句 `ch <- x`（UAST BinaryExpression operator="push"）。
 * 将发送值精确写入 channel 槽位容器，保持结构体字段灵敏且不污染 channel.members。
 * @param channelVal channel 符号对象
 * @param sentVal 发送的符号值
 * @param node 发送语句 AST 节点
 */
export function processGoChannelSend(
  channelVal: Value | null | undefined,
  sentVal: Value | null | undefined,
  node: Node
): void {
  if (!channelVal || !sentVal) return
  const box = getOrCreateChannelBox(channelVal)
  const tracedSent = sentVal.taint?.isTaintedRec
    ? (SourceLine.addSrcLineInfo(
        sentVal,
        node,
        node.loc?.sourcefile,
        'Channel Send: ',
        typeof channelVal.sid === 'string' ? channelVal.sid : 'chan'
      ) ?? sentVal)
    : sentVal

  if (!box.values.includes(tracedSent) && box.values.length < MAX_CHANNEL_STORED_VALUES) {
    box.values.push(tracedSent)
  }
}

/**
 * 从 Go channel 槽位读取已发送值（保留对象结构与字段级污点）。
 * @param scope 当前作用域
 * @param node 接收点 AST 节点
 * @param channelVal channel 符号对象
 * @returns {Value | null} 读取出的槽位值，槽位为空时返回 null
 */
export function readGoChannelSlotValue(scope: Scope, node: Node, channelVal: Value | null | undefined): Value | null {
  if (!channelVal) return null
  const box = channelVal.misc_?.[GO_CHAN_BOX_FIELD] as GoChannelBox | undefined
  if (!box || box.values.length === 0) return null

  const received =
    box.values.length === 1
      ? box.values[0]
      : new UnionValue(
          [...box.values],
          undefined,
          `${scope.qid}.<chan_recv_${node.loc?.start?.line ?? 'x'}_${node.loc?.start?.column ?? 'x'}>`,
          node
        )

  if (received?.taint?.isTaintedRec) {
    const traced = SourceLine.addSrcLineInfo(
      received,
      node,
      node.loc?.sourcefile,
      'Channel Recv: ',
      typeof channelVal.sid === 'string' ? channelVal.sid : 'chan'
    )
    return traced ?? received
  }
  return received
}

/**
 * 处理 Go channel 接收表达式 `<-ch`（UAST UnaryExpression operator="pop"）。
 * @param scope 当前作用域
 * @param node UnaryExpression AST 节点
 * @param channelVal channel 符号对象
 * @returns {Value | null} 接收到的槽位值
 */
export function processGoChannelReceive(
  scope: Scope,
  node: UnaryExpression,
  channelVal: Value | null | undefined
): Value | null {
  return readGoChannelSlotValue(scope, node, channelVal)
}

/**
 * 处理 Go comma-ok channel 接收（`v, ok := <-ch` 或 `v, ok = <-ch`）：
 * 仅第 0 个接收值携带 channel 元素与污点，第 1 个 ok 布尔值始终洁净（0 FP）。
 * @param scope 当前作用域
 * @param rhsNode 右值 AST 节点
 * @param rhsVal 右值求值结果
 * @param leftCount 左侧接收变量数量
 * @returns {Value} 若为 comma-ok 接收则返回二元组 UnionValue，否则原样返回 rhsVal
 */
export function maybeWrapGoChannelRecvTuple(
  scope: Scope,
  rhsNode: Node | null | undefined,
  rhsVal: Value,
  leftCount: number
): Value {
  if (
    leftCount === 2 &&
    rhsNode?.type === 'UnaryExpression' &&
    ((rhsNode as UnaryExpression).operator as string) === 'pop' &&
    !(rhsVal?.vtype === 'union' && (rhsVal as any).isTuple)
  ) {
    return makeTupleUnion(scope, rhsNode, 'chan_recv_ok', [rhsVal, makeCleanBooleanValue(scope, rhsNode, true)])
  }
  return rhsVal
}

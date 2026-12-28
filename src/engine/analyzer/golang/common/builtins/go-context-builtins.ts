import type { Value } from '../../../../../types/analyzer'
import type { GoFrameworkCallContext } from '../../framework-call-model'
import {
  GO_CONTEXT_KEY_FIELD,
  GO_CONTEXT_PARENT_FIELD,
  GO_CONTEXT_VALUE_FIELD,
  canProcessGoConcurrencyMethod,
  collectGoContextObjects,
  extractGoContextKeyText,
  findGoContextObject,
  getGoContextMeta,
  isGoContextPackage,
  isSameGoContextKey,
  normalizeGoContextKeyId,
  normalizeGoContextKeyText,
  normalizeGoContextKeyType,
  processGoContextCall,
  resolveGoContextValue,
  setGoContextMeta,
} from '../go-concurrency-model'

export {
  GO_CONTEXT_VALUE_FIELD,
  GO_CONTEXT_PARENT_FIELD,
  GO_CONTEXT_KEY_FIELD,
  collectGoContextObjects,
  isGoContextPackage,
  resolveGoContextValue,
  isSameGoContextKey,
  normalizeGoContextKeyType,
  normalizeGoContextKeyId,
  extractGoContextKeyText,
  normalizeGoContextKeyText,
}

/**
 * 判断方法名是否属于 Go context 内置建模集合（对外兼容转发）
 * @param methodName 调用方法名
 * @returns {boolean} 是否支持建模
 */
export function canProcessGoContextBuiltinMethod(methodName: string): boolean {
  return canProcessGoConcurrencyMethod(methodName)
}

/**
 * 处理 Go context 内置调用（对外兼容转发）
 * @param context 框架调用上下文
 * @returns {Value | null} 建模结果值
 */
export function processGoContextBuiltinCall(context: GoFrameworkCallContext): Value | null {
  return processGoContextCall(context)
}

/**
 * 在 context 元数据上写入指定字段（对外兼容转发）
 * @param target 目标 context 符号值
 * @param fieldName 字段名
 * @param value 写入值
 */
export function setGoContextMember(
  target: Value | null | undefined,
  fieldName: string,
  value: Value | null | undefined
): void {
  setGoContextMeta(target, fieldName, value)
}

/**
 * 读取 context 元数据上的指定字段（对外兼容转发）
 * @param target 目标 context 符号值
 * @param fieldName 字段名
 * @returns {Value | undefined} 元数据值
 */
export function getGoContextMember(target: Value | null | undefined, fieldName: string): Value | undefined {
  return getGoContextMeta(target, fieldName)
}

/**
 * 查找携带 Go context 链的首个对象（对外兼容转发）
 * @param value 候选符号值
 * @returns {Value | null} context 符号对象
 */
export function findGoContextValueObject(value: Value | null | undefined): Value | null {
  return findGoContextObject(value)
}

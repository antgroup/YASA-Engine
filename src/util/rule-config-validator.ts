import * as fs from 'fs'
import * as path from 'path'

export type ValidationSeverity = 'error' | 'warning'

export interface ValidationIssue {
  severity: ValidationSeverity
  code: string
  message: string
  path: string
  filePath?: string
  suggestion?: string
}

export interface ValidationStats {
  ruleEntries: number
  sources: number
  sinks: number
  sanitizers: number
  entrypoints: number
  errorCount: number
  warningCount: number
}

export interface RuleConfigValidationResult {
  valid: boolean
  filePath?: string
  issues: ValidationIssue[]
  stats: ValidationStats
}

export interface ValidateRuleConfigOptions {
  checkerConfigPath?: string
  knownCheckerIds?: Iterable<string>
  strictWarnings?: boolean
  strictCheckerIds?: boolean
  filePath?: string
}

export interface FormatReportOptions {
  verbose?: boolean
  json?: boolean
}

interface ParenGroup {
  start: number
  end: number
  body: string
}

type IssuePusher = (issue: Omit<ValidationIssue, 'filePath'>) => void

const KNOWN_SOURCE_SECTIONS = new Set(['TaintSource', 'FuncCallArgTaintSource', 'FuncCallReturnValueTaintSource'])

const KNOWN_SINK_SECTIONS = new Set([
  'FuncCallTaintSink',
  'ObjectTaintSink',
  'MemberAccessTaintSink',
  'AssignmentTaintSink',
])

const KNOWN_SANITIZER_TYPES = new Set([
  'BinaryOperationSanitizer',
  'FunctionCallSanitizer',
  'MemberAccessSanitizer',
  'UnaryOperationSanitizer',
])

const DEFAULT_CHECKER_CONFIG_PATH = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const UNBOUNDED_QUANTIFIER_MAX_THRESHOLD = 50
const ALLOWED_FSIG_CHAR_RE = /^[A-Za-z0-9_.*:/\\$<>()[\]@,\- ]+$/
const SINGLE_ATOM_BRANCH_RE = /^(\\[dDwWsS.]|\\[^\s]|\[(?:\\.|[^\]])+\]|[^\\[\]()|?*+{}])([+*?]|\{\d+(?:,\d*)?\})?\??$/

const ASCII_SAMPLE_CHARS: string[] = (() => {
  const chars = [' ', '\t', '\n', '\r']
  for (let code = 33; code <= 126; code++) {
    chars.push(String.fromCharCode(code))
  }
  return chars
})()

let cachedDefaultCheckerIds: Set<string> | null = null

/**
 * 判断值是否为纯 JSON 对象（非 null、非数组）
 * @param value 待判断值
 * @returns {boolean} 是否为普通对象
 */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * 从 checker-config.json 加载全部已注册 checkerId 集合
 * @param checkerConfigPath 自定义 checker-config.json 路径
 * @returns {Set<string>} 已注册 checkerId 集合
 */
export function loadKnownCheckerIds(checkerConfigPath?: string): Set<string> {
  const resolvedPath = checkerConfigPath ? path.resolve(checkerConfigPath) : DEFAULT_CHECKER_CONFIG_PATH
  if (!checkerConfigPath && cachedDefaultCheckerIds) {
    return cachedDefaultCheckerIds
  }
  const ids = new Set<string>()
  if (!fs.existsSync(resolvedPath)) {
    return ids
  }
  try {
    const raw = fs.readFileSync(resolvedPath, 'utf8')
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item && typeof item.checkerId === 'string' && item.checkerId.trim() !== '') {
          ids.add(item.checkerId.trim())
        }
      }
    }
  } catch {
    return ids
  }
  if (!checkerConfigPath) {
    cachedDefaultCheckerIds = ids
  }
  return ids
}

/**
 * 提取正则表达式中所有括号分组位置与内容（忽略字符类及转义括号）
 * @param pattern 正则表达式字符串
 * @returns {ParenGroup[]} 括号分组列表
 */
function extractParenthesizedGroups(pattern: string): ParenGroup[] {
  const groups: ParenGroup[] = []
  const stack: number[] = []
  let inCharClass = false

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]
    if (ch === '\\') {
      i += 1
      continue
    }
    if (inCharClass) {
      if (ch === ']') inCharClass = false
      continue
    }
    if (ch === '[') {
      inCharClass = true
      continue
    }
    if (ch === '(') {
      stack.push(i)
    } else if (ch === ')' && stack.length > 0) {
      const start = stack.pop() as number
      groups.push({ start, end: i, body: pattern.slice(start + 1, i) })
    }
  }
  return groups
}

/**
 * 读取指定偏移处的正则量词标记
 * @param pattern 正则表达式字符串
 * @param index 起始下标
 * @returns {string | null} 量词文本，无量词时返回 null
 */
function readQuantifierAt(pattern: string, index: number): string | null {
  if (index >= pattern.length) return null
  const ch = pattern[index]
  if (ch === '+' || ch === '*') {
    return pattern[index + 1] === '?' ? `${ch}?` : ch
  }
  if (ch === '{') {
    const match = /^\{\d+,\d*\}\??/.exec(pattern.slice(index))
    if (match) return match[0]
  }
  return null
}

/**
 * 判断量词是否为无界量词（+ / * / {m,}）或超大上限量词（max >= 50），放行 {1,3} 等安全有界量词
 * @param quant 量词字符串
 * @returns {boolean} 是否属于高回溯风险量词
 */
function isUnboundedQuantifier(quant: string): boolean {
  if (quant.startsWith('+') || quant.startsWith('*')) return true
  const rangeMatch = /^\{(\d+),(\d*)\}/.exec(quant)
  if (!rangeMatch) return false
  const [, , max] = rangeMatch
  if (max === '') return true
  return Number(max) >= UNBOUNDED_QUANTIFIER_MAX_THRESHOLD
}

/**
 * 按顶层 `|` 拆分分组内的候选分支
 * @param expr 分组内部表达式
 * @returns {string[]} 顶层分支数组
 */
function splitTopLevelAlternation(expr: string): string[] {
  const parts: string[] = []
  let depth = 0
  let inCharClass = false
  let last = 0
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i]
    if (ch === '\\') {
      i += 1
      continue
    }
    if (inCharClass) {
      if (ch === ']') inCharClass = false
      continue
    }
    if (ch === '[') {
      inCharClass = true
    } else if (ch === '(') {
      depth += 1
    } else if (ch === ')') {
      depth = Math.max(0, depth - 1)
    } else if (ch === '|' && depth === 0) {
      parts.push(expr.slice(last, i))
      last = i + 1
    }
  }
  parts.push(expr.slice(last))
  return parts
}

/**
 * 判断表达式内部是否存在无界或超大上限量词
 * @param expr 正则片段
 * @returns {boolean} 是否含无界量词
 */
function hasUnboundedQuantifierToken(expr: string): boolean {
  let inCharClass = false
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i]
    if (ch === '\\') {
      i += 1
      continue
    }
    if (inCharClass) {
      if (ch === ']') inCharClass = false
      continue
    }
    if (ch === '[') {
      inCharClass = true
      continue
    }
    const q = readQuantifierAt(expr, i)
    if (q && isUnboundedQuantifier(q)) {
      return true
    }
  }
  return false
}

/**
 * 判断分组是否为带明确转义定界符的线性重复组（如 `\.\w+\([^)]*\)`）
 * @param inner 分组内部表达式
 * @returns {boolean} 是否为线性定界组
 */
function isDelimitedLinearGroup(inner: string): boolean {
  if (/\.\*|\.\+|\[\\s\\S\]\*|\[\\s\\S\]\+/.test(inner)) return false
  const startsWithEscapedPunct = /^\\[.,:;([{/\\-]/.test(inner)
  const endsWithEscapedPunct = /\\[.,:;)\]}\\/-]$/.test(inner)
  return startsWithEscapedPunct && endsWithEscapedPunct
}

/**
 * 判断长字符串是否为短字符串的整数倍精确重复（如 "aa" 是 "a" 的重复，而 "foobar" 不是 "foo" 的重复）
 * @param longer 较长分支
 * @param shorter 较短分支
 * @returns {boolean} 是否为整数倍重复
 */
function isExactRepetitionOf(longer: string, shorter: string): boolean {
  if (!shorter || longer.length <= shorter.length || longer.length % shorter.length !== 0) {
    return false
  }
  return shorter.repeat(longer.length / shorter.length) === longer
}

/**
 * 提取单字符/字符类原子分支的基础字符匹配正则
 * @param branch 候选分支表达式
 * @returns {RegExp | null} 单字符匹配正则，非单原子分支时返回 null
 */
function compileSingleAtomMatcher(branch: string): RegExp | null {
  const match = SINGLE_ATOM_BRANCH_RE.exec(branch)
  if (!match) return null
  try {
    return new RegExp(`^(?:${match[1]})$`)
  } catch {
    return null
  }
}

/**
 * 判断两个候选分支在重复量词下是否会导致真正指数级回溯：
 * - 完全相同分支，如 `(a|a)+`
 * - 精确重复前缀，如 `(a|aa)+`、`(ab|abab)+`
 * - 字符集相交的单原子分支，如 `(\w+|\d+)+`、`(\w|\d)+`、`([a-z]|[a-f])+`
 * 不误报 `(foo|foobar)+` 等非指数分支。
 * @param a 分支 A
 * @param b 分支 B
 * @returns {boolean} 是否存在指数重叠
 */
function areBranchesExponentiallyOverlapping(a: string, b: string): boolean {
  if (!a || !b) return false
  if (a === b) return true
  if (isExactRepetitionOf(a, b) || isExactRepetitionOf(b, a)) return true

  const matcherA = compileSingleAtomMatcher(a)
  const matcherB = compileSingleAtomMatcher(b)
  if (!matcherA || !matcherB) return false
  return ASCII_SAMPLE_CHARS.some((ch) => matcherA.test(ch) && matcherB.test(ch))
}

/**
 * 剥离括号分组的非捕获/命名捕获前缀；前瞻断言返回 null 表示跳过
 * @param body 原始分组内容
 * @returns {string | null} 清理后的分组内容
 */
function stripGroupPrefix(body: string): string | null {
  if (body.startsWith('?:')) return body.slice(2)
  if (/^\?<[^>]+>/.test(body)) return body.replace(/^\?<[^>]+>/, '')
  if (/^\?[=!]/.test(body)) return null
  return body
}

/**
 * 检测分组内是否存在重叠分支
 * @param inner 剥离前缀后的分组内容
 * @returns {boolean} 是否存在指数重叠分支
 */
function hasOverlappingAlternation(inner: string): boolean {
  const branches = splitTopLevelAlternation(inner)
    .map((b) => b.trim())
    .filter(Boolean)
  if (branches.length < 2) return false
  for (let i = 0; i < branches.length; i++) {
    for (let j = i + 1; j < branches.length; j++) {
      if (areBranchesExponentiallyOverlapping(branches[i], branches[j])) {
        return true
      }
    }
  }
  return false
}

/**
 * 检测正则表达式中的常见灾难性回溯（ReDoS）风险：
 * 1. 嵌套无界或超大上限（max >= 50）量词（如 `(a+)+`, `([a-z]+)*`, `(\w+\s*)+`, `(.*)+`）
 * 2. 重复组内的指数重叠分支（如 `(a|a)+`, `(a|aa)+`, `(\w+|\d+)+`）
 * 放行安全有界量词（如 `(\d{1,3}\.){1,3}`）、非指数分支（如 `(foo|foobar)+`）与线性定界组（如 `(?:\.\w+\([^)]*\))*`）。
 * @param pattern 正则表达式字符串
 * @returns {string | null} 命中的风险原因描述，未发现风险时返回 null
 */
export function detectCatastrophicBacktracking(pattern: string): string | null {
  if (!pattern || typeof pattern !== 'string') return null

  const groups = extractParenthesizedGroups(pattern)
  for (const group of groups) {
    const outerQuantifier = readQuantifierAt(pattern, group.end + 1)
    if (!outerQuantifier || !isUnboundedQuantifier(outerQuantifier)) continue

    const inner = stripGroupPrefix(group.body)
    if (inner === null) continue

    if (hasOverlappingAlternation(inner)) {
      return `overlapping alternation inside quantified group "(${group.body})${outerQuantifier}"`
    }

    if (hasUnboundedQuantifierToken(inner) && !isDelimitedLinearGroup(inner)) {
      return `nested unbounded quantifier in "(${group.body})${outerQuantifier}"`
    }
  }

  return null
}

/**
 * 规范化 JSON 值用于键序无关的重复规则检测
 * @param value 待规范化的规则对象或子值
 * @returns {string} 规范化序列化字符串
 */
function canonicalizeForDedup(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeForDedup(v)).join(',')}]`
  }
  if (isPlainObject(value)) {
    const sortedKeys = Object.keys(value).sort()
    const pairs = sortedKeys.map((k) => `${JSON.stringify(k)}:${canonicalizeForDedup(value[k])}`).join(',')
    return `{${pairs}}`
  }
  return JSON.stringify(value)
}

/**
 * 校验参数索引选择器是否合法（整数 >= -1、数字串、"*" 或范围如 "0:"）
 * @param val 选择器值
 * @returns {boolean} 是否合法
 */
function isValidIndexSelector(val: unknown): boolean {
  if (val === '*') return true
  if (typeof val === 'number') {
    return Number.isInteger(val) && val >= -1
  }
  if (typeof val === 'string') {
    const trimmed = val.trim()
    return trimmed === '*' || (/^-?\d+$/.test(trimmed) && Number(trimmed) >= -1) || /^\d+:\d*$/.test(trimmed)
  }
  return false
}

/**
 * 检查 fsig 中的括号（() / [] / <>）是否成对平衡（兼容 PHP `->` 操作符）
 * @param fsig 方法签名字符串
 * @returns {boolean} 括号是否平衡
 */
function hasBalancedFsigBrackets(fsig: string): boolean {
  const stack: string[] = []
  const expectedCloser: Record<string, string> = { '(': ')', '[': ']', '<': '>' }
  const closers = new Set([')', ']', '>'])

  for (let i = 0; i < fsig.length; i++) {
    const ch = fsig[i]
    if (ch === '>' && i > 0 && fsig[i - 1] === '-') {
      continue
    }
    if (ch in expectedCloser) {
      stack.push(expectedCloser[ch])
    } else if (closers.has(ch) && (stack.length === 0 || stack.pop() !== ch)) {
      return false
    }
  }
  return stack.length === 0
}

/**
 * 判断字符串是否包含 ASCII 控制字符（0x00-0x1F 或 0x7F）
 * @param text 待检测字符串
 * @returns {boolean} 是否包含控制字符
 */
function containsControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

/**
 * 校验字面量/点分路径/glob 形态的 fsig 字符串（不按正则编译，完整支持 `(*sql.DB).Query` 等 Go 指针接收者与多语言符号）
 * @param fsig fsig 字符串
 * @param itemPath 当前规则 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateFsigString(fsig: string, itemPath: string, pushIssue: IssuePusher): void {
  if (fsig.trim() === '') {
    pushIssue({
      severity: 'error',
      code: 'INVALID_FSIG',
      path: `${itemPath}.fsig`,
      message: 'fsig must not be an empty or whitespace-only string',
    })
    return
  }
  if (containsControlChar(fsig)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_FSIG',
      path: `${itemPath}.fsig`,
      message: `fsig "${fsig}" contains illegal control characters`,
    })
    return
  }
  if (!hasBalancedFsigBrackets(fsig)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_FSIG',
      path: `${itemPath}.fsig`,
      message: `Invalid fsig "${fsig}": unbalanced brackets or parentheses`,
      suggestion: 'Ensure all (), [], and <> delimiters are properly balanced.',
    })
    return
  }
  if (!ALLOWED_FSIG_CHAR_RE.test(fsig)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_FSIG',
      path: `${itemPath}.fsig`,
      message: `Invalid fsig "${fsig}": contains characters outside supported symbol/receiver/glob syntax`,
      suggestion: 'Use fregex for regular expression matching instead of fsig.',
    })
  }
}

/**
 * 校验正则字段（fregex / targetValue）的语法合法性与 ReDoS 风险
 * @param pattern 正则值
 * @param fieldPath 字段 JSONPath
 * @param fieldName 字段名称
 * @param pushIssue 问题收集回调
 */
function validateRegexField(pattern: unknown, fieldPath: string, fieldName: string, pushIssue: IssuePusher): void {
  if (typeof pattern !== 'string' || pattern.trim() === '') {
    pushIssue({
      severity: 'error',
      code: 'INVALID_REGEX',
      path: fieldPath,
      message: `${fieldName} must be a non-empty regular expression string`,
    })
    return
  }
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern)
  } catch (err: any) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_REGEX',
      path: fieldPath,
      message: `Invalid regular expression in ${fieldName} "${pattern}": ${err?.message ?? String(err)}`,
    })
    return
  }
  const redosReason = detectCatastrophicBacktracking(pattern)
  if (redosReason) {
    pushIssue({
      severity: 'warning',
      code: 'REDOS_RISK_REGEX',
      path: fieldPath,
      message: `Potential catastrophic backtracking in ${fieldName} "${pattern}": ${redosReason}`,
      suggestion: 'Avoid nested unbounded quantifiers or overlapping alternations inside repeated groups.',
    })
  }
}

/**
 * 校验单个 argNode 选择器是否有效
 * @param v 选择器值
 * @returns {boolean} 是否有效
 */
function isValidSingleArgNode(v: unknown): boolean {
  return (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isInteger(v) && v >= -1)
}

/**
 * 校验 argNode 字段合法性
 * @param argNode argNode 字段值
 * @param itemPath 规则项 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateArgNodeField(argNode: unknown, itemPath: string, pushIssue: IssuePusher): void {
  const isValid =
    isValidSingleArgNode(argNode) ||
    (Array.isArray(argNode) && argNode.length > 0 && argNode.every(isValidSingleArgNode))
  if (!isValid) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_ARG_NODE',
      path: `${itemPath}.argNode`,
      message: 'argNode must be a non-empty string, integer >= -1, or non-empty array of selectors',
    })
  }
}

/**
 * 校验 fclos 字段合法性
 * @param fclos fclos 字段值
 * @param itemPath 规则项 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateFclosField(fclos: unknown, itemPath: string, pushIssue: IssuePusher): void {
  const isValidString = typeof fclos === 'string' && fclos.trim() !== ''
  const isValidObject = isPlainObject(fclos) && Object.keys(fclos).length > 0
  if (!isValidString && !isValidObject) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_FCLOS',
      path: `${itemPath}.fclos`,
      message: 'fclos must be a non-empty string or non-empty selector object',
    })
  }
}

/**
 * 校验规则项通用可选字段（kind / argNode / fclos / calleeType）
 * @param item 规则项对象
 * @param itemPath 规则项 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateCommonOptionalFields(item: Record<string, unknown>, itemPath: string, pushIssue: IssuePusher): void {
  if ('kind' in item && item.kind !== undefined && (typeof item.kind !== 'string' || item.kind.trim() === '')) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_KIND',
      path: `${itemPath}.kind`,
      message: `kind must be a non-empty string, got ${typeof item.kind}`,
    })
  }

  if ('argNode' in item && item.argNode !== undefined) {
    validateArgNodeField(item.argNode, itemPath, pushIssue)
  }

  if ('fclos' in item && item.fclos !== undefined) {
    validateFclosField(item.fclos, itemPath, pushIssue)
  }

  if ('calleeType' in item && item.calleeType !== undefined && typeof item.calleeType !== 'string') {
    pushIssue({
      severity: 'error',
      code: 'INVALID_CALLEE_TYPE',
      path: `${itemPath}.calleeType`,
      message: `calleeType must be a string, got ${typeof item.calleeType}`,
    })
  }
}

/**
 * 校验 args 参数索引数组
 * @param value args 字段值
 * @param fieldPath 字段 JSONPath
 * @param required 是否必填
 * @param pushIssue 问题收集回调
 */
function validateArgsArray(value: unknown, fieldPath: string, required: boolean, pushIssue: IssuePusher): void {
  if (value === undefined) {
    if (required) {
      pushIssue({
        severity: 'error',
        code: 'MISSING_ARGS_FIELD',
        path: fieldPath,
        message: 'args array is required for this rule item',
      })
    }
    return
  }
  if (!Array.isArray(value) || value.length === 0) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_ARGS_FIELD',
      path: fieldPath,
      message: 'args must be a non-empty array of argument indices (integer >= -1, numeric string, or "*")',
    })
    return
  }
  for (let i = 0; i < value.length; i++) {
    if (!isValidIndexSelector(value[i])) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_ARGS_FIELD',
        path: `${fieldPath}[${i}]`,
        message: `Invalid args selector ${JSON.stringify(value[i])}; expected integer >= -1, numeric string, or "*"`,
      })
    }
  }
}

/**
 * 校验返回值索引数组 values
 * @param value values 字段值
 * @param fieldPath 字段 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateValuesArray(value: unknown, fieldPath: string, pushIssue: IssuePusher): void {
  if (value === undefined) return
  if (!Array.isArray(value) || value.length === 0) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_VALUES_FIELD',
      path: fieldPath,
      message: 'values must be a non-empty array of return value indices (integer >= 0, numeric string, or "*")',
    })
    return
  }
  for (let i = 0; i < value.length; i++) {
    const v = value[i]
    const valid =
      v === '*' ||
      (typeof v === 'number' && Number.isInteger(v) && v >= 0) ||
      (typeof v === 'string' && (v.trim() === '*' || /^\d+$/.test(v.trim())))
    if (!valid) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_VALUES_FIELD',
        path: `${fieldPath}[${i}]`,
        message: `Invalid values selector ${JSON.stringify(v)}; expected non-negative integer, numeric string, or "*"`,
      })
    }
  }
}

/**
 * 校验函数调用类规则的 fsig / fregex 匹配器
 * @param item 规则项对象
 * @param itemPath 规则项 JSONPath
 * @param pushIssue 问题收集回调
 */
function validateCallMatcher(item: Record<string, unknown>, itemPath: string, pushIssue: IssuePusher): void {
  const hasFsig = 'fsig' in item && item.fsig !== undefined
  const hasFregex = 'fregex' in item && item.fregex !== undefined

  if (!hasFsig && !hasFregex) {
    pushIssue({
      severity: 'error',
      code: 'MISSING_FUNC_MATCHER',
      path: itemPath,
      message: 'Function call rule requires at least one of "fsig" or "fregex"',
    })
    return
  }

  if (hasFsig) {
    if (typeof item.fsig !== 'string') {
      pushIssue({
        severity: 'error',
        code: 'INVALID_FSIG',
        path: `${itemPath}.fsig`,
        message: `fsig must be a string, got ${typeof item.fsig}`,
      })
    } else if (item.fsig.trim() === '' && !hasFregex) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_FSIG',
        path: `${itemPath}.fsig`,
        message: 'fsig must not be empty when fregex is not provided',
      })
    } else if (item.fsig.trim() !== '') {
      validateFsigString(item.fsig, itemPath, pushIssue)
    }
  }

  if (hasFregex) {
    validateRegexField(item.fregex, `${itemPath}.fregex`, 'fregex', pushIssue)
  }
}

/**
 * 从单组 sanitizer 数组收集所有非空 id
 * @param items sanitizer 条目数组
 * @param targetSet 目标 id 集合
 */
function collectSanitizerIdsFromArray(items: unknown[], targetSet: Set<string>): void {
  for (const san of items) {
    if (isPlainObject(san) && typeof san.id === 'string' && san.id.trim() !== '') {
      targetSet.add(san.id)
    }
  }
}

/**
 * 收集全配置文件已定义的 sanitizer id 集合（同时兼容数组形态与按节分组的对象形态）
 * @param rawConfig 顶层规则配置数组
 * @returns {Set<string>} 所有已定义的 sanitizer id
 */
function collectDefinedSanitizerIds(rawConfig: unknown[]): Set<string> {
  const definedIds = new Set<string>()
  for (const entry of rawConfig) {
    if (!isPlainObject(entry)) continue
    if (Array.isArray(entry.sanitizers)) {
      collectSanitizerIdsFromArray(entry.sanitizers, definedIds)
    } else if (isPlainObject(entry.sanitizers)) {
      for (const sectionItems of Object.values(entry.sanitizers)) {
        if (Array.isArray(sectionItems)) {
          collectSanitizerIdsFromArray(sectionItems, definedIds)
        }
      }
    }
  }
  return definedIds
}

/**
 * 上报未在 checker-config.json 中注册的 checkerIds 问题
 * @param unknownList 未注册 checkerId 及其下标列表
 * @param isDeadEntry 是否所有 checkerIds 均未注册
 * @param strictCheckerIds 是否开启严格模式
 * @param entryPath 规则项 JSONPath
 * @param pushIssue 问题收集回调
 */
function reportUnknownCheckerIds(
  unknownList: Array<{ idx: number; id: string }>,
  isDeadEntry: boolean,
  strictCheckerIds: boolean,
  entryPath: string,
  pushIssue: IssuePusher
): void {
  for (const item of unknownList) {
    pushIssue({
      severity: isDeadEntry || strictCheckerIds ? 'error' : 'warning',
      code: isDeadEntry ? 'NO_REGISTERED_CHECKER_ID' : 'UNKNOWN_CHECKER_ID',
      path: `${entryPath}.checkerIds[${item.idx}]`,
      message: isDeadEntry
        ? `Unknown checkerId "${item.id}" (none of the checkerIds in this rule entry are registered in checker-config.json)`
        : `checkerId "${item.id}" is not registered in checker-config.json`,
      suggestion: isDeadEntry
        ? 'Verify spelling against resource/checker/checker-config.json.'
        : 'Remove deprecated/unregistered checkerId or register it in resource/checker/checker-config.json.',
    })
  }
}

/**
 * 校验规则项的 checkerIds 注册与去重
 * @param entry 规则项对象
 * @param entryPath 规则项 JSONPath
 * @param knownCheckers 已注册 checkerId 集合
 * @param strictCheckerIds 是否将部分未知 checkerId 升级为 error
 * @param pushIssue 问题收集回调
 */
function validateEntryCheckerIds(
  entry: Record<string, unknown>,
  entryPath: string,
  knownCheckers: Set<string>,
  strictCheckerIds: boolean,
  pushIssue: IssuePusher
): void {
  if (!Array.isArray(entry.checkerIds) || entry.checkerIds.length === 0) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_CHECKER_IDS',
      path: `${entryPath}.checkerIds`,
      message: 'Each rule entry must declare a non-empty checkerIds string array',
    })
    return
  }

  const seenCheckerIds = new Set<string>()
  let validRegisteredCount = 0
  const unknownList: Array<{ idx: number; id: string }> = []

  for (let i = 0; i < entry.checkerIds.length; i++) {
    const cid = entry.checkerIds[i]
    if (typeof cid !== 'string' || cid.trim() === '') {
      pushIssue({
        severity: 'error',
        code: 'INVALID_CHECKER_IDS',
        path: `${entryPath}.checkerIds[${i}]`,
        message: 'checkerId must be a non-empty string',
      })
      continue
    }
    if (seenCheckerIds.has(cid)) {
      pushIssue({
        severity: 'warning',
        code: 'DUPLICATE_CHECKER_ID',
        path: `${entryPath}.checkerIds[${i}]`,
        message: `Duplicate checkerId "${cid}" in checkerIds`,
      })
    }
    seenCheckerIds.add(cid)

    if (knownCheckers.size > 0) {
      if (knownCheckers.has(cid)) validRegisteredCount += 1
      else unknownList.push({ idx: i, id: cid })
    }
  }

  if (knownCheckers.size > 0 && unknownList.length > 0) {
    reportUnknownCheckerIds(unknownList, validRegisteredCount === 0, strictCheckerIds, entryPath, pushIssue)
  }
}

/**
 * 校验单个 source section 下的全部条目
 * @param sectionName source 节名称
 * @param sectionItems 条目数组
 * @param secPath 节 JSONPath
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateSourceSectionItems(
  sectionName: string,
  sectionItems: unknown[],
  secPath: string,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  const seen = new Map<string, number>()
  for (let i = 0; i < sectionItems.length; i++) {
    const item = sectionItems[i]
    const itemPath = `${secPath}[${i}]`
    stats.sources += 1

    if (!isPlainObject(item)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SOURCE_ITEM',
        path: itemPath,
        message: 'Source rule item must be a JSON object',
      })
      continue
    }

    const dedupKey = canonicalizeForDedup(item)
    if (seen.has(dedupKey)) {
      pushIssue({
        severity: 'warning',
        code: 'DUPLICATE_RULE_ITEM',
        path: itemPath,
        message: `Duplicate source rule item (same as index ${seen.get(dedupKey)})`,
      })
    } else {
      seen.set(dedupKey, i)
    }

    validateCommonOptionalFields(item, itemPath, pushIssue)

    if (sectionName === 'TaintSource') {
      if (typeof item.path !== 'string' || item.path.trim() === '') {
        pushIssue({
          severity: 'error',
          code: 'MISSING_SOURCE_PATH',
          path: `${itemPath}.path`,
          message: 'TaintSource item requires a non-empty string "path"',
        })
      }
    } else if (sectionName === 'FuncCallArgTaintSource') {
      validateCallMatcher(item, itemPath, pushIssue)
      validateArgsArray(item.args, `${itemPath}.args`, false, pushIssue)
    } else if (sectionName === 'FuncCallReturnValueTaintSource') {
      validateCallMatcher(item, itemPath, pushIssue)
      validateValuesArray(item.values, `${itemPath}.values`, pushIssue)
    }
  }
}

/**
 * 校验规则项的 sources 对象
 * @param sources sources 字段值
 * @param entryPath 规则项 JSONPath
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateEntrySources(
  sources: unknown,
  entryPath: string,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  if (sources === undefined) return
  if (!isPlainObject(sources)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_SOURCES_SECTION',
      path: `${entryPath}.sources`,
      message: 'sources must be a JSON object',
    })
    return
  }

  for (const [sectionName, sectionItems] of Object.entries(sources)) {
    const secPath = `${entryPath}.sources.${sectionName}`
    if (!KNOWN_SOURCE_SECTIONS.has(sectionName)) {
      pushIssue({
        severity: 'warning',
        code: 'UNKNOWN_SOURCE_SECTION',
        path: secPath,
        message: `Unrecognized source section "${sectionName}"`,
      })
    }
    if (!Array.isArray(sectionItems)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SOURCES_SECTION',
        path: secPath,
        message: `Source section "${sectionName}" must be an array`,
      })
      continue
    }
    validateSourceSectionItems(sectionName, sectionItems, secPath, stats, pushIssue)
  }
}

/**
 * 校验 sink 项的 attribute 与 sanitizerIds 字段
 * @param item sink 规则项
 * @param itemPath 规则项 JSONPath
 * @param definedSanitizerIds 全配置已定义的 sanitizer id 集合
 * @param pushIssue 问题收集回调
 */
function validateSinkMetadataFields(
  item: Record<string, unknown>,
  itemPath: string,
  definedSanitizerIds: Set<string>,
  pushIssue: IssuePusher
): void {
  if ('attribute' in item && item.attribute !== undefined) {
    const attr = item.attribute
    const validAttr =
      (typeof attr === 'string' && attr.trim() !== '') ||
      (Array.isArray(attr) && attr.length > 0 && attr.every((a) => typeof a === 'string' && a.trim() !== ''))
    if (!validAttr) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_ATTRIBUTE',
        path: `${itemPath}.attribute`,
        message: 'attribute must be a non-empty string or non-empty string array',
      })
    }
  }

  if (!('sanitizerIds' in item) || item.sanitizerIds === undefined) return
  if (!Array.isArray(item.sanitizerIds)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_SANITIZER_IDS',
      path: `${itemPath}.sanitizerIds`,
      message: 'sanitizerIds must be an array of sanitizer id strings',
    })
    return
  }

  for (let j = 0; j < item.sanitizerIds.length; j++) {
    const sid = item.sanitizerIds[j]
    if (typeof sid !== 'string' || sid.trim() === '') {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SANITIZER_IDS',
        path: `${itemPath}.sanitizerIds[${j}]`,
        message: 'Each sanitizerId must be a non-empty string',
      })
    } else if (!definedSanitizerIds.has(sid)) {
      pushIssue({
        severity: 'warning',
        code: 'UNKNOWN_SANITIZER_ID',
        path: `${itemPath}.sanitizerIds[${j}]`,
        message: `Referenced sanitizerId "${sid}" is not defined in sanitizers[]`,
      })
    }
  }
}

/**
 * 判断 FuncCallTaintSink 是否使用了 args 以外的替代参数选择器
 * @param item sink 规则项
 * @returns {boolean} 是否包含替代选择器
 */
function hasAlternativeSinkSelector(item: Record<string, unknown>): boolean {
  return (
    Array.isArray(item.selectors) ||
    Array.isArray(item.positions) ||
    Array.isArray(item.paramNames) ||
    Array.isArray(item.keywordNames) ||
    Array.isArray(item.argTypes) ||
    item.includeReceiver === true ||
    item.argNode !== undefined
  )
}

/**
 * 校验单个 sink section 下的全部条目
 * @param sectionName sink 节名称
 * @param sectionItems 条目数组
 * @param secPath 节 JSONPath
 * @param definedSanitizerIds 已定义 sanitizer id 集合
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateSinkSectionItems(
  sectionName: string,
  sectionItems: unknown[],
  secPath: string,
  definedSanitizerIds: Set<string>,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  const seen = new Map<string, number>()
  for (let i = 0; i < sectionItems.length; i++) {
    const item = sectionItems[i]
    const itemPath = `${secPath}[${i}]`
    stats.sinks += 1

    if (!isPlainObject(item)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SINK_ITEM',
        path: itemPath,
        message: 'Sink rule item must be a JSON object',
      })
      continue
    }

    const dedupKey = canonicalizeForDedup(item)
    if (seen.has(dedupKey)) {
      pushIssue({
        severity: 'warning',
        code: 'DUPLICATE_RULE_ITEM',
        path: itemPath,
        message: `Duplicate sink rule item (same as index ${seen.get(dedupKey)})`,
      })
    } else {
      seen.set(dedupKey, i)
    }

    validateCommonOptionalFields(item, itemPath, pushIssue)

    if (sectionName === 'FuncCallTaintSink') {
      validateCallMatcher(item, itemPath, pushIssue)
      validateArgsArray(item.args, `${itemPath}.args`, !hasAlternativeSinkSelector(item), pushIssue)
    }

    validateSinkMetadataFields(item, itemPath, definedSanitizerIds, pushIssue)
  }
}

/**
 * 校验规则项的 sinks 对象
 * @param sinks sinks 字段值
 * @param entryPath 规则项 JSONPath
 * @param definedSanitizerIds 已定义 sanitizer id 集合
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateEntrySinks(
  sinks: unknown,
  entryPath: string,
  definedSanitizerIds: Set<string>,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  if (sinks === undefined) return
  if (!isPlainObject(sinks)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_SINKS_SECTION',
      path: `${entryPath}.sinks`,
      message: 'sinks must be a JSON object',
    })
    return
  }

  for (const [sectionName, sectionItems] of Object.entries(sinks)) {
    const secPath = `${entryPath}.sinks.${sectionName}`
    if (!KNOWN_SINK_SECTIONS.has(sectionName)) {
      pushIssue({
        severity: 'warning',
        code: 'UNKNOWN_SINK_SECTION',
        path: secPath,
        message: `Unrecognized sink section "${sectionName}"`,
      })
    }
    if (!Array.isArray(sectionItems)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SINKS_SECTION',
        path: secPath,
        message: `Sink section "${sectionName}" must be an array`,
      })
      continue
    }
    validateSinkSectionItems(sectionName, sectionItems, secPath, definedSanitizerIds, stats, pushIssue)
  }
}

/**
 * 校验单个 sanitizer 条目的 id 与 sanitizerType
 * @param san sanitizer 对象
 * @param sanPath JSONPath
 * @param seenSanIds 已见 sanitizer id 集合
 * @param pushIssue 问题收集回调
 */
function validateSanitizerIdentity(
  san: Record<string, unknown>,
  sanPath: string,
  seenSanIds: Set<string>,
  pushIssue: IssuePusher
): void {
  if (typeof san.id !== 'string' || san.id.trim() === '') {
    pushIssue({
      severity: 'error',
      code: 'MISSING_SANITIZER_ID',
      path: `${sanPath}.id`,
      message: 'Sanitizer item requires a non-empty string "id"',
    })
  } else if (seenSanIds.has(san.id)) {
    pushIssue({
      severity: 'warning',
      code: 'DUPLICATE_SANITIZER_ID',
      path: `${sanPath}.id`,
      message: `Duplicate sanitizer id "${san.id}"`,
    })
  } else {
    seenSanIds.add(san.id)
  }

  if (typeof san.sanitizerType === 'string' && !KNOWN_SANITIZER_TYPES.has(san.sanitizerType)) {
    pushIssue({
      severity: 'warning',
      code: 'UNKNOWN_SANITIZER_TYPE',
      path: `${sanPath}.sanitizerType`,
      message: `Unrecognized sanitizerType "${san.sanitizerType}"`,
    })
  }
}

/**
 * 校验单个 sanitizer 条目的匹配器与参数字段
 * @param san sanitizer 对象
 * @param sanPath JSONPath
 * @param pushIssue 问题收集回调
 */
function validateSanitizerMatchers(san: Record<string, unknown>, sanPath: string, pushIssue: IssuePusher): void {
  if ('fsig' in san && san.fsig !== undefined) {
    if (typeof san.fsig !== 'string') {
      pushIssue({
        severity: 'error',
        code: 'INVALID_FSIG',
        path: `${sanPath}.fsig`,
        message: `fsig must be a string, got ${typeof san.fsig}`,
      })
    } else {
      validateFsigString(san.fsig, sanPath, pushIssue)
    }
  }
  if ('fregex' in san && san.fregex !== undefined) {
    validateRegexField(san.fregex, `${sanPath}.fregex`, 'fregex', pushIssue)
  }
  if ('targetValue' in san && san.targetValue !== undefined) {
    validateRegexField(san.targetValue, `${sanPath}.targetValue`, 'targetValue', pushIssue)
  }
  if ('args' in san && san.args !== undefined) {
    validateArgsArray(san.args, `${sanPath}.args`, false, pushIssue)
  }
}

/**
 * 校验 sanitizer 数组
 * @param items sanitizer 数组
 * @param basePath 数组 JSONPath
 * @param requireId 是否要求必填 id
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateSanitizerArray(
  items: unknown[],
  basePath: string,
  requireId: boolean,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  const seen = new Map<string, number>()
  const seenSanIds = new Set<string>()
  for (let i = 0; i < items.length; i++) {
    const san = items[i]
    const sanPath = `${basePath}[${i}]`
    stats.sanitizers += 1

    if (!isPlainObject(san)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SANITIZER_ITEM',
        path: sanPath,
        message: 'Sanitizer item must be a JSON object',
      })
      continue
    }

    const dedupKey = canonicalizeForDedup(san)
    if (seen.has(dedupKey)) {
      pushIssue({
        severity: 'warning',
        code: 'DUPLICATE_RULE_ITEM',
        path: sanPath,
        message: `Duplicate sanitizer item (same as index ${seen.get(dedupKey)})`,
      })
    } else {
      seen.set(dedupKey, i)
    }

    if (requireId) {
      validateSanitizerIdentity(san, sanPath, seenSanIds, pushIssue)
    }
    validateCommonOptionalFields(san, sanPath, pushIssue)
    validateSanitizerMatchers(san, sanPath, pushIssue)
  }
}

/**
 * 校验规则项的 sanitizers 字段（同时兼容数组形态与按节分组对象形态）
 * @param sanitizers sanitizers 字段值
 * @param entryPath 规则项 JSONPath
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateEntrySanitizers(
  sanitizers: unknown,
  entryPath: string,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  if (sanitizers === undefined) return
  if (Array.isArray(sanitizers)) {
    validateSanitizerArray(sanitizers, `${entryPath}.sanitizers`, true, stats, pushIssue)
    return
  }
  if (!isPlainObject(sanitizers)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_SANITIZERS_SECTION',
      path: `${entryPath}.sanitizers`,
      message: 'sanitizers must be an array or a sectioned object map',
    })
    return
  }

  for (const [sectionName, sectionItems] of Object.entries(sanitizers)) {
    const secPath = `${entryPath}.sanitizers.${sectionName}`
    if (!Array.isArray(sectionItems)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_SANITIZERS_SECTION',
        path: secPath,
        message: `Sanitizer section "${sectionName}" must be an array`,
      })
      continue
    }
    validateSanitizerArray(sectionItems, secPath, false, stats, pushIssue)
  }
}

/**
 * 校验规则项的 entrypoints 数组
 * @param entrypoints entrypoints 字段值
 * @param entryPath 规则项 JSONPath
 * @param stats 统计对象
 * @param pushIssue 问题收集回调
 */
function validateEntryPoints(
  entrypoints: unknown,
  entryPath: string,
  stats: ValidationStats,
  pushIssue: IssuePusher
): void {
  if (entrypoints === undefined) return
  if (!Array.isArray(entrypoints)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_ENTRYPOINTS_SECTION',
      path: `${entryPath}.entrypoints`,
      message: 'entrypoints must be an array',
    })
    return
  }

  for (let i = 0; i < entrypoints.length; i++) {
    const ep = entrypoints[i]
    const epPath = `${entryPath}.entrypoints[${i}]`
    stats.entrypoints += 1

    if (!isPlainObject(ep)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_ENTRYPOINT',
        path: epPath,
        message: 'Entrypoint item must be a JSON object',
      })
      continue
    }
    if (typeof ep.functionName !== 'string' || ep.functionName.trim() === '') {
      pushIssue({
        severity: 'error',
        code: 'INVALID_ENTRYPOINT',
        path: `${epPath}.functionName`,
        message: 'Entrypoint requires a non-empty string "functionName"',
      })
    }
    if (ep.filePath !== undefined && (typeof ep.filePath !== 'string' || ep.filePath.trim() === '')) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_ENTRYPOINT',
        path: `${epPath}.filePath`,
        message: 'Entrypoint "filePath" must be a non-empty string when specified',
      })
    }
  }
}

/**
 * 静态校验已解析的 RuleConfig JSON 对象。
 * @param rawConfig 解析后的 JSON 配置对象
 * @param options 校验选项
 * @returns {RuleConfigValidationResult} 校验结果与统计
 */
export function validateRuleConfig(
  rawConfig: unknown,
  options: ValidateRuleConfigOptions = {}
): RuleConfigValidationResult {
  const issues: ValidationIssue[] = []
  const stats: ValidationStats = {
    ruleEntries: 0,
    sources: 0,
    sinks: 0,
    sanitizers: 0,
    entrypoints: 0,
    errorCount: 0,
    warningCount: 0,
  }

  const pushIssue: IssuePusher = (issue) => {
    const fullIssue: ValidationIssue = options.filePath ? { ...issue, filePath: options.filePath } : { ...issue }
    issues.push(fullIssue)
    if (fullIssue.severity === 'error') stats.errorCount += 1
    else stats.warningCount += 1
  }

  const knownCheckers = options.knownCheckerIds
    ? new Set(options.knownCheckerIds)
    : loadKnownCheckerIds(options.checkerConfigPath)

  if (!Array.isArray(rawConfig)) {
    pushIssue({
      severity: 'error',
      code: 'INVALID_TOP_LEVEL',
      path: '$',
      message: `RuleConfig top-level value must be a JSON array, got ${rawConfig === null ? 'null' : typeof rawConfig}`,
    })
    return { valid: false, filePath: options.filePath, issues, stats }
  }

  if (rawConfig.length === 0) {
    pushIssue({
      severity: 'warning',
      code: 'EMPTY_RULE_CONFIG',
      path: '$',
      message: 'RuleConfig array is empty; no rules will be loaded',
    })
    return { valid: !options.strictWarnings, filePath: options.filePath, issues, stats }
  }

  stats.ruleEntries = rawConfig.length
  const definedSanitizerIds = collectDefinedSanitizerIds(rawConfig)

  for (let entryIdx = 0; entryIdx < rawConfig.length; entryIdx++) {
    const entry = rawConfig[entryIdx]
    const entryPath = `$[${entryIdx}]`

    if (!isPlainObject(entry)) {
      pushIssue({
        severity: 'error',
        code: 'INVALID_RULE_ENTRY',
        path: entryPath,
        message: `Rule entry must be a JSON object, got ${entry === null ? 'null' : typeof entry}`,
      })
      continue
    }

    validateEntryCheckerIds(entry, entryPath, knownCheckers, Boolean(options.strictCheckerIds), pushIssue)
    validateEntrySources(entry.sources, entryPath, stats, pushIssue)
    validateEntrySinks(entry.sinks, entryPath, definedSanitizerIds, stats, pushIssue)
    validateEntrySanitizers(entry.sanitizers, entryPath, stats, pushIssue)
    validateEntryPoints(entry.entrypoints, entryPath, stats, pushIssue)
  }

  const valid = stats.errorCount === 0 && (!options.strictWarnings || stats.warningCount === 0)
  return { valid, filePath: options.filePath, issues, stats }
}

/**
 * 读取并校验单个 RuleConfig JSON 文件
 * @param filePath 规则配置文件路径
 * @param options 校验选项
 * @returns {RuleConfigValidationResult} 校验结果
 */
export function validateRuleConfigFile(
  filePath: string,
  options: ValidateRuleConfigOptions = {}
): RuleConfigValidationResult {
  const resolved = path.resolve(filePath)
  const emptyStats: ValidationStats = {
    ruleEntries: 0,
    sources: 0,
    sinks: 0,
    sanitizers: 0,
    entrypoints: 0,
    errorCount: 1,
    warningCount: 0,
  }

  let rawText: string
  try {
    rawText = fs.readFileSync(resolved, 'utf8')
  } catch (err: any) {
    return {
      valid: false,
      filePath: resolved,
      issues: [
        {
          severity: 'error',
          code: 'FILE_READ_ERROR',
          path: '$',
          filePath: resolved,
          message: `Failed to read rule config file: ${err?.message ?? String(err)}`,
        },
      ],
      stats: emptyStats,
    }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(rawText)
  } catch (err: any) {
    return {
      valid: false,
      filePath: resolved,
      issues: [
        {
          severity: 'error',
          code: 'INVALID_JSON',
          path: '$',
          filePath: resolved,
          message: `JSON syntax error: ${err?.message ?? String(err)}`,
        },
      ],
      stats: emptyStats,
    }
  }

  return validateRuleConfig(parsed, { ...options, filePath: resolved })
}

/**
 * 校验单个文件或递归校验目录下所有 `.json` 规则配置文件
 * @param targetPath 文件或目录路径
 * @param options 校验选项
 * @returns {RuleConfigValidationResult[]} 校验结果列表
 */
export function validateRuleConfigPath(
  targetPath: string,
  options: ValidateRuleConfigOptions = {}
): RuleConfigValidationResult[] {
  const resolved = path.resolve(targetPath)
  if (!fs.existsSync(resolved)) {
    return [validateRuleConfigFile(resolved, options)]
  }
  const stat = fs.statSync(resolved)
  if (stat.isFile()) {
    return [validateRuleConfigFile(resolved, options)]
  }
  const files: string[] = []
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && entry.name.endsWith('.json')) files.push(full)
    }
  }
  walk(resolved)
  files.sort()
  return files.map((file) => validateRuleConfigFile(file, options))
}

/**
 * 格式化单文件校验结果文本行
 * @param res 单个文件校验结果
 * @param verbose 是否输出全部诊断详情
 * @returns {string[]} 文本行列表
 */
function formatSingleResultLines(res: RuleConfigValidationResult, verbose: boolean): string[] {
  const status = res.valid ? 'PASS' : 'FAIL'
  const label = res.filePath ? path.relative(process.cwd(), res.filePath) || res.filePath : '<in-memory>'
  const lines = [
    `[${status}] ${label} (entries=${res.stats.ruleEntries}, sources=${res.stats.sources}, sinks=${res.stats.sinks}, sanitizers=${res.stats.sanitizers}, errors=${res.stats.errorCount}, warnings=${res.stats.warningCount})`,
  ]
  if (res.issues.length > 0 && (verbose || !res.valid)) {
    for (const issue of res.issues) {
      const tag = issue.severity === 'error' ? 'ERROR' : 'WARN '
      lines.push(`  ${tag} [${issue.code}] ${issue.path}: ${issue.message}`)
      if (issue.suggestion) {
        lines.push(`        hint: ${issue.suggestion}`)
      }
    }
  }
  return lines
}

/**
 * 格式化可读诊断报告（支持文本表格与 JSON 模式）
 * @param input 单个或多个校验结果
 * @param options 输出选项
 * @returns {string} 格式化后的报告文本
 */
export function formatValidationReport(
  input: RuleConfigValidationResult | RuleConfigValidationResult[],
  options: FormatReportOptions = {}
): string {
  const results = Array.isArray(input) ? input : [input]
  if (options.json) {
    return JSON.stringify(
      {
        valid: results.every((r) => r.valid),
        totalFiles: results.length,
        totalErrors: results.reduce((acc, r) => acc + r.stats.errorCount, 0),
        totalWarnings: results.reduce((acc, r) => acc + r.stats.warningCount, 0),
        results,
      },
      null,
      2
    )
  }

  const lines: string[] = ['=== YASA RuleConfig Validation Report ===']
  let totalErrors = 0
  let totalWarnings = 0
  const verbose = options.verbose !== false

  for (const res of results) {
    totalErrors += res.stats.errorCount
    totalWarnings += res.stats.warningCount
    lines.push(...formatSingleResultLines(res, verbose))
  }

  lines.push(`Summary: ${results.length} file(s) checked, ${totalErrors} error(s), ${totalWarnings} warning(s).`)
  return lines.join('\n')
}

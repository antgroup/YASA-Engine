const lodash = require('lodash')
const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const CommonUtil = require('../../../util/common-util')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const entryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const MainEntryPoint = require('../../../engine/analyzer/java/common/entrypoint-collector/java-default-entrypoint')
const springEntryPoint = require('../../../engine/analyzer/java/spring/entrypoint-collector/spring-default-entrypoint')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const Rules = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'java_xxe_config_checker'
const TAINT_TAG_NAME = 'JAVA_INPUT'

const AST_IDENTIFIER = 'Identifier'
const AST_MEMBER_ACCESS = 'MemberAccess'
const PKG_MANAGER_MARKER = '<global>.packageManager.'
const JAVAX_XML_PREFIX = 'javax.xml.'

type XmlFactoryKind =
  | 'DocumentBuilderFactory'
  | 'SAXParserFactory'
  | 'XMLInputFactory'
  | 'TransformerFactory'
  | 'SchemaFactory'

type AstNodeLike = {
  type?: string
  name?: string
  value?: unknown
  id?: AstNodeLike
  init?: AstNodeLike
  varType?: AstNodeLike
  from?: AstNodeLike
  imported?: AstNodeLike
  callee?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  arguments?: AstNodeLike[]
  body?: AstNodeLike | AstNodeLike[]
  loc?: {
    sourcefile?: string
    start?: { line?: number; column?: number }
    end?: { line?: number; column?: number }
  }
  _meta?: { nodehash?: string }
  [key: string]: unknown
}

type CallArgLike = {
  index: number
  value?: unknown
}

type CallInfoLike = {
  callArgs?: { args: CallArgLike[] }
}

type IdentifierInfo = {
  res?: any
}

type FuncDefInfo = {
  fclos?: any
}

type CallBeforeInfo = {
  fclos?: any
  callInfo?: CallInfoLike
}

type CallAfterInfo = {
  fclos?: any
  callInfo?: CallInfoLike
  ret?: any
}

interface XmlSecurityState {
  kind: XmlFactoryKind
  createdNode: AstNodeLike
  createdLabel: string
  derivedNode?: AstNodeLike
  derivedLabel?: string
  disallowDoctype: boolean
  secureProcessing: boolean
  externalGeneralEntitiesDisabled: boolean
  externalParameterEntitiesDisabled: boolean
  accessExternalDtdEmpty: boolean
  accessExternalSchemaEmpty: boolean
  accessExternalStylesheetEmpty: boolean
  supportDtdDisabled: boolean
  supportingExternalEntitiesDisabled: boolean
}

const FEATURE_DISALLOW_DOCTYPE = 'http://apache.org/xml/features/disallow-doctype-decl'
const FEATURE_EXTERNAL_GENERAL_ENTITIES = 'http://xml.org/sax/features/external-general-entities'
const FEATURE_EXTERNAL_PARAM_ENTITIES = 'http://xml.org/sax/features/external-parameter-entities'
const FEATURE_SECURE_PROCESSING = 'http://javax.xml.XMLConstants/feature/secure-processing'

const PROP_ACCESS_EXTERNAL_DTD = 'http://javax.xml.XMLConstants/property/accessExternalDTD'
const PROP_ACCESS_EXTERNAL_SCHEMA = 'http://javax.xml.XMLConstants/property/accessExternalSchema'
const PROP_ACCESS_EXTERNAL_STYLESHEET = 'http://javax.xml.XMLConstants/property/accessExternalStylesheet'
const PROP_SUPPORT_DTD = 'javax.xml.stream.supportDTD'
const PROP_IS_SUPPORTING_EXTERNAL_ENTITIES = 'javax.xml.stream.isSupportingExternalEntities'

const FACTORY_CREATOR_METHODS = new Set(['newInstance', 'newFactory', 'newDefaultInstance'])
const CONFIG_MUTATOR_METHODS = new Set(['setFeature', 'setAttribute', 'setProperty'])

const CONSTANT_KEY_MAP: Array<[string, string]> = [
  ['FEATURE_SECURE_PROCESSING', FEATURE_SECURE_PROCESSING],
  ['ACCESS_EXTERNAL_DTD', PROP_ACCESS_EXTERNAL_DTD],
  ['ACCESS_EXTERNAL_SCHEMA', PROP_ACCESS_EXTERNAL_SCHEMA],
  ['ACCESS_EXTERNAL_STYLESHEET', PROP_ACCESS_EXTERNAL_STYLESHEET],
  ['SUPPORT_DTD', PROP_SUPPORT_DTD],
  ['IS_SUPPORTING_EXTERNAL_ENTITIES', PROP_IS_SUPPORTING_EXTERNAL_ENTITIES],
]

const FACTORY_FQN_MAP: Record<string, XmlFactoryKind> = {
  'javax.xml.parsers.DocumentBuilderFactory': 'DocumentBuilderFactory',
  'javax.xml.parsers.SAXParserFactory': 'SAXParserFactory',
  'javax.xml.stream.XMLInputFactory': 'XMLInputFactory',
  'javax.xml.transform.TransformerFactory': 'TransformerFactory',
  'javax.xml.transform.sax.SAXTransformerFactory': 'TransformerFactory',
  'javax.xml.validation.SchemaFactory': 'SchemaFactory',
}

const FACTORY_SHORT_MAP: Record<string, XmlFactoryKind> = {
  DocumentBuilderFactory: 'DocumentBuilderFactory',
  SAXParserFactory: 'SAXParserFactory',
  XMLInputFactory: 'XMLInputFactory',
  TransformerFactory: 'TransformerFactory',
  SAXTransformerFactory: 'TransformerFactory',
  SchemaFactory: 'SchemaFactory',
}

const XML_PRUNER_SINKS = [
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'DocumentBuilder', fsig: 'parse' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'DocumentBuilderFactory', fsig: 'newDocumentBuilder' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'SAXParser', fsig: 'parse' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'SAXParserFactory', fsig: 'newSAXParser' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'XMLReader', fsig: 'parse' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'XMLInputFactory', fsig: 'createXMLStreamReader' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'XMLInputFactory', fsig: 'createXMLEventReader' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'XMLInputFactory', fsig: 'createFilteredReader' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'Transformer', fsig: 'transform' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'TransformerFactory', fsig: 'newTransformer' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'TransformerFactory', fsig: 'newTemplates' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'SAXTransformerFactory', fsig: 'newTransformer' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'SchemaFactory', fsig: 'newSchema' },
  { args: ['*'], attribute: 'JavaXXE', calleeType: 'Validator', fsig: 'validate' },
]

const DERIVED_CREATOR_METHODS: Record<string, XmlFactoryKind[]> = {
  newDocumentBuilder: ['DocumentBuilderFactory'],
  newSAXParser: ['SAXParserFactory'],
  getXMLReader: ['SAXParserFactory'],
  newTransformer: ['TransformerFactory'],
  newSchema: ['SchemaFactory'],
  newValidator: ['SchemaFactory'],
}

/**
 * 判断当前是否处于 Java 分析模式
 * @param analyzer JavaAnalyzer 实例
 * @returns {boolean} 是否为 Java 语言
 */
function isJavaLanguage(analyzer?: any): boolean {
  const lang = Config.language || analyzer?.options?.language
  if (!lang) return true
  return lang === 'java'
}

/**
 * 提取调用点的方法名
 * @param node CallExpression AST 节点
 * @param fclos 被调函数闭包
 * @returns {string | undefined} 方法名
 */
function getCalleeMethodName(node: AstNodeLike | undefined, fclos: any): string | undefined {
  const callee = node?.callee
  if (callee?.type === AST_MEMBER_ACCESS && callee.property?.type === AST_IDENTIFIER && callee.property.name) {
    return callee.property.name
  }
  if (callee?.type === AST_IDENTIFIER && callee.name) {
    return callee.name
  }
  return typeof fclos?.sid === 'string' && fclos.sid.length > 0 ? fclos.sid : undefined
}

/**
 * 提取方法调用的接收者符号对象
 * @param fclos 被调函数闭包
 * @returns {any} 接收者对象
 */
function getReceiverObject(fclos: any): any {
  if (!fclos || typeof fclos !== 'object') return undefined
  if (fclos.object && typeof fclos.object === 'object') return fclos.object
  if (fclos._this && typeof fclos._this === 'object') return fclos._this
  if (typeof fclos.getThisObj === 'function') {
    const t = fclos.getThisObj()
    if (t && typeof t === 'object') return t
  }
  return undefined
}

/**
 * 去除 qid 中的 <global>.packageManager. 与括号后缀，获取干净限定名
 * @param qid 原始 qid 字符串
 * @returns {string} 规范化限定名
 */
function stripQidPrefix(qid: string): string {
  let rest = qid.trim()
  const idx = rest.indexOf(PKG_MANAGER_MARKER)
  if (idx >= 0) {
    rest = rest.slice(idx + PKG_MANAGER_MARKER.length)
  } else if (rest.startsWith('<global>.')) {
    rest = rest.slice('<global>.'.length)
  }
  const parenIdx = rest.indexOf('(')
  return parenIdx >= 0 ? rest.slice(0, parenIdx) : rest
}

/**
 * 从符号值的 rtype 或 qid 提取类型名
 * @param val 运行时符号值
 * @returns {string} 类型限定名或短名
 */
function getTypeNameFromValue(val: any): string {
  if (!val || typeof val !== 'object') return ''
  const rtype = val.rtype?.definiteType || val.rtype
  if (rtype) {
    const printed = AstUtil.prettyPrint(rtype)
    if (typeof printed === 'string' && printed.length > 0 && printed !== '{}') {
      return printed.trim()
    }
  }
  if (typeof val.qid === 'string' && val.qid.includes(PKG_MANAGER_MARKER)) {
    return stripQidPrefix(val.qid)
  }
  return ''
}

/**
 * 从 fclos.qid 去除末尾调用方法名，提取所属类限定名
 * @param qid 函数闭包 qid
 * @param methodName 调用方法名
 * @returns {string} 所属类限定名
 */
function extractOwnerClassFromQid(qid: string, methodName: string): string {
  const cleaned = stripQidPrefix(qid)
  const suffix = `.${methodName}`
  return cleaned.endsWith(suffix) ? cleaned.slice(0, -suffix.length) : cleaned
}

/**
 * 判断给定类限定名是否明确带有非 javax.xml.* 的包前缀
 * @param qualifiedName 类名或限定名
 * @returns {boolean} 是否明确为非 javax.xml.* 包路径
 */
function hasExplicitNonJavaxXmlPackage(qualifiedName: string | undefined): boolean {
  if (!qualifiedName) return false
  const cleaned = stripQidPrefix(qualifiedName)
  if (!cleaned.includes('.')) return false
  return !cleaned.startsWith(JAVAX_XML_PREFIX)
}

/**
 * 提取成员链 AST 节点对应的点分名称（如 com.myapp.json.SchemaFactory）
 * @param node AST 表达式节点
 * @returns {string} 点分名称
 */
function getMemberChainName(node: AstNodeLike | undefined): string {
  if (!node) return ''
  if (node.type === AST_IDENTIFIER && typeof node.name === 'string') return node.name
  if (node.type === AST_MEMBER_ACCESS && node.property?.type === AST_IDENTIFIER && node.property.name) {
    const left = getMemberChainName(node.object)
    return left ? `${left}.${node.property.name}` : node.property.name
  }
  return ''
}

/**
 * 根据常量标识符名解析对应的 XML 安全特性/属性 URI
 * @param text 符号名或 AST 文本
 * @returns {string} 匹配到的安全特性 URI（无匹配则为空串）
 */
function matchXmlConstantUri(text: string): string {
  for (const [token, uri] of CONSTANT_KEY_MAP) {
    if (text.includes(token)) return uri
  }
  return ''
}

/**
 * 提取安全配置调用的首个参数（特性 URI 或 XMLConstants / XMLInputFactory 符号常量）
 * @param argVal 运行时实参值
 * @param astArg AST 实参节点
 * @returns {string} 规范化特性/属性 URI
 */
function extractStringOrConstantKey(argVal: any, astArg: AstNodeLike | undefined): string {
  if (argVal && typeof argVal === 'object') {
    const raw = argVal.raw_value ?? argVal.value
    if (typeof raw === 'string') return raw.replace(/^["']|["']$/g, '').trim()
    const symHint = `${typeof argVal.qid === 'string' ? argVal.qid : ''} ${typeof argVal.sid === 'string' ? argVal.sid : ''}`
    const matched = matchXmlConstantUri(symHint)
    if (matched) return matched
  }
  if (!astArg) return ''
  if (astArg.type === 'Literal' && typeof astArg.value === 'string') {
    return astArg.value.replace(/^["']|["']$/g, '').trim()
  }
  return matchXmlConstantUri(AstUtil.prettyPrintAST(astArg) || '')
}

/**
 * 从运行时符号值解析布尔字面量
 * @param argVal 运行时实参值
 * @returns {boolean | undefined} 布尔值
 */
function extractBoolFromSymbol(argVal: any): boolean | undefined {
  if (!argVal || typeof argVal !== 'object') return undefined
  const raw = argVal.raw_value ?? argVal.value
  if (raw === true || raw === 'true' || argVal.sid === 'true' || argVal.sid === 'TRUE') return true
  if (raw === false || raw === 'false' || argVal.sid === 'false' || argVal.sid === 'FALSE') return false
  return undefined
}

/**
 * 提取布尔配置实参值
 * @param argVal 运行时实参值
 * @param astArg AST 实参节点
 * @returns {boolean | undefined} 布尔值
 */
function extractBooleanValue(argVal: any, astArg: AstNodeLike | undefined): boolean | undefined {
  const fromSym = extractBoolFromSymbol(argVal)
  if (fromSym !== undefined) return fromSym
  if (!astArg) return undefined
  if (astArg.type === 'Literal') {
    if (astArg.value === true || astArg.value === 'true') return true
    if (astArg.value === false || astArg.value === 'false') return false
  }
  const pp = (AstUtil.prettyPrintAST(astArg) || '').trim()
  if (pp === 'true' || pp === 'Boolean.TRUE') return true
  if (pp === 'false' || pp === 'Boolean.FALSE') return false
  return undefined
}

/**
 * 提取字符串配置实参值
 * @param argVal 运行时实参值
 * @param astArg AST 实参节点
 * @returns {string | undefined} 字符串值
 */
function extractStringValue(argVal: any, astArg: AstNodeLike | undefined): string | undefined {
  if (argVal && typeof argVal === 'object') {
    const raw = argVal.raw_value ?? argVal.value
    if (typeof raw === 'string') return raw.replace(/^["']|["']$/g, '')
    if (argVal.vtype === 'primitive' && argVal.sid === '') return ''
  }
  if (astArg?.type === 'Literal' && typeof astArg.value === 'string') {
    return astArg.value.replace(/^["']|["']$/g, '')
  }
  return undefined
}

/**
 * 创建 XML 工厂的初始安全配置状态（默认未加固）
 * @param kind XML 工厂类型
 * @param createdNode 工厂创建点 AST 节点
 * @returns {XmlSecurityState} 初始安全状态
 */
function createInitialSecurityState(kind: XmlFactoryKind, createdNode: AstNodeLike): XmlSecurityState {
  return {
    kind,
    createdNode,
    createdLabel: AstUtil.prettyPrint(createdNode) || `${kind}.newInstance()`,
    disallowDoctype: false,
    secureProcessing: false,
    externalGeneralEntitiesDisabled: false,
    externalParameterEntitiesDisabled: false,
    accessExternalDtdEmpty: false,
    accessExternalSchemaEmpty: false,
    accessExternalStylesheetEmpty: false,
    supportDtdDisabled: false,
    supportingExternalEntitiesDisabled: false,
  }
}

/**
 * 克隆安全配置状态用于派生解析器继承或写时拷贝隔离
 * @param state 父对象安全状态
 * @param derivedNode 可选派生调用 AST 节点
 * @returns {XmlSecurityState} 克隆后的状态对象
 */
function cloneSecurityState(state: XmlSecurityState, derivedNode?: AstNodeLike): XmlSecurityState {
  return {
    ...state,
    derivedNode: derivedNode ?? state.derivedNode,
    derivedLabel: derivedNode ? AstUtil.prettyPrint(derivedNode) || state.derivedLabel : state.derivedLabel,
  }
}

/**
 * 判断 DOM / SAX 解析器工厂是否满足 OWASP XXE 加固要求
 * @param state 安全配置状态
 * @returns {boolean} 是否已充分加固
 */
function isDomOrSaxHardened(state: XmlSecurityState): boolean {
  if (state.disallowDoctype) return true
  if (state.externalGeneralEntitiesDisabled && state.externalParameterEntitiesDisabled) return true
  if (state.accessExternalDtdEmpty && state.accessExternalSchemaEmpty) return true
  return state.secureProcessing && (state.accessExternalDtdEmpty || state.externalGeneralEntitiesDisabled)
}

/**
 * 严格按 OWASP XXE Prevention Cheat Sheet 矩阵判定各 XML 解析器家族是否充分加固
 * @param state 安全配置状态
 * @returns {boolean} 是否已充分加固
 */
function isSecurityStateHardened(state: XmlSecurityState): boolean {
  switch (state.kind) {
    case 'DocumentBuilderFactory':
    case 'SAXParserFactory':
      return isDomOrSaxHardened(state)
    case 'XMLInputFactory':
      return (
        state.supportDtdDisabled ||
        state.disallowDoctype ||
        (state.supportingExternalEntitiesDisabled && state.accessExternalDtdEmpty)
      )
    case 'TransformerFactory':
      return (state.accessExternalDtdEmpty && state.accessExternalStylesheetEmpty) || state.disallowDoctype
    case 'SchemaFactory':
      return (state.accessExternalDtdEmpty && state.accessExternalSchemaEmpty) || state.disallowDoctype
    default:
      return false
  }
}

/**
 * 将 setFeature 调用更新至安全配置状态
 * @param state 可变安全配置状态
 * @param key 特性 URI
 * @param argVal1 布尔实参运行时值
 * @param astArg1 布尔实参 AST 节点
 */
function applySetFeatureConfig(
  state: XmlSecurityState,
  key: string,
  argVal1: any,
  astArg1: AstNodeLike | undefined
): void {
  const boolVal = extractBooleanValue(argVal1, astArg1)
  if (boolVal === undefined) return
  if (key === FEATURE_DISALLOW_DOCTYPE) state.disallowDoctype = boolVal
  else if (key === FEATURE_SECURE_PROCESSING) state.secureProcessing = boolVal
  else if (key === FEATURE_EXTERNAL_GENERAL_ENTITIES) state.externalGeneralEntitiesDisabled = !boolVal
  else if (key === FEATURE_EXTERNAL_PARAM_ENTITIES) state.externalParameterEntitiesDisabled = !boolVal
}

/**
 * 将 setAttribute / setProperty 调用更新至安全配置状态
 * @param state 可变安全配置状态
 * @param key 属性 URI
 * @param argVal1 实参运行时值
 * @param astArg1 实参 AST 节点
 */
function applySetPropertyConfig(
  state: XmlSecurityState,
  key: string,
  argVal1: any,
  astArg1: AstNodeLike | undefined
): void {
  const strVal = extractStringValue(argVal1, astArg1)
  const boolVal = extractBooleanValue(argVal1, astArg1)
  if (key === PROP_ACCESS_EXTERNAL_DTD && strVal !== undefined) {
    state.accessExternalDtdEmpty = strVal.trim() === ''
  } else if (key === PROP_ACCESS_EXTERNAL_SCHEMA && strVal !== undefined) {
    state.accessExternalSchemaEmpty = strVal.trim() === ''
  } else if (key === PROP_ACCESS_EXTERNAL_STYLESHEET && strVal !== undefined) {
    state.accessExternalStylesheetEmpty = strVal.trim() === ''
  } else if (key === PROP_SUPPORT_DTD && boolVal !== undefined) {
    state.supportDtdDisabled = !boolVal
  } else if (key === PROP_IS_SUPPORTING_EXTERNAL_ENTITIES && boolVal !== undefined) {
    state.supportingExternalEntitiesDisabled = !boolVal
  }
}

/**
 * 根据配置方法名分发更新安全配置状态
 * @param state 可变安全配置状态
 * @param methodName setFeature / setAttribute / setProperty
 * @param key 特性或属性 URI
 * @param argVal1 实参运行时值
 * @param astArg1 实参 AST 节点
 */
function applySecurityConfigCall(
  state: XmlSecurityState,
  methodName: string,
  key: string,
  argVal1: any,
  astArg1: AstNodeLike | undefined
): void {
  if (methodName === 'setFeature') {
    applySetFeatureConfig(state, key, argVal1, astArg1)
  } else if (methodName === 'setAttribute' || methodName === 'setProperty') {
    applySetPropertyConfig(state, key, argVal1, astArg1)
  }
}

const STAX_SINK_MAP: Record<string, string> = {
  createXMLStreamReader: 'javax.xml.stream.XMLInputFactory.createXMLStreamReader',
  createXMLEventReader: 'javax.xml.stream.XMLInputFactory.createXMLEventReader',
  createFilteredReader: 'javax.xml.stream.XMLInputFactory.createFilteredReader',
}

/**
 * 判定调用点是否命中对应 XML 解析器家族的 XXE Sink API
 * @param state 对象当前安全配置状态
 * @param methodName 方法名
 * @param argCount 实参数量
 * @returns {string | undefined} 命中的规范 Sink 签名
 */
function isXmlSinkMethod(state: XmlSecurityState, methodName: string, argCount: number): string | undefined {
  if (state.kind === 'DocumentBuilderFactory') {
    return methodName === 'parse' ? 'javax.xml.parsers.DocumentBuilder.parse' : undefined
  }
  if (state.kind === 'SAXParserFactory') {
    return methodName === 'parse' ? 'javax.xml.parsers.SAXParser.parse' : undefined
  }
  if (state.kind === 'XMLInputFactory') {
    return STAX_SINK_MAP[methodName]
  }
  if (state.kind === 'TransformerFactory') {
    if (methodName === 'transform') return 'javax.xml.transform.Transformer.transform'
    if (argCount >= 1 && (methodName === 'newTemplates' || methodName === 'newTransformer')) {
      return `javax.xml.transform.TransformerFactory.${methodName}`
    }
    return undefined
  }
  if (state.kind === 'SchemaFactory') {
    if (methodName === 'validate') return 'javax.xml.validation.Validator.validate'
    if (methodName === 'newSchema' && argCount >= 1) return 'javax.xml.validation.SchemaFactory.newSchema'
  }
  return undefined
}

/**
 * 检查单个 Java ImportExpression 声明是否引用了 javax.xml.*，同时记录非 javax.xml.* 同名导入
 * @param stmt 顶层语句 AST 节点
 * @param nonJavaxShortImports 输出：当前文件导入的非 javax.xml.* 短类名集合
 * @returns {boolean} 该声明是否引用了 javax.xml.*
 */
function inspectJavaImportStmt(stmt: AstNodeLike | undefined, nonJavaxShortImports: Set<string>): boolean {
  if (stmt?.type !== 'VariableDeclaration' || stmt.init?.type !== 'ImportExpression') return false
  const fromVal = typeof stmt.init.from?.value === 'string' ? stmt.init.from.value : ''
  const varTypeName = typeof stmt.varType?.id?.name === 'string' ? stmt.varType.id.name : ''
  const importedName = stmt.id?.name || stmt.init.imported?.name || ''
  const fullRef = varTypeName.includes('.') ? varTypeName : fromVal

  if (fullRef.startsWith('javax.xml') || fromVal.startsWith('javax.xml')) {
    return true
  }
  if (importedName && FACTORY_SHORT_MAP[importedName] && fullRef && !fullRef.startsWith('javax.xml')) {
    nonJavaxShortImports.add(importedName)
  }
  return false
}

/**
 * 判断单个 AST 节点是否为 javax.xml 成员访问前缀
 * @param node AST 节点
 * @returns {boolean} 是否为 javax.xml 成员访问
 */
function isJavaxXmlMemberNode(node: AstNodeLike): boolean {
  return (
    node.type === AST_MEMBER_ACCESS &&
    node.object?.type === AST_IDENTIFIER &&
    node.object.name === 'javax' &&
    node.property?.type === AST_IDENTIFIER &&
    node.property.name === 'xml'
  )
}

/**
 * 收集 AST 节点的直接子 AST 节点列表
 * @param node AST 节点
 * @returns {AstNodeLike[]} 子 AST 节点列表
 */
function collectAstChildNodes(node: AstNodeLike): AstNodeLike[] {
  const children: AstNodeLike[] = []
  for (const [k, v] of Object.entries(node)) {
    if (k === 'loc' || k === '_meta' || k === 'parent' || !v || typeof v !== 'object') continue
    const items = Array.isArray(v) ? v : [v]
    for (const item of items) {
      if (item && typeof item === 'object' && 'type' in (item as Record<string, unknown>)) {
        children.push(item as AstNodeLike)
      }
    }
  }
  return children
}

/**
 * 递归检查 AST 中是否存在未通过 import 引入的 javax.xml.* 全限定名引用
 * @param node AST 节点
 * @returns {boolean} 是否出现 javax.xml.* 成员链
 */
function astContainsJavaxXmlFqn(node: AstNodeLike | undefined): boolean {
  if (!node || typeof node !== 'object') return false
  if (isJavaxXmlMemberNode(node)) return true
  return collectAstChildNodes(node).some((child) => astContainsJavaxXmlFqn(child))
}

/**
 * Java XML 解析器安全配置状态流 XXE Checker (CWE-611)
 *
 * 核心能力（无法由静态 RuleConfig 替代）：
 * 1. 对象级安全配置状态追踪：按运行时实例 UUID/引用独立追踪 DocumentBuilderFactory、
 *    SAXParserFactory、XMLInputFactory、TransformerFactory、SchemaFactory 的安全加固状态，
 *    同方法内多个工厂实例互不串扰；
 * 2. 跨派生对象与跨方法状态继承：支持带/无 uuid 派生对象的写时拷贝隔离；
 * 3. 严格按 OWASP 矩阵校验组合加固，阻断非 javax.xml.* 同名自定义类误报，
 *    绝不修改全局 BasicRuleHandler.getRules() 单例，且对不含 javax.xml.* 的项目零调用图开销。
 */
class JavaXxeConfigChecker extends TaintChecker {
  private readonly stateByUuid = new Map<string, XmlSecurityState>()

  private readonly stateByObj = new WeakMap<object, XmlSecurityState>()

  private readonly ownedByUuid = new Set<string>()

  private readonly ownedByObj = new WeakSet<object>()

  private readonly nonJavaxXmlShortImportsByFile = new Map<string, Set<string>>()

  private readonly patchedAnalyzers = new WeakSet<object>()

  private hasJavaxXmlRefInProject = false

  /**
   * 构造 Java XXE 配置状态流 checker
   * @param resultManager 结果管理器
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
  }

  /**
   * 查询对象关联的安全配置状态
   * @param val 运行时符号对象
   * @returns {XmlSecurityState | undefined} 当前安全状态
   */
  private getStateForValue(val: any): XmlSecurityState | undefined {
    if (!val || typeof val !== 'object') return undefined
    if (typeof val.uuid === 'string' && this.stateByUuid.has(val.uuid)) {
      return this.stateByUuid.get(val.uuid)
    }
    return this.stateByObj.get(val)
  }

  /**
   * 写入对象关联的安全配置状态及其所有权标记（同时支持带 uuid 与无 uuid 对象）
   * @param val 运行时符号对象
   * @param state 安全配置状态
   * @param ownCopy 该对象是否独立拥有该状态副本
   */
  private setStateForValue(val: any, state: XmlSecurityState, ownCopy: boolean): void {
    if (!val || typeof val !== 'object') return
    const hasUuid = typeof val.uuid === 'string' && val.uuid.length > 0
    if (hasUuid) {
      this.stateByUuid.set(val.uuid, state)
      if (ownCopy) this.ownedByUuid.add(val.uuid)
      else this.ownedByUuid.delete(val.uuid)
    }
    this.stateByObj.set(val, state)
    if (ownCopy) this.ownedByObj.add(val)
    else this.ownedByObj.delete(val)
  }

  /**
   * 获取可写安全配置状态；对无所有权的派生对象（含无 uuid 对象）执行写时拷贝隔离
   * @param val 运行时符号对象
   * @returns {XmlSecurityState | undefined} 可安全修改的状态副本
   */
  private getMutableStateForValue(val: any): XmlSecurityState | undefined {
    const existing = this.getStateForValue(val)
    if (!existing) return undefined
    const hasUuid = typeof val?.uuid === 'string' && val.uuid.length > 0
    const isOwned = (hasUuid && this.ownedByUuid.has(val.uuid)) || this.ownedByObj.has(val)
    if (!isOwned) {
      const cloned = cloneSecurityState(existing)
      this.setStateForValue(val, cloned, true)
      return cloned
    }
    return existing
  }

  /**
   * 扫描所有 Java CompileUnit 的导入表与全限定名，判断项目是否使用 javax.xml.* 并登记非 javax.xml.* 同名导入
   * @param analyzer JavaAnalyzer 实例
   */
  private indexProjectXmlImports(analyzer: any): void {
    this.hasJavaxXmlRefInProject = false
    this.nonJavaxXmlShortImportsByFile.clear()
    const fileManager = analyzer?.fileManager
    if (!fileManager || typeof fileManager !== 'object') return

    for (const entry of Object.values(fileManager)) {
      const cu = (entry as { astNode?: AstNodeLike } | undefined)?.astNode
      if (!cu || cu.type !== 'CompileUnit') continue
      const sourcefile = cu.loc?.sourcefile || ''
      const nonJavaxShorts = new Set<string>()
      const topStmts = Array.isArray(cu.body) ? cu.body : []
      let fileUsesJavaxXml = false
      for (const stmt of topStmts) {
        if (inspectJavaImportStmt(stmt, nonJavaxShorts)) fileUsesJavaxXml = true
      }
      if (!fileUsesJavaxXml && astContainsJavaxXmlFqn(cu)) {
        fileUsesJavaxXml = true
      }
      if (sourcefile && nonJavaxShorts.size > 0) {
        this.nonJavaxXmlShortImportsByFile.set(sourcefile, nonJavaxShorts)
      }
      if (fileUsesJavaxXml) {
        this.hasJavaxXmlRefInProject = true
      }
    }
  }

  /**
   * 尝试按完全限定名（javax.xml.*）匹配工厂类型
   * @param candidates 候选限定名列表
   * @returns {XmlFactoryKind | undefined} 匹配到的工厂类型
   */
  private matchFactoryFqn(candidates: string[]): XmlFactoryKind | undefined {
    for (const candidate of candidates) {
      if (FACTORY_FQN_MAP[candidate]) return FACTORY_FQN_MAP[candidate]
    }
    return undefined
  }

  /**
   * 解析工厂创建调用对应的 javax.xml.* 工厂类型；若明确带非 javax.xml.* 包前缀或被非 javax.xml.* 导入遮蔽则返回 undefined
   * @param node CallExpression AST 节点
   * @param fclos 被调函数闭包
   * @returns {XmlFactoryKind | undefined} 命中的 javax.xml.* 工厂家族
   */
  private resolveFactoryKindFromCreatorCall(node: AstNodeLike, fclos: any): XmlFactoryKind | undefined {
    const methodName = getCalleeMethodName(node, fclos)
    if (!methodName || !FACTORY_CREATOR_METHODS.has(methodName)) return undefined

    const typeName = getTypeNameFromValue(getReceiverObject(fclos))
    const qidOwner = typeof fclos?.qid === 'string' && fclos.qid ? extractOwnerClassFromQid(fclos.qid, methodName) : ''
    const calleeChain = node.callee?.type === AST_MEMBER_ACCESS ? getMemberChainName(node.callee.object) : ''

    const fqnMatch = this.matchFactoryFqn([typeName, qidOwner, calleeChain])
    if (fqnMatch) return fqnMatch

    // 显式带非 javax.xml.* 包前缀（如 com.myapp.json.SchemaFactory）时直接阻断，绝不回退短类名
    if ([typeName, qidOwner, calleeChain].some((c) => hasExplicitNonJavaxXmlPackage(c))) {
      return undefined
    }

    const shortName = typeName || calleeChain
    if (!shortName || !FACTORY_SHORT_MAP[shortName]) return undefined
    const sourcefile = node.loc?.sourcefile || ''
    if (sourcefile && this.nonJavaxXmlShortImportsByFile.get(sourcefile)?.has(shortName)) {
      return undefined
    }
    return FACTORY_SHORT_MAP[shortName]
  }

  /**
   * 合并自采集 Java / Spring 污点源到当前 checker 实例内部配置
   * @param selfCollectTaintSource 自采集污点源数组
   */
  private mergeSelfCollectedTaintSources(selfCollectTaintSource: any[]): void {
    if (lodash.isEmpty(selfCollectTaintSource)) return
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const existing = this.checkerRuleConfigContent.sources.TaintSource || []
    const normalized = Array.isArray(existing) ? existing : [existing]
    normalized.push(...selfCollectTaintSource)
    this.checkerRuleConfigContent.sources.TaintSource = normalized
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, normalized)
  }

  /**
   * 将 Java/Spring 入口符号包装并去重追加到 analyzer.entryPoints
   * @param epSyms 入口函数符号列表
   * @param pushUnique 去重追加函数
   */
  private appendWrappedEntryPoints(epSyms: any[], pushUnique: (ep: any) => void): void {
    for (const epSym of epSyms) {
      if (!epSym) continue
      const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      entryPoint.scopeVal = epSym.parent
      entryPoint.argValues = []
      entryPoint.entryPointSymVal = epSym
      entryPoint.filePath = epSym.filePath
      entryPoint.functionName = epSym.functionName
      entryPoint.attribute = epSym.attribute
      entryPoint.funcReceiverType = epSym.funcReceiverType
      pushUnique(entryPoint)
    }
  }

  /**
   * 构造按函数定义节点去重的入口点追加器
   * @param analyzer JavaAnalyzer 实例
   * @returns {(ep: any) => void} 去重追加函数
   */
  private createUniqueEntryPointPusher(analyzer: any): (ep: any) => void {
    const existingFdefs = new Set<unknown>()
    for (const ep of analyzer.entryPoints || []) {
      const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
      if (fdef) existingFdefs.add(fdef)
    }
    return (ep: any): void => {
      const fdef = ep?.entryPointSymVal?.ast?.fdef || ep?.entryPointSymVal?.ast?.node
      if (fdef && existingFdefs.has(fdef)) return
      if (fdef) existingFdefs.add(fdef)
      analyzer.entryPoints.push(ep)
    }
  }

  /**
   * 按需确保调用图就绪并追加调用图根入口
   * @param analyzer JavaAnalyzer 实例
   * @param pushUnique 去重追加函数
   */
  private appendCallGraphEntryPoints(analyzer: any, pushUnique: (ep: any) => void): void {
    if (!analyzer.ainfo?.callgraph) {
      if (Config.cgAlgo === 'CHA' && analyzer.typeResolver) {
        FullCallGraphFileEntryPoint.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
      } else {
        FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      }
    }
    const cgEntryPoints = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
      analyzer.ainfo?.callgraph,
      analyzer
    )
    for (const ep of cgEntryPoints || []) {
      pushUnique(ep)
    }
  }

  /**
   * 为包含 javax.xml.* 引用的 Java 项目准备分析入口；无 javax.xml.* 引用时直接跳过
   * @param analyzer JavaAnalyzer 实例
   * @param topScope 顶层作用域
   */
  private prepareEntryPoints(analyzer: any, topScope: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !this.hasJavaxXmlRefInProject) return

    const pushUnique = this.createUniqueEntryPointPusher(analyzer)
    const { selfCollectMainEntryPoints, selfCollectMainTaintSource } = MainEntryPoint.getJavaMainEntryPointAndSource(
      topScope.context.packages
    )
    const { selfCollectSpringEntryPoints, selfCollectSpringTaintSource } =
      springEntryPoint.getSpringEntryPointAndSource(topScope.context.packages)

    const allSyms = [
      ...(Array.isArray(selfCollectMainEntryPoints) ? selfCollectMainEntryPoints : []),
      ...(Array.isArray(selfCollectSpringEntryPoints) ? selfCollectSpringEntryPoints : []),
    ]
    const allSources = [
      ...(Array.isArray(selfCollectMainTaintSource) ? selfCollectMainTaintSource : []),
      ...(Array.isArray(selfCollectSpringTaintSource) ? selfCollectSpringTaintSource : []),
    ]
    this.mergeSelfCollectedTaintSources(allSources)
    this.appendWrappedEntryPoints(allSyms, pushUnique)
    this.appendCallGraphEntryPoints(analyzer, pushUnique)
  }

  /**
   * 仅在当前 checker 实例配置与本次 analyzer 实例的 loadAllSink 视图内注册剪枝 Sink，
   * 绝不修改全局单例 BasicRuleHandler.getRules() 数组
   * @param analyzer JavaAnalyzer 实例
   */
  private registerInstanceScopedPrunerSinks(analyzer: any): void {
    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    const existing = this.checkerRuleConfigContent.sinks.FuncCallTaintSink
    if (!Array.isArray(existing) || existing.length === 0) {
      this.checkerRuleConfigContent.sinks.FuncCallTaintSink = [...XML_PRUNER_SINKS]
    }
    if (!analyzer || typeof analyzer.loadAllSink !== 'function' || this.patchedAnalyzers.has(analyzer)) {
      return
    }
    this.patchedAnalyzers.add(analyzer)
    const origLoadAllSink = analyzer.loadAllSink.bind(analyzer)
    analyzer.loadAllSink = () => {
      const baseSinks = origLoadAllSink()
      return Array.isArray(baseSinks) ? [...baseSinks, ...XML_PRUNER_SINKS] : [...XML_PRUNER_SINKS]
    }
  }

  /**
   * 构造静态未加固 XML 配置风险的溯源轨迹
   * @param node Sink 调用 AST 节点
   * @param fclos Sink 函数闭包
   * @param xmlState 安全配置状态
   * @returns {any[]} trace 轨迹数组
   */
  private buildStaticConfigTrace(node: AstNodeLike, fclos: any, xmlState: XmlSecurityState): any[] {
    const trace: any[] = []
    if (xmlState.createdNode?.loc) {
      trace.push({
        file: xmlState.createdNode.loc.sourcefile,
        line: xmlState.createdNode.loc.start?.line,
        node: xmlState.createdNode,
        tag: 'SOURCE: ',
        affectedNodeName: xmlState.createdLabel,
      })
    }
    if (xmlState.derivedNode?.loc) {
      trace.push({
        file: xmlState.derivedNode.loc.sourcefile,
        line: xmlState.derivedNode.loc.start?.line,
        node: xmlState.derivedNode,
        tag: 'Var Pass: ',
        affectedNodeName: xmlState.derivedLabel || AstUtil.prettyPrint(xmlState.derivedNode),
      })
    }
    const sinkTrace = SourceLine.getNodeTrace(fclos, node)
    if (sinkTrace) {
      sinkTrace.tag = 'SINK: '
      sinkTrace.affectedNodeName = AstUtil.prettyPrint(node?.callee)
      trace.push(sinkTrace)
    }
    return trace
  }

  /**
   * 上报静态未加固 XML 解析器配置风险（XXE_STATIC_CONFIG）
   * @param node Sink 调用 AST 节点
   * @param fclos Sink 函数闭包
   * @param apiFsig Sink 规范签名
   * @param xmlState 安全配置状态
   * @param state 符号执行状态
   */
  private emitStaticConfigFinding(
    node: AstNodeLike,
    fclos: any,
    apiFsig: string,
    xmlState: XmlSecurityState,
    state: any
  ): void {
    const desc = `XML parser (${xmlState.kind}) invoked ${apiFsig} without XXE-hardening security configuration (CWE-611)`
    const finding = Rules.getFinding(this.getCheckerId(), desc, node)
    finding.subtype = 'XXE_STATIC_CONFIG'
    finding.sinkRule = apiFsig
    finding.sinkAttribute = ['CWE-611', 'XXE', 'ConfigRisk']
    finding.sinkInfo = { sinkRule: apiFsig, sinkAttribute: finding.sinkAttribute }
    finding.ruleName = `${apiFsig}\nSINK Attribute: CWE-611,XXE,ConfigRisk`
    finding.fclos = fclos
    finding.callstack = state?.callstack
    finding.callsites = state?.callsites

    const currentEntryPoint = entryPointConfig.getCurrentEntryPoint()
    finding.entrypointLoc = currentEntryPoint?.entryPointSymVal?.ast?.node?.loc
    finding.entrypoint = currentEntryPoint
      ? lodash.pickBy(lodash.clone(currentEntryPoint), (value: unknown) => !lodash.isObject(value))
      : {}
    finding.trace = this.buildStaticConfigTrace(node, fclos, xmlState)

    if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) return
    this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
  }

  /**
   * 尝试上报高危污点 XXE（XXE_TAINTED_HIGH），返回是否已存在对应污点告警
   * @param node Sink 调用节点
   * @param fclos Sink 函数闭包
   * @param taintedMatches 污点匹配结果数组
   * @param xmlState 安全配置状态
   * @param apiFsig Sink 规范签名
   * @param state 符号执行状态
   * @returns {boolean} 是否已产出或去重命中高危污点告警
   */
  private tryEmitTaintedXxeFindings(
    node: AstNodeLike,
    fclos: any,
    taintedMatches: any[],
    xmlState: XmlSecurityState,
    apiFsig: string,
    state: any
  ): boolean {
    let emittedTaint = false
    const ruleName = `${apiFsig}\nSINK Attribute: CWE-611,XXE,High,TaintedInput`
    for (const item of taintedMatches) {
      const { nd, matchedSanitizerTags } = item
      const taintFlowFinding = this.buildTaintFinding(
        this.getCheckerId(),
        `Tainted input flows into unhardened XML parser ${apiFsig} (${xmlState.kind}, CWE-611 XXE)`,
        node,
        nd,
        fclos,
        TAINT_TAG_NAME,
        ruleName,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!taintFlowFinding) continue
      taintFlowFinding.subtype = 'XXE_TAINTED_HIGH'
      emittedTaint = true
      if (TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) {
        this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
      }
    }
    return emittedTaint
  }

  /**
   * 在 XML Sink 调用点检查加固状态并按污点有无分级上报 XXE 告警
   * @param node Sink 调用 AST 节点
   * @param fclos Sink 函数闭包
   * @param callInfo 调用实参信息
   * @param scope 当前作用域
   * @param state 符号执行状态
   * @param xmlState 安全配置状态
   * @param apiFsig Sink 规范签名
   */
  private checkAndReportXxeSink(
    node: AstNodeLike,
    fclos: any,
    callInfo: CallInfoLike | undefined,
    scope: any,
    state: any,
    xmlState: XmlSecurityState,
    apiFsig: string
  ): void {
    if (isSecurityStateHardened(xmlState)) return

    const argValues = (callInfo?.callArgs?.args ?? []).map((a) => a.value).filter(Boolean)
    const taintedMatches =
      argValues.length > 0
        ? SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, argValues, scope, TAINT_TAG_NAME, true, [])
        : []

    if (
      Array.isArray(taintedMatches) &&
      taintedMatches.length > 0 &&
      this.tryEmitTaintedXxeFindings(node, fclos, taintedMatches, xmlState, apiFsig, state)
    ) {
      return
    }
    this.emitStaticConfigFinding(node, fclos, apiFsig, xmlState, state)
  }

  /**
   * 处理 setFeature / setAttribute / setProperty 对 XML 工厂或解析器状态的配置更新
   * @param node CallExpression AST 节点
   * @param receiver 接收者对象
   * @param methodName 方法名
   * @param callInfo 调用实参信息
   */
  private handleConfigMutationCall(
    node: AstNodeLike,
    receiver: any,
    methodName: string,
    callInfo: CallInfoLike | undefined
  ): void {
    const xmlState = this.getMutableStateForValue(receiver)
    if (!xmlState) return
    const args = callInfo?.callArgs?.args ?? []
    const keyArg = args.find((a) => a.index === 0)?.value
    const valArg = args.find((a) => a.index === 1)?.value
    const key = extractStringOrConstantKey(keyArg, node.arguments?.[0])
    if (key) {
      applySecurityConfigCall(xmlState, methodName, key, valArg, node.arguments?.[1])
    }
  }

  /**
   * 分析开始时扫描项目 javax.xml.* 引用、按需准备入口并在实例作用域内注册剪枝 Sink
   * @param analyzer JavaAnalyzer 实例
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (!isJavaLanguage(analyzer)) return
    this.indexProjectXmlImports(analyzer)
    this.prepareEntryPoints(analyzer, analyzer.topScope)
    if (this.hasJavaxXmlRefInProject) {
      this.registerInstanceScopedPrunerSinks(analyzer)
    }
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 在标识符读取点配合 sourceScope 引入 JAVA_INPUT 污点源
   * @param analyzer JavaAnalyzer 实例
   * @param scope 当前作用域
   * @param node Identifier 节点
   * @param _state 执行状态
   * @param info 标识符解析结果
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, _state: any, info: IdentifierInfo): void {
    if (!isJavaLanguage(analyzer)) return
    IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info?.res, this.sourceScope.value)
  }

  /**
   * 函数定义阶段补齐 sourceScope 污点源映射
   * @param analyzer JavaAnalyzer 实例
   * @param _scope 当前作用域
   * @param _node AST 节点
   * @param _state 执行状态
   * @param info 函数闭包信息
   */
  triggerAtFunctionDefinition(analyzer: any, _scope: any, _node: any, _state: any, info: FuncDefInfo): void {
    if (!isJavaLanguage(analyzer)) return
    CommonUtil.fillSourceScope(info?.fclos, this.sourceScope)
  }

  /**
   * 函数调用前：追踪安全特性配置更新并在解析 Sink 触发 XXE 检测
   * @param analyzer JavaAnalyzer 实例
   * @param scope 当前作用域
   * @param node CallExpression AST 节点
   * @param state 符号执行状态
   * @param info 调用信息
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: AstNodeLike, state: any, info: CallBeforeInfo): void {
    if (!isJavaLanguage(analyzer) || !info?.fclos) return
    const { fclos, callInfo } = info
    const methodName = getCalleeMethodName(node, fclos)
    const receiver = getReceiverObject(fclos)
    if (!methodName || !receiver) return

    if (CONFIG_MUTATOR_METHODS.has(methodName)) {
      this.handleConfigMutationCall(node, receiver, methodName, callInfo)
      return
    }
    const xmlState = this.getStateForValue(receiver)
    if (!xmlState) return

    const argCount = callInfo?.callArgs?.args?.length ?? node.arguments?.length ?? 0
    const apiFsig = isXmlSinkMethod(xmlState, methodName, argCount)
    if (apiFsig) {
      this.checkAndReportXxeSink(node, fclos, callInfo, scope, state, xmlState, apiFsig)
    }
  }

  /**
   * 函数调用后：初始化新建 javax.xml.* 工厂状态，并向派生解析器传递写时拷贝隔离的状态快照
   * @param analyzer JavaAnalyzer 实例
   * @param _scope 当前作用域
   * @param node CallExpression AST 节点
   * @param _state 执行状态
   * @param info 调用及返回值信息
   */
  triggerAtFunctionCallAfter(analyzer: any, _scope: any, node: AstNodeLike, _state: any, info: CallAfterInfo): void {
    if (!isJavaLanguage(analyzer) || !info?.fclos || !info.ret || typeof info.ret !== 'object') return
    const { fclos, ret } = info

    const factoryKind = this.resolveFactoryKindFromCreatorCall(node, fclos)
    if (factoryKind) {
      this.setStateForValue(ret, createInitialSecurityState(factoryKind, node), true)
      return
    }

    const methodName = getCalleeMethodName(node, fclos)
    if (!methodName || !DERIVED_CREATOR_METHODS[methodName]) return

    const parentState = this.getStateForValue(getReceiverObject(fclos))
    if (parentState && DERIVED_CREATOR_METHODS[methodName].includes(parentState.kind)) {
      this.setStateForValue(ret, cloneSecurityState(parentState, node), false)
    }
  }
}

module.exports = JavaXxeConfigChecker

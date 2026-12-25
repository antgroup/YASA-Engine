import type { JaxrsTaintedFieldMeta } from '../../../engine/analyzer/java/jaxrs/entrypoint-collector/jaxrs-default-entrypoint'

const _ = require('lodash')
const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const Config = require('../../../config')
const logger = require('../../../util/logger')(__filename)
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Loader = require('../../../util/loader')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const { markTaintSource } = require('../common-kit/source-util')
const {
  valueUtil: {
    ValueUtil: { Scoped },
  },
} = require('../../../engine/analyzer/common')
const JaxrsEntryPoint = require('../../../engine/analyzer/java/jaxrs/entrypoint-collector/jaxrs-default-entrypoint')

const JAVA_TAINT_TAG = 'JAVA_INPUT'

interface ReturnSourceRule {
  calleeType: string
  fsig: string
  kind?: string
}

interface SinkRuleConfig {
  args: string[]
  attribute: string
  calleeType: string
  fsig: string
  sanitizerIds?: string[]
}

const DEFAULT_JAXRS_RETURN_SOURCES: ReturnSourceRule[] = [
  // UriInfo (jakarta.ws.rs.core.UriInfo & javax.ws.rs.core.UriInfo)
  { calleeType: 'UriInfo', fsig: 'getQueryParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getQueryParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getQueryParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'UriInfo', fsig: 'getPathParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getPathParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getPathParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'UriInfo', fsig: 'getPath', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getPath', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getPath', kind: JAVA_TAINT_TAG },
  { calleeType: 'UriInfo', fsig: 'getPathSegments', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getPathSegments', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getPathSegments', kind: JAVA_TAINT_TAG },
  { calleeType: 'UriInfo', fsig: 'getRequestUri', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getRequestUri', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getRequestUri', kind: JAVA_TAINT_TAG },
  { calleeType: 'UriInfo', fsig: 'getAbsolutePath', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.UriInfo', fsig: 'getAbsolutePath', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.UriInfo', fsig: 'getAbsolutePath', kind: JAVA_TAINT_TAG },
  // HttpHeaders (jakarta.ws.rs.core.HttpHeaders & javax.ws.rs.core.HttpHeaders)
  { calleeType: 'HttpHeaders', fsig: 'getRequestHeader', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.HttpHeaders', fsig: 'getRequestHeader', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.HttpHeaders', fsig: 'getRequestHeader', kind: JAVA_TAINT_TAG },
  { calleeType: 'HttpHeaders', fsig: 'getRequestHeaders', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.HttpHeaders', fsig: 'getRequestHeaders', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.HttpHeaders', fsig: 'getRequestHeaders', kind: JAVA_TAINT_TAG },
  { calleeType: 'HttpHeaders', fsig: 'getHeaderString', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.HttpHeaders', fsig: 'getHeaderString', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.HttpHeaders', fsig: 'getHeaderString', kind: JAVA_TAINT_TAG },
  { calleeType: 'HttpHeaders', fsig: 'getCookies', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.HttpHeaders', fsig: 'getCookies', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.HttpHeaders', fsig: 'getCookies', kind: JAVA_TAINT_TAG },
  // PathSegment & Form
  { calleeType: 'PathSegment', fsig: 'getMatrixParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.PathSegment', fsig: 'getMatrixParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.PathSegment', fsig: 'getMatrixParameters', kind: JAVA_TAINT_TAG },
  { calleeType: 'Form', fsig: 'asMap', kind: JAVA_TAINT_TAG },
  { calleeType: 'jakarta.ws.rs.core.Form', fsig: 'asMap', kind: JAVA_TAINT_TAG },
  { calleeType: 'javax.ws.rs.core.Form', fsig: 'asMap', kind: JAVA_TAINT_TAG },
]

const JAXRS_CONTEXT_GETTERS_BY_SIMPLE_TYPE: Record<string, Set<string>> = {
  UriInfo: new Set([
    'getQueryParameters',
    'getPathParameters',
    'getPath',
    'getPathSegments',
    'getRequestUri',
    'getAbsolutePath',
    'getMatchedURIs',
  ]),
  HttpHeaders: new Set([
    'getRequestHeader',
    'getRequestHeaders',
    'getHeaderString',
    'getCookies',
  ]),
  PathSegment: new Set(['getMatrixParameters', 'getPath']),
  Form: new Set(['asMap']),
  FormDataMultiPart: new Set(['getField', 'getFields']),
  FormDataBodyPart: new Set(['getValue', 'getValueAs']),
}

const BUILTIN_TAINT_PASSTHROUGH_METHODS = new Set<string>([
  'getFirst',
  'get',
  'values',
  'keySet',
  'entrySet',
  'iterator',
  'next',
  'toString',
  'toASCIIString',
  'getRawQuery',
  'getQuery',
  'getRawPath',
  'getPath',
  'getValue',
  'readEntity',
  'trim',
  'toLowerCase',
  'toUpperCase',
  'concat',
  'replace',
  'substring',
])

const BUILTIN_SANITIZER_METHODS: Record<string, Set<string>> = {
  Integer: new Set(['parseInt', 'valueOf', 'parseUnsignedInt']),
  Long: new Set(['parseLong', 'valueOf', 'parseUnsignedLong']),
  Short: new Set(['parseShort', 'valueOf']),
  Byte: new Set(['parseByte', 'valueOf']),
  Double: new Set(['parseDouble', 'valueOf']),
  Float: new Set(['parseFloat', 'valueOf']),
  Boolean: new Set(['parseBoolean', 'valueOf']),
  UUID: new Set(['fromString']),
  FilenameUtils: new Set(['getName', 'getBaseName']),
}

const DEFAULT_JAXRS_SINKS: SinkRuleConfig[] = [
  // 1. Command Execution
  { args: ['0'], attribute: 'JavaCommandExec', calleeType: '', fsig: 'Runtime.getRuntime().exec' },
  { args: ['0'], attribute: 'JavaCommandExec', calleeType: 'Runtime', fsig: 'exec' },
  { args: ['*'], attribute: 'JavaCommandExec', calleeType: '', fsig: 'ProcessBuilder' },
  { args: ['*'], attribute: 'JavaCommandExec', calleeType: 'ProcessBuilder', fsig: 'command' },
  // 2. SQL Injection
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'Statement', fsig: 'executeQuery' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'Statement', fsig: 'execute' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'Statement', fsig: 'executeUpdate' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'Connection', fsig: 'prepareStatement' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'Connection', fsig: 'prepareCall' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'EntityManager', fsig: 'createNativeQuery' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'EntityManager', fsig: 'createQuery' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'JdbcTemplate', fsig: 'execute' },
  { args: ['0'], attribute: 'JavaSQLInjection', calleeType: 'JdbcTemplate', fsig: 'query' },
  // 3. JNDI Injection
  { args: ['0'], attribute: 'JavaJNDIInjection', calleeType: 'Context', fsig: 'lookup' },
  { args: ['0'], attribute: 'JavaJNDIInjection', calleeType: 'InitialContext', fsig: 'lookup' },
  { args: ['0'], attribute: 'JavaJNDIInjection', calleeType: 'DirContext', fsig: 'lookup' },
  { args: ['0'], attribute: 'JavaJNDIInjection', calleeType: 'InitialDirContext', fsig: 'lookup' },
  // 4. SSRF
  { args: ['0'], attribute: 'JavaSSRF', calleeType: '', fsig: 'URL' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: '', fsig: 'java.net.URL' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: 'URL', fsig: 'openConnection' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: 'URL', fsig: 'openStream' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: 'Client', fsig: 'target' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: 'CloseableHttpClient', fsig: 'execute' },
  { args: ['0'], attribute: 'JavaSSRF', calleeType: 'HttpClient', fsig: 'send' },
  // 5. Path Traversal
  { args: ['*'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'File' },
  { args: ['*'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'java.io.File' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'FileInputStream' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'java.io.FileInputStream' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'FileOutputStream' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'FileReader' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: '', fsig: 'FileWriter' },
  { args: ['*'], attribute: 'JavaPathTraversal', calleeType: 'Paths', fsig: 'get' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: 'Files', fsig: 'readAllBytes' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: 'Files', fsig: 'readString' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: 'Files', fsig: 'newInputStream' },
  { args: ['0'], attribute: 'JavaPathTraversal', calleeType: 'Files', fsig: 'write' },
  // 6. XXE
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'DocumentBuilder', fsig: 'parse' },
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'SAXParser', fsig: 'parse' },
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'XMLReader', fsig: 'parse' },
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'SAXReader', fsig: 'read' },
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'SAXBuilder', fsig: 'build' },
  { args: ['0'], attribute: 'JavaXXE', calleeType: 'Unmarshaller', fsig: 'unmarshal' },
  // 7. Response / Open Redirect
  { args: ['0'], attribute: 'JaxrsOpenRedirect', calleeType: 'Response', fsig: 'seeOther' },
  { args: ['0'], attribute: 'JaxrsOpenRedirect', calleeType: 'Response', fsig: 'temporaryRedirect' },
  { args: ['0'], attribute: 'JaxrsOpenRedirect', calleeType: 'ResponseBuilder', fsig: 'location' },
  { args: ['0'], attribute: 'JaxrsOpenRedirect', calleeType: 'HttpServletResponse', fsig: 'sendRedirect' },
]

function extractSimpleType(rawType: string): string {
  if (!rawType) return ''
  const cleaned = rawType.split('<')[0].replace(/\[\]$/, '').trim()
  const parts = cleaned.split('.')
  return parts[parts.length - 1] || ''
}

function getCalleeMethodName(node: any, fclos: any): string {
  const callee = node?.callee
  if (callee?.type === 'MemberAccess' && typeof callee.property?.name === 'string') {
    return callee.property.name
  }
  if (callee?.type === 'Identifier' && typeof callee.name === 'string') {
    return callee.name
  }
  if (typeof fclos?.sid === 'string') {
    return fclos.sid
  }
  return ''
}

function isValidJavaTypeText(text: unknown): text is string {
  return (
    typeof text === 'string' &&
    text.length > 0 &&
    text !== '{}' &&
    text !== 'undefined' &&
    text !== '[object Object]' &&
    /^[A-Za-z_$][\w$.<>[\]]*$/.test(text.trim())
  )
}

function getReceiverSimpleTypeName(node: any, fclos: any): string {
  const receiver = fclos?.object ?? fclos?._this
  if (receiver) {
    const defType = AstUtil.prettyPrint(receiver?.rtype?.definiteType)
    if (isValidJavaTypeText(defType)) {
      return extractSimpleType(defType)
    }
    const rtypeText = AstUtil.prettyPrint(receiver?.rtype)
    if (isValidJavaTypeText(rtypeText)) {
      return extractSimpleType(rtypeText)
    }
    if (isValidJavaTypeText(receiver.logicalQid)) {
      return extractSimpleType(receiver.logicalQid)
    }
  }
  const fclosType = AstUtil.prettyPrint(fclos?.rtype?.definiteType)
  if (isValidJavaTypeText(fclosType)) {
    return extractSimpleType(fclosType)
  }
  if (node?.callee?.type === 'MemberAccess') {
    if (node.callee.object?.type === 'Identifier' && isValidJavaTypeText(node.callee.object.name)) {
      return extractSimpleType(node.callee.object.name)
    }
    const printedObj = AstUtil.prettyPrint(node.callee.object)
    if (isValidJavaTypeText(printedObj)) {
      return extractSimpleType(printedObj)
    }
  }
  return ''
}

/**
 * Jakarta / Java EE JAX-RS (`jakarta.ws.rs.*` & `javax.ws.rs.*`) taint flow checker.
 * Supports Jersey, RESTEasy, Quarkus REST, Apache CXF, and Restlet JAX-RS implementations.
 */
class JaxrsTaintChecker extends JavaTaintAbstractChecker {
  private taintedFieldsByFile: Map<string, Set<string>> = new Map()

  private taintedFieldsByClass: Map<string, Set<string>> = new Map()

  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_jaxrs_input')
    this.entryPoints = []
  }

  /**
   * Prepare JAX-RS resource entrypoints, parameter/field sources, context return sources, and fallback sinks.
   */
  prepareEntryPoints(analyzer: any, topScope: any): void {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    // Provide standard Java/JAX-RS sinks out-of-the-box if no sink rules were configured for taint_flow_jaxrs_input
    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    if (_.isEmpty(this.checkerRuleConfigContent.sinks.FuncCallTaintSink)) {
      this.checkerRuleConfigContent.sinks.FuncCallTaintSink = _.cloneDeep(DEFAULT_JAXRS_SINKS)
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      logger.info('YASA collecting JAX-RS Entrypoints and Sources')
      const {
        selfCollectJaxrsEntryPoints,
        selfCollectJaxrsTaintSource,
        selfCollectJaxrsTaintedFields,
      }: {
        selfCollectJaxrsEntryPoints: any[]
        selfCollectJaxrsTaintSource: any[]
        selfCollectJaxrsTaintedFields: JaxrsTaintedFieldMeta[]
      } = JaxrsEntryPoint.getJaxrsEntryPointAndSource(topScope.context.packages)

      for (const fieldMeta of selfCollectJaxrsTaintedFields) {
        if (fieldMeta.sourceFile) {
          const set = this.taintedFieldsByFile.get(fieldMeta.sourceFile) || new Set<string>()
          set.add(fieldMeta.fieldName)
          this.taintedFieldsByFile.set(fieldMeta.sourceFile, set)
        }
        if (fieldMeta.classQid) {
          const set = this.taintedFieldsByClass.get(fieldMeta.classQid) || new Set<string>()
          set.add(fieldMeta.fieldName)
          this.taintedFieldsByClass.set(fieldMeta.classQid, set)
        }
        if (fieldMeta.className) {
          const set = this.taintedFieldsByClass.get(fieldMeta.className) || new Set<string>()
          set.add(fieldMeta.fieldName)
          this.taintedFieldsByClass.set(fieldMeta.className, set)
        }
      }

      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}

      // Merge parameter & field TaintSource entries
      if (!_.isEmpty(selfCollectJaxrsTaintSource)) {
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.TaintSource
        )
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...selfCollectJaxrsTaintSource)
        CommonUtil.initSourceScopeByTaintSourceWithLoc(
          this.sourceScope,
          this.checkerRuleConfigContent.sources.TaintSource
        )
      }

      // Merge default JAX-RS UriInfo / HttpHeaders FuncCallReturnValueTaintSource rules
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = Array.isArray(
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
      )
        ? this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
        : []
      const existingReturnKeys = new Set<string>(
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.map(
          (r: any) => `${r.calleeType || ''}::${r.fsig || ''}`
        )
      )
      for (const defaultRule of DEFAULT_JAXRS_RETURN_SOURCES) {
        const key = `${defaultRule.calleeType}::${defaultRule.fsig}`
        if (!existingReturnKeys.has(key)) {
          existingReturnKeys.add(key)
          this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.push({ ...defaultRule })
        }
      }

      if (!_.isEmpty(selfCollectJaxrsEntryPoints)) {
        selfCollectJaxrsEntryPoints.forEach((epSymVal: any) => {
          if (epSymVal) {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.scopeVal = epSymVal.parent
            entryPoint.argValues = []
            entryPoint.entryPointSymVal = epSymVal
            entryPoint.filePath = epSymVal.filePath
            entryPoint.functionName = epSymVal.functionName
            entryPoint.attribute = epSymVal.attribute
            entryPoint.funcReceiverType = epSymVal.funcReceiverType
            this.entryPoints.push(entryPoint)
          }
        })
      }
    }

    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
      for (const entrypoint of ruleConfigEntryPoints) {
        let targetPackage = entrypoint.packageName
        if (targetPackage === null || targetPackage === undefined) {
          continue
        }
        targetPackage = targetPackage.startsWith('.') ? targetPackage.slice(1) : targetPackage
        const arr = Loader.getPackageNameProperties(targetPackage)
        let packageManagerT = topScope.context.packages
        arr.forEach((pkgSegment: any) => {
          packageManagerT = packageManagerT?.members?.get(pkgSegment)
        })
        if (!packageManagerT || packageManagerT.vtype === 'undefine') {
          continue
        }

        const func = entrypoint.functionName
        const entryPointSymVal = CommonUtil.getFclosFromScope(packageManagerT, func)
        if (entryPointSymVal?.vtype !== 'fclos') {
          continue
        }

        this.resolveAndPushEntryPoint(entryPointSymVal, entrypoint, func, analyzer, Scoped, EntryPoint, Constant)
      }
    }
  }

  /**
   * Handle JAX-RS field injection (`this.queryField`, `bean.queryField`) and tainted DTO property reads (`dto.field`).
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const res = info?.res
    if (!res || res.vtype === 'fclos' || node?.type !== 'MemberAccess') return
    const propName: string | undefined = node.property?.name
    if (typeof propName !== 'string' || propName.length === 0) return

    // 1. JAX-RS @QueryParam / @PathParam / @HeaderParam / ... annotated fields on resource or @BeanParam classes
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const sourceFile: string | undefined = node.loc?.sourcefile
      const receiverQid: string = scope?.logicalQid || scope?.qid || ''
      const receiverSimpleType = extractSimpleType(
        AstUtil.prettyPrint(scope?.rtype?.definiteType) || receiverQid
      )
      const matchedByFile = Boolean(sourceFile && this.taintedFieldsByFile.get(sourceFile)?.has(propName))
      const matchedByClass =
        Boolean(receiverQid && this.taintedFieldsByClass.get(receiverQid)?.has(propName)) ||
        Boolean(receiverSimpleType && this.taintedFieldsByClass.get(receiverSimpleType)?.has(propName))

      if (matchedByFile || matchedByClass) {
        if (!res.taint?.containsTag?.(JAVA_TAINT_TAG)) {
          markTaintSource(res, { path: node, kind: JAVA_TAINT_TAG })
        }
        return
      }
    }

    // 2. Propagate taint from tainted request entity DTO / @BeanParam object (`dto.cmd` or `this.cmd` inside `dto.getCmd()`)
    if (scope?.taint?.containsTag?.(JAVA_TAINT_TAG) && !res.taint?.containsTag?.(JAVA_TAINT_TAG)) {
      this.propagateCarrierTaint(scope, res, node)
    }
  }

  /**
   * Handle JAX-RS context return sources (`UriInfo` / `HttpHeaders`), container/DTO accessor taint propagation,
   * and standard Java/JAX-RS sanitizers (`Integer.parseInt`, `FilenameUtils.getName`, etc.).
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const { fclos, ret } = info || {}
    if (!ret) return

    const methodName = getCalleeMethodName(node, fclos)
    if (!methodName) return

    const receiverSimpleType = getReceiverSimpleTypeName(node, fclos)

    // 1. Standard Java / JAX-RS type-coercion & filename sanitizers
    const sanitizerMethods = BUILTIN_SANITIZER_METHODS[receiverSimpleType]
    if (sanitizerMethods && sanitizerMethods.has(methodName)) {
      this.clearSanitizedReturnTaint(ret, analyzer)
      return
    }

    // 2. Built-in JAX-RS @Context UriInfo / HttpHeaders / PathSegment / Form getter sources
    if (Config.entryPointMode !== 'ONLY_CUSTOM' && receiverSimpleType) {
      const contextGetters = JAXRS_CONTEXT_GETTERS_BY_SIMPLE_TYPE[receiverSimpleType]
      if (contextGetters && contextGetters.has(methodName)) {
        if (!ret.taint?.containsTag?.(JAVA_TAINT_TAG)) {
          markTaintSource(ret, { path: node, kind: JAVA_TAINT_TAG, replaceInheritedSource: true })
        }
        return
      }
    }

    // 3. Propagate taint across JAX-RS MultivaluedMap / URI / Cookie / DTO getters (`getFirst`, `toString`, `getXxx`)
    const receiver = fclos?.object ?? fclos?._this
    if (receiver?.taint?.containsTag?.(JAVA_TAINT_TAG) && !ret.taint?.containsTag?.(JAVA_TAINT_TAG)) {
      const isBeanGetter = /^(get|is)[A-Z0-9_]/.test(methodName) && (node?.arguments?.length ?? 0) === 0
      if (BUILTIN_TAINT_PASSTHROUGH_METHODS.has(methodName) || isBeanGetter) {
        this.propagateCarrierTaint(receiver, ret, node)
      }
    }
  }

  private propagateCarrierTaint(donor: any, target: any, node: any): void {
    if (!donor?.taint || !target?.taint) return
    const donorTrace = donor.taint.getTrace?.(JAVA_TAINT_TAG)
    target.taint.addTag?.(JAVA_TAINT_TAG)
    if (Array.isArray(donorTrace) && donorTrace.length > 0 && typeof target.taint.materializeTagTrace === 'function') {
      target.taint.materializeTagTrace(JAVA_TAINT_TAG, donorTrace)
    } else if (typeof target.taint.copyFrom === 'function') {
      target.taint.copyFrom(donor.taint)
    }
    if (node?.loc?.sourcefile && typeof SourceLine?.addSrcLineInfo === 'function') {
      SourceLine.addSrcLineInfo(
        target,
        node,
        node.loc.sourcefile,
        'Var Pass: ',
        AstUtil.prettyPrint(node)
      )
    }
  }

  private clearSanitizedReturnTaint(ret: any, analyzer?: any): void {
    const targets = new Set<any>()
    if (ret && typeof ret === 'object') targets.add(ret)
    if (typeof ret === 'string' && ret.startsWith('symuuid_') && analyzer?.symbolTable?.get) {
      const resolved = analyzer.symbolTable.get(ret)
      if (resolved && typeof resolved === 'object') targets.add(resolved)
    }
    if (ret && typeof ret.resolve === 'function') {
      const resolved = ret.resolve(analyzer?.symbolTable)
      if (resolved && typeof resolved === 'object') targets.add(resolved)
    }
    if (ret?.uuid && analyzer?.symbolTable?.get) {
      const resolved = analyzer.symbolTable.get(ret.uuid)
      if (resolved && typeof resolved === 'object') targets.add(resolved)
    }

    for (const target of targets) {
      target.taint?.clear?.()
      if (typeof target.setMisc === 'function') {
        target.setMisc('buffer', [])
      }
      if (target.misc_ && typeof target.misc_ === 'object') {
        target.misc_ = {}
      }
      if (target._field && typeof target._field === 'object') {
        target._field = {}
      }
      if (target._members && typeof target._members.clear === 'function') {
        target._members.clear()
      }
      if ('_argumentRefs' in target) {
        target._argumentRefs = []
      }
      if ('_calleeRef' in target) {
        target._calleeRef = null
      }
      if ('_expressionRef' in target) {
        target._expressionRef = null
      }
      if ('callee' in target) {
        try {
          target.callee = null
        } catch {
          // Ignore read-only properties
        }
      }
      if (Array.isArray(target.arguments)) {
        try {
          target.arguments = []
        } catch {
          // Ignore read-only properties
        }
      }
      if (Array.isArray(target.value)) {
        target.value = []
      }
    }
  }
}

module.exports = JaxrsTaintChecker

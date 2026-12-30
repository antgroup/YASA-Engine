import {
  collectLitestarRoutes,
  collectRequestReceivers,
  receiverKey,
} from '../../../engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint'
import type { LitestarRoute } from '../../../engine/analyzer/python/litestar/entrypoint-collector/litestar-entrypoint'

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const {
  findSourceOfFuncParam,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint-source')
const { extractRelativePath } = require('../../../util/file-util')
const { initSourceScopeByTaintSourceWithLoc } = require('../../../util/common-util')
const { markTaintSource } = require('../common-kit/source-util')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')

const TAG = 'PYTHON_INPUT'
const requestFields = new Set(['query_params', 'path_params', 'headers', 'cookies', 'url'])
const requestMethods = new Set(['json', 'body', 'form', 'stream'])
const socketMethods = new Set([
  'receive_data',
  'receive_json',
  'receive_text',
  'receive_bytes',
  'iter_data',
  'iter_json',
  'iter_text',
  'iter_bytes',
])

/** Opt-in checker for HTTP input in statically registered Litestar routes. */
class LitestarTaintChecker extends PythonTaintAbstractChecker {
  private routes: LitestarRoute[] = []

  private receivers = new Map<string, string>()

  /**
   * Initialize the opt-in checker.
   * @param resultManager Finding result manager.
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_litestar_input')
  }

  /**
   * Register scoped sources and symbolic entrypoints before interpretation.
   * @param analyzer Python analyzer instance.
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const { files, modules } = analyzer.topScope.context
    const asts: Record<string, any> = {}
    for (const filename in files) {
      if (files[filename]?.astNode?._meta?.nodehash !== undefined) asts[filename] = files[filename].astNode
    }
    this.routes = collectLitestarRoutes(asts, Config.maindir)
    this.receivers = new Map(this.routes.flatMap((route) => [...collectRequestReceivers(route)]))
    const index = buildFclosIndex(modules, Config.maindir, extractRelativePath)
    const sources: any[] = []
    for (const route of this.routes) {
      const { filename, node, parameters } = route
      const file = extractRelativePath(filename, Config.maindir)
      const fclos = (lookupFclos(index, file, node.id.name) || []).find(
        (f: any) => f.ast?.node?.loc?.start?.line === node.loc?.start?.line
      )
      if (!fclos) continue
      const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      ep.filePath = file
      ep.functionName = node.id.name
      ep.attribute = 'HTTP'
      ep.framework = 'litestar'
      ep.skipDecorators = true
      ep.funcLocStart = node.loc?.start?.line
      ep.funcLocEnd = node.loc?.end?.line
      ep.entryPointSymVal = fclos
      analyzer.entryPoints.push(ep)
      sources.push(...findSourceOfFuncParam(filename, node.id.name, node, parameters))
    }
    initSourceScopeByTaintSourceWithLoc(this.sourceScope, sources)
    this.addSourceTagForSourceScope(TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAG, this.checkerRuleConfigContent)
  }

  /**
   * Resolve a request or socket identifier using its static location.
   * @param receiver Receiver identifier.
   * @returns {*} The request container kind.
   */
  private receiverKind(receiver: any): string | undefined {
    const key = receiverKey(receiver)
    return key ? this.receivers.get(key) : undefined
  }

  /**
   * Check whether an identifier is a recognized request or socket.
   * @param receiver Receiver identifier.
   * @returns {*} Whether the container is recognized.
   */
  private isRequest(receiver: any): boolean {
    return ['request', 'socket'].includes(this.receiverKind(receiver) || '')
  }

  /**
   * Mark only recognized request fields as sources.
   * @param analyzer Python analyzer.
   * @param scope Current symbolic scope.
   * @param node Member-access AST node.
   * @param state Current analysis state.
   * @param info Symbolic member result.
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (requestFields.has(node.property?.name) && this.isRequest(node.object))
      markTaintSource(info.res, { path: node, kind: TAG })
  }

  /**
   * Mark results of request body and WebSocket input APIs as sources.
   * @param analyzer Python analyzer.
   * @param scope Current symbolic scope.
   * @param node Call AST node.
   * @param state Current analysis state.
   * @param info Symbolic call result.
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const { callee } = node
    if (callee?.type !== 'MemberAccess') return
    const receiver = callee.object
    if (
      (requestMethods.has(callee.property?.name) && this.receiverKind(receiver) === 'request') ||
      (socketMethods.has(callee.property?.name) && this.receiverKind(receiver) === 'socket') ||
      (receiver?.type === 'MemberAccess' &&
        requestFields.has(receiver.property?.name) &&
        this.isRequest(receiver.object))
    )
      markTaintSource(info.ret, { path: node, kind: TAG })
  }
}

export = LitestarTaintChecker

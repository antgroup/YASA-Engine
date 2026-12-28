const _ = require('lodash')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const {
  findSourceOfFuncParam,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint-source')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const { findBottleRouteFunctions, getBottleSourcePaths, resolveBottleCallbackImport } = require('./bottle-util')

const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'

/**
 * Bottle framework entrypoint collection and request source support.
 */
class BottleTaintChecker extends PythonTaintAbstractChecker {
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_bottle_input')
    this.entryPoints = []
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    const moduleManager = analyzer.topScope.context.modules
    const fileManager = analyzer.topScope.context.files
    this.ensureBottleSources()
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    }
    analyzer.entryPoints.push(...this.entryPoints)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
  }

  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    super.triggerAtFunctionDefinition(analyzer, scope, node, state, info)
  }

  /**
   * Ensure Bottle request access paths are available even when the checker is
   * executed without the default Python taint checker.
   */
  private ensureBottleSources() {
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    const sources = this.checkerRuleConfigContent.sources
    sources.TaintSource = Array.isArray(sources.TaintSource)
      ? sources.TaintSource
      : sources.TaintSource
        ? [sources.TaintSource]
        : []

    const existingPaths = new Set(
      sources.TaintSource.filter((source: any) => source?.scopeFile === 'all' && source?.scopeFunc === 'all').map(
        (source: any) => source?.path
      )
    )
    for (const sourcePath of getBottleSourcePaths()) {
      if (existingPaths.has(sourcePath)) continue
      sources.TaintSource.push({
        path: sourcePath,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
      existingPaths.add(sourcePath)
    }
  }

  private prepareEntryPoints(analyzer: any, dir: any, moduleManager: any, fileManager: any) {
    const filenameAstObj: Record<string, any> = {}
    for (const filename in fileManager) {
      const fileEntry = fileManager[filename]
      if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
        filenameAstObj[filename] = fileEntry.astNode
      }
    }

    const fclosIndex = buildFclosIndex(moduleManager, dir, extractRelativePath)
    const entryPointSourceArray: any[] = []

    for (const filename in filenameAstObj) {
      const routes = findBottleRouteFunctions(filenameAstObj[filename])
      if (routes.length === 0) continue

      const relativeFile = filename.startsWith(dir) ? extractRelativePath(filename, dir) : filename
      for (const route of routes) {
        let targetRelativeFile = relativeFile
        let targetFunctionName = route.name
        let matched = lookupFclos(fclosIndex, relativeFile, route.name)
        if (_.isEmpty(matched)) {
          const imported = resolveBottleCallbackImport(filenameAstObj[filename], route, relativeFile)
          if (imported) {
            for (const candidate of imported.candidates) {
              const importedMatches = lookupFclos(fclosIndex, candidate, imported.functionName)
              if (!_.isEmpty(importedMatches)) {
                matched = importedMatches
                targetRelativeFile = candidate
                targetFunctionName = imported.functionName
                break
              }
            }
          }
        }
        if (_.isEmpty(matched)) continue

        let valFuncs = matched as any[]
        if (targetRelativeFile === relativeFile && route.locStart != null) {
          const exactMatches = valFuncs.filter((value: any) => value?.ast?.node?.loc?.start?.line === route.locStart)
          if (exactMatches.length > 0) valFuncs = exactMatches
        }
        valFuncs = _.uniqBy(valFuncs, (value: any) => value?.ast?.node?._meta?.nodehash || value?.ast?.fdef)
        valFuncs = valFuncs.filter((value: any) => value?.ast?.node != null)

        for (const valFunc of valFuncs) {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = targetRelativeFile
          entryPoint.functionName = targetFunctionName
          entryPoint.attribute = 'HTTP'
          entryPoint.funcLocStart =
            targetRelativeFile === relativeFile ? route.locStart : valFunc?.ast?.node?.loc?.start?.line
          entryPoint.funcLocEnd =
            targetRelativeFile === relativeFile ? route.locEnd : valFunc?.ast?.node?.loc?.end?.line
          entryPoint.entryPointSymVal = valFunc
          entryPoint.scopeVal = valFunc.parent
          this.entryPoints.push(entryPoint)
        }

        if (Config.entryPointAndSourceAtSameTime && route.node) {
          const paramSources = findSourceOfFuncParam(filename, route.name, route.node, undefined)
          if (paramSources) entryPointSourceArray.push(...paramSources)
        }
      }
    }

    if (entryPointSourceArray.length > 0) {
      const sources = this.checkerRuleConfigContent.sources
      sources.TaintSource = Array.isArray(sources.TaintSource)
        ? sources.TaintSource
        : sources.TaintSource
          ? [sources.TaintSource]
          : []
      sources.TaintSource.push(...entryPointSourceArray)
    }
    if (this.entryPoints.length > 0) {
      analyzer.logger?.info?.(`[BottleTaintChecker] collected ${this.entryPoints.length} route entrypoints`)
    }
  }
}

module.exports = BottleTaintChecker

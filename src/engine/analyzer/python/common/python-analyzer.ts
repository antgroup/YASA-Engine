import type { Instruction } from '@ant-yasa/uast-spec'
import SymAddress from '../../common/sym-address'
import { AstRefList } from '../../common/value/ast-ref-list'
import { BinaryExprValue } from '../../common/value/binary-expr'
import type {
  Scope,
  State,
  Value,
  SymbolValue as SymbolValueType,
  VoidValue as VoidValueType,
} from '../../../../types/analyzer'
import type { Analyzer as AnalyzerType } from '../../common/analyzer'
import type { Logger } from '../../../../util/logger'
import type { CallArgs, CallArg, CallArgKind, CallInfo } from '../../common/call-args'
import { dispatchPythonCallbackApiModel, handlePythonFrameworkCall } from '../framework-call-model'
import { pythonCallSummaryPolicy } from '../../common/call-summary/language/python'
import { tryExecuteFirstArgCallee } from './callgraph/first-arg-callee-resolver'
import type { CallSummaryLanguagePolicy } from '../../common/call-summary/language/types'
import { INTERNAL_CALL } from '../../common/call-args'
import type {
  ScopedStatement,
  CompileUnit,
  CallExpression,
  BinaryExpression,
  MemberAccess,
  NewExpression,
  ReturnStatement,
  TryStatement,
  VariableDeclaration,
  AssignmentExpression,
  SpreadElement,
} from '../../../../types/uast'
import { describeEntryPointForLog } from '../../../../util/entrypoint-metrics'
import type { DeadlinePlan, MonotonicClock, TimeoutLatch } from '../../common/entrypoint/deadline-scheduler'

const Uuid = require('node-uuid')
const globby = require('fast-glob')
const _ = require('lodash')
const path = require('path')
const UastSpec = require('@ant-yasa/uast-spec')
const { lodashCloneWithTag } = require('../../../../util/clone-util')

const Analyzer: typeof AnalyzerType = require('../../common/analyzer')
const CheckerManager = require('../../common/checker-manager')
const BasicRuleHandler = require('../../../../checker/common/rules-basic-handler')
const Parser = require('../../../parser/parser')
const {
  ValueUtil: { Scoped, PrimitiveValue, UndefinedValue, UnionValue, SymbolValue, VoidValue },
} = require('../../../util/value-util')
const logger: Logger = require('../../../../util/logger')(__filename)
const Config = require('../../../../config')
const { ErrorCode } = require('../../../../util/error-code')
const { assembleFullPath } = require('../../../../util/file-util')
const { addElementToBuffer } = require('../../java/common/builtins/buffer')
const SourceLine = require('../../common/source-line')
const ScopeClass = require('../../common/scope')
const { resetCrossCallVisited } = require('../../common/cross-call-visited')
const { unionAllValues } = require('../../common/memStateBVT')
const AstUtil = require('../../../../util/ast-util')
const Stat = require('../../../../util/statistics')
const constValue = require('../../../../util/constant')
const entryPointConfig = require('../../common/entrypoint/current-entrypoint')
const { executeViaEntryPointExecutor } =
  require('../../common/entrypoint/entrypoint-executor') as typeof import('../../common/entrypoint/entrypoint-executor')
const { createDeadlinePlan, createTimeoutLatch, formatBudgetMs } =
  require('../../common/entrypoint/deadline-scheduler') as typeof import('../../common/entrypoint/deadline-scheduler')
const FileUtil = require('../../../../util/file-util')
const { getSourceNameList } = require('./entrypoint-collector/python-entrypoint')
const { handleException } = require('../../common/exception-handler')
const { filterDataFromScope } = require('../../../../util/common-util')
const {
  resolveImportPath,
  resolveRelativeImport,
  getAllRelativeImportCandidates,
  getAllAbsoluteImportCandidates,
  findProjectRoot,
  buildSearchPaths,
} = require('./python-import-resolver')
const { getUniqueTornadoHandlerApplication } = require('../../../../checker/taint/python/tornado-util')

const ANALYSIS_DEADLINE_SKIP_REASON = 'analysis-deadline'

type TimedExecutionState = State & {
  entryPointStartTimestamp?: number
  entryPointDeadline?: number
  entryPointClock?: MonotonicClock
  entryPointTimeoutLatch?: TimeoutLatch
}

/**
 *
 */
class PythonAnalyzer extends Analyzer {
  protected override readonly callSummaryLanguagePolicy: CallSummaryLanguagePolicy = pythonCallSummaryPolicy

  /**
   * 内存护栏 abort 计数与 flush 计数，输出到 stdout 用于 PoC 校验。
   */
  private memoryGuardAbortCount: number = 0

  private memoryGuardFlushCount: number = 0

  private timeoutAbortCount: number = 0

  private readonly monotonicClock: MonotonicClock

  /**
   * 在指令与调用边界检查当前入口点是否超出时间预算并锁存超时状态。
   * @param state 当前执行状态
   * @returns {boolean} 是否应中止当前入口执行
   */
  protected override shouldAbortExecutionForTimeout(state: State): boolean {
    const timedState = state as TimedExecutionState | undefined
    if (!timedState) return false
    if (timedState.entryPointTimeoutLatch?.timedOut) return true
    const deadline = timedState.entryPointDeadline
    if (deadline === undefined || (timedState.entryPointClock ?? this.monotonicClock)() < deadline) {
      return false
    }
    timedState.entryPointTimeoutLatch ??= createTimeoutLatch()
    timedState.entryPointTimeoutLatch.trip()
    this.globalState ??= {}
    this.globalState.entryPointTimeout = true
    return true
  }

  /**
   * 指令执行入口：在进入基类分发前检查单入口超时锁存，避免长入口阻塞后续入口分析。
   * @param scope 当前作用域
   * @param node AST 节点
   * @param state 执行状态
   * @param prePostFlag 预处理阶段标记
   * @returns {*} 指令执行结果
   */
  override processInstruction(scope: any, node: any, state: any, prePostFlag?: any): any {
    if (this.shouldAbortExecutionForTimeout(state)) {
      return new UndefinedValue()
    }
    return super.processInstruction(scope, node, state, prePostFlag)
  }

  /**
   * 返回本次扫描触发单入口超时中止的累计次数。
   * @returns {number} 超时中止次数
   */
  getTimeoutAbortCount(): number {
    return this.timeoutAbortCount
  }

  /**
   * 构建当前扫描的全局时间预算计划（未配置 scanTimeoutMs 时返回 undefined）。
   * @returns {DeadlinePlan | undefined} 时间预算计划
   */
  private createPythonDeadlinePlan(): DeadlinePlan | undefined {
    const scanTimeoutMs = Config.scanTimeoutMs ?? 0
    if (!(Number.isFinite(scanTimeoutMs) && scanTimeoutMs > 0)) return undefined
    const elapsedWallMs = this.scanStartTimestamp > 0 ? Math.max(0, Date.now() - this.scanStartTimestamp) : 0
    const remainingScanBudgetMs = Math.max(0, scanTimeoutMs - elapsedWallMs)
    const defaultFinReserve = remainingScanBudgetMs > 60_000 ? 30_000 : 0
    const defaultExitReserve = remainingScanBudgetMs > 60_000 ? 5_000 : 0
    const finalizationReserveMs =
      typeof this.options?.finalizationReserveMs === 'number' ? this.options.finalizationReserveMs : defaultFinReserve
    const exitReserveMs =
      typeof this.options?.exitReserveMs === 'number' ? this.options.exitReserveMs : defaultExitReserve
    return createDeadlinePlan(
      {
        outerDeadline: this.monotonicClock() + remainingScanBudgetMs,
        finalizationReserveMs,
        exitReserveMs,
      },
      this.monotonicClock
    )
  }

  /**
   * 读取当前配置的单入口超时上限（毫秒），未启用时返回 0。
   * @returns {number} 单入口超时上限（毫秒）
   */
  private getConfiguredEntryPointTimeoutMs(): number {
    const quick = Config.entryPointTimeoutQuickMs
    if (typeof quick === 'number' && Number.isFinite(quick) && quick > 0) return quick
    const full = Config.entryPointTimeoutMs
    if (typeof full === 'number' && Number.isFinite(full) && full > 0) return full
    return 0
  }

  /**
   * 为单个待分析入口点分配时间预算：
   * - 返回 undefined 表示未启用任何超时限制；
   * - 返回 null 表示全局扫描预算已耗尽，应跳过该入口；
   * - 返回 { deadline, allocationMs } 表示本次入口可执行的时间窗口。
   * @param deadlinePlan 全局扫描预算计划
   * @param remainingEntries 剩余待处理入口数量
   * @param configuredCapMs 单入口超时上限
   * @returns {{ deadline: number; allocationMs: number } | null | undefined} 分配结果
   */
  private allocateEntryPointBudget(
    deadlinePlan: DeadlinePlan | undefined,
    remainingEntries: number,
    configuredCapMs: number
  ): { deadline: number; allocationMs: number } | null | undefined {
    if (deadlinePlan) {
      if (!deadlinePlan.canStartAnalysis()) return null
      const capMs =
        configuredCapMs > 0 ? configuredCapMs : Math.max(0, deadlinePlan.analysisDeadline - this.monotonicClock())
      const attempt = deadlinePlan.allocateAttempt(remainingEntries, { configuredCapMs: capMs })
      return attempt ? { deadline: attempt.deadline, allocationMs: attempt.allocationMs } : null
    }
    if (configuredCapMs > 0) {
      return { deadline: this.monotonicClock() + configuredCapMs, allocationMs: configuredCapMs }
    }
    return undefined
  }

  /**
   * 将单入口时间预算与全新超时锁存绑定到执行状态。
   * @param state 执行状态
   * @param budget 入口时间预算
   */
  private bindEntryPointDeadline(
    state: TimedExecutionState,
    budget: { deadline: number; allocationMs: number } | undefined
  ): void {
    if (!budget) return
    state.entryPointStartTimestamp = Date.now()
    state.entryPointDeadline = budget.deadline
    state.entryPointClock = this.monotonicClock
    state.entryPointTimeoutLatch = createTimeoutLatch()
    this.globalState ??= {}
    this.globalState.entryPointTimeout = false
  }

  /**
   * 入口结束时清理超时状态并返回是否发生了超时中止。
   * @param state 执行状态
   * @param epIdx 入口序号
   * @param epTotal 入口总数
   * @param epLabel 入口日志标签
   * @param allocationMs 本入口分配预算（毫秒）
   * @returns {boolean} 是否发生超时中止
   */
  private finalizeEntryPointTimeout(
    state: TimedExecutionState,
    epIdx: number,
    epTotal: number,
    epLabel: string,
    allocationMs: number
  ): boolean {
    const timedOut = Boolean(this.globalState?.entryPointTimeout || state.entryPointTimeoutLatch?.timedOut)
    state.entryPointDeadline = undefined
    state.entryPointClock = undefined
    state.entryPointTimeoutLatch = undefined
    if (this.globalState) this.globalState.entryPointTimeout = false
    if (timedOut) {
      this.timeoutAbortCount++
      logger.warn(
        `[entrypoint-timeout] entrypoint ${epIdx}/${epTotal} aborted after budget ` +
          `${formatBudgetMs(allocationMs)}ms: ${epLabel}`
      )
    }
    return timedOut
  }

  /**
   * 入口开始前重置护栏状态：基类负责 delta baseline + label 重置，
   * Python 追加跨调用 visited memo 清理，避免跨入口污染。
   * @param entryPointLabel
   */
  protected override resetMemoryGuardForEntryPoint(entryPointLabel: string): void {
    super.resetMemoryGuardForEntryPoint(entryPointLabel)
    resetCrossCallVisited()
  }

  /**
   * 入口结束处理护栏：基类负责 delta diagnostics + flush + gc + log，
   * Python 追加 tmpSymbolTable 清理释放本入口累积的 clone 副本，避免跨入口累积导致后续入口误杀。
   * @param entryPoint
   * @param findingsBefore
   */
  protected override onEntryPointMemoryGuardFinalize(
    entryPoint: unknown,
    findingsBefore: number
  ): {
    aborted: boolean
    peakHeapMb: number
    deltaHeapMb: number
  } {
    const result = super.onEntryPointMemoryGuardFinalize(entryPoint, findingsBefore)
    if (!result.aborted) return result
    this.memoryGuardAbortCount++
    this.memoryGuardFlushCount++
    // 释放本入口累积的 clone 副本：清 tmpSymbolTable 持有的临时注册项，
    // 否则 7GB+ clone 副本留在 tmpSymbolMap 跨入口累积，后续入口一进来就超阈被立刻 abort
    const tmpBefore = this.tmpSymbolTable ? this.tmpSymbolTable.size : -1
    try {
      if (this.tmpSymbolTable && typeof this.tmpSymbolTable.clear === 'function') {
        this.tmpSymbolTable.clear()
      }
    } catch (_e) {
      /* 清理失败不影响下一入口 */
    }
    const heapAfterGc = process.memoryUsage().heapUsed
    const state = this.memoryGuardState
    logger.warn(
      `[memory-guard] entrypoint aborted: ${state?.entryPointLabel ?? ''} ` +
        `peak=${result.peakHeapMb.toFixed(1)}MB delta=${result.deltaHeapMb.toFixed(1)}MB ` +
        `cumulativeAborts=${this.memoryGuardAbortCount} ` +
        `cumulativeFlushes=${this.memoryGuardFlushCount} findingsBefore=${findingsBefore} ` +
        `tmpBefore=${tmpBefore} heapAfterGcMb=${(heapAfterGc / 1024 / 1024).toFixed(1)}`
    )
    return result
  }

  /**
   *
   * @param options
   */
  constructor(options: any) {
    const checkerManager = new CheckerManager(
      options,
      options.checkerIds,
      options.checkerPackIds,
      options.printers,
      BasicRuleHandler
    )
    super(checkerManager, options)
    this.monotonicClock =
      typeof options?.monotonicClock === 'function'
        ? (options.monotonicClock as MonotonicClock)
        : () => performance.now()
    this.crossCallVisitedEnabled = true
    this.enableNestedSourceLineIsolation = true
    this.enableLibArgToThis = true
    this.fileList = []
    this.pyAstParseManager = {}
    // 用于解析绝对导入，按优先级排序
    this.searchPaths = []
    // import 结果缓存，防止同一 import 被不同文件反复触发组合爆炸
    this._importCache = new Map<string, Value>()
    // tryLoadModule 内部缓存，按 (actualPath, fieldKey) 缓存加载结果
    this._tryLoadModuleCache = new Map<string, { module: any; field: any } | null>()
    // 规范化文件路径集合，替代 fileList.some() 的 O(n) 线性扫描
    this._normalizedFileSet = new Set<string>()
  }

  /**
   * 预处理阶段：扫描模块并解析代码
   *
   * @param dir - 项目目录
   */
  async preProcess(dir: any) {
    ;(this as any).thisIterationTime = 0
    ;(this as any).prevIterationTime = new Date().getTime()

    await this.scanModules(dir)
    this.pyAstParseManager = {}
  }

  /**
   *
   * @param source
   * @param fileName
   */
  preProcess4SingleFile(source: any, fileName: any) {
    ;(this as any).thisIterationTime = 0
    ;(this as any).prevIterationTime = new Date().getTime()
    this.fileList = [fileName]
    this._normalizedFileSet = new Set<string>([path.normalize(fileName)])
    const { options } = this
    this.sourceCodeCache.set(fileName, source.split(/\n/))
    const ast = Parser.parseSingleFile(fileName, options)
    this.pyAstParseManager[fileName] = ast
    this.addASTInfo(ast, source, fileName)
    if (ast) {
      this.processModule(ast, fileName)
    }
  }

  /**
   *
   */
  async symbolInterpret(): Promise<boolean> {
    const { entryPoints } = this as { entryPoints?: unknown[] }
    const state = this.initState(this.topScope) as TimedExecutionState

    if (_.isEmpty(entryPoints)) {
      logger.info('[symbolInterpret]：EntryPoints are not found')
      return true
    }
    const totalEntryPoints = entryPoints?.length ?? 0
    const deadlinePlan = this.createPythonDeadlinePlan()
    const configuredCapMs = this.getConfiguredEntryPointTimeoutMs()
    const hasAnalysised = new Set<string>()
    let epIdx = 0
    for (const entryPoint of entryPoints ?? []) {
      epIdx++
      const metricStartTime = Date.now()
      const findingsBefore = this.countFindings()
      let skipped = false
      let skipReason: string | undefined
      let overloadCount = 0
      let attemptBudgetMs = 0
      // 单入口内存护栏 reset：每入口开始前记录基线 heap，清 exceeded
      const epLabel = describeEntryPointForLog(entryPoint).replace(/^\[|\]$/g, '')
      let memoryAborted = false
      try {
        if (deadlinePlan && !deadlinePlan.canStartAnalysis()) {
          skipped = true
          skipReason = ANALYSIS_DEADLINE_SKIP_REASON
          continue
        }
        this.symbolTable.clear()
        this.resetMemoryGuardForEntryPoint(epLabel)
        const entryPointRecord = entryPoint as Record<string, unknown>
        if (entryPointRecord.type === constValue.ENGIN_START_FUNCALL) {
          const entryPointSymVal = entryPointRecord.entryPointSymVal as
            | { qid?: unknown; ast?: { node?: { parameters?: unknown; loc?: unknown } } }
            | undefined
          const legacyAnalysisKey = `python-function:${entryPointRecord.filePath}.${entryPointRecord.functionName}/${entryPointSymVal?.qid}#${entryPointSymVal?.ast?.node?.parameters}.${entryPointRecord.attribute}`
          if (hasAnalysised.has(legacyAnalysisKey)) {
            skipped = true
            skipReason = 'duplicate-function-entrypoint'
            continue
          }
          hasAnalysised.add(legacyAnalysisKey)
          const entryPointMark = this.markEntryPointForAnalysis(entryPoint, hasAnalysised)
          if (entryPointMark.skipped) {
            skipped = true
            skipReason = entryPointMark.skipReason
            continue
          }
          const attemptBudget = this.allocateEntryPointBudget(
            deadlinePlan,
            Math.max(1, totalEntryPoints - (epIdx - 1)),
            configuredCapMs
          )
          if (attemptBudget === null) {
            skipped = true
            skipReason = ANALYSIS_DEADLINE_SKIP_REASON
            continue
          }
          attemptBudgetMs = attemptBudget?.allocationMs ?? 0
          this.bindEntryPointDeadline(state, attemptBudget)
          entryPointConfig.setCurrentEntryPoint(entryPoint)

          let executedOverloads = 0
          executeViaEntryPointExecutor(
            {
              analyzer: this,
              entryPoint,
              metricStartTime,
              findingsBefore,
              executionState: state,
              overloadCount,
              epIndex: epIdx,
              epTotal: totalEntryPoints,
            },
            {
              language: 'python',
              classify: () => 'function',
              execute: () => {
                this.executeCallEntryPoint(entryPoint, entryPointSymVal?.ast?.node, state)
                executedOverloads++
                const overloadedList = this.getOverloadedEntryPoints(entryPoint)
                for (const overloadFuncDef of overloadedList.length <= 1 ? [] : overloadedList) {
                  if (this.shouldAbortExecutionForTimeout(state)) break
                  const tmpVal = _.clone(entryPoint)
                  tmpVal.entryPointSymVal = lodashCloneWithTag(entryPointSymVal)
                  const clonedDef = _.clone(overloadFuncDef)
                  tmpVal.entryPointSymVal.ast.fdef = clonedDef
                  tmpVal.entryPointSymVal.ast = clonedDef
                  this.executeCallEntryPoint(tmpVal, overloadFuncDef, state)
                  executedOverloads++
                }
              },
            },
            this.checkerManager?.resultManagerProxy,
            { monotonicClock: this.monotonicClock }
          )
          overloadCount += executedOverloads
        } else if (entryPointRecord.type === constValue.ENGIN_START_FILE_BEGIN) {
          const legacyAnalysisKey = `python-file:${entryPointRecord.filePath}.${entryPointRecord.attribute}`
          if (hasAnalysised.has(legacyAnalysisKey)) {
            skipped = true
            skipReason = 'duplicate-file-entrypoint'
            continue
          }
          hasAnalysised.add(legacyAnalysisKey)
          const entryPointMark = this.markEntryPointForAnalysis(entryPoint, hasAnalysised)
          if (entryPointMark.skipped) {
            skipped = true
            skipReason = entryPointMark.skipReason
            continue
          }
          const attemptBudget = this.allocateEntryPointBudget(
            deadlinePlan,
            Math.max(1, totalEntryPoints - (epIdx - 1)),
            configuredCapMs
          )
          if (attemptBudget === null) {
            skipped = true
            skipReason = ANALYSIS_DEADLINE_SKIP_REASON
            continue
          }
          attemptBudgetMs = attemptBudget?.allocationMs ?? 0
          this.bindEntryPointDeadline(state, attemptBudget)
          entryPointConfig.setCurrentEntryPoint(entryPoint)
          const fileFullPath = assembleFullPath(entryPointRecord.filePath, Config.maindir)
          const sourceNameList = getSourceNameList()
          this.refreshCtx(this.topScope.context.modules.members.get(fileFullPath)?.value, sourceNameList)
          this.refreshCtx(this.symbolTable.get(this.topScope.context.files[fileFullPath])?.value, sourceNameList)
          this.refreshCtx(this.topScope.context.packages.members.get(fileFullPath), sourceNameList)

          const filePath = typeof entryPointRecord.filePath === 'string' ? entryPointRecord.filePath : undefined
          const scope = filePath ? this.topScope.context.modules.members.get(filePath) : undefined
          if (!scope) {
            skipped = true
            skipReason = 'missing-file-scope'
            continue
          }
          overloadCount = 1
          try {
            const astNode = (entryPointRecord.entryPointSymVal as { ast?: { node?: CompileUnit } } | undefined)?.ast
              ?.node
            if (!astNode) {
              skipped = true
              skipReason = 'missing-file-ast'
              continue
            }
            executeViaEntryPointExecutor(
              {
                analyzer: this,
                entryPoint,
                metricStartTime,
                findingsBefore,
                executionState: state,
                overloadCount,
                epIndex: epIdx,
                epTotal: totalEntryPoints,
              },
              {
                language: 'python',
                classify: () => 'file',
                execute: () => {
                  this.checkerManager.checkAtSymbolInterpretOfEntryPointBefore(this, null, null, null, null)
                  // module-level 入口把 modClos（entry_fclos）当作最外 head frame push 到 callstack idx0，
                  // 让 callstack-only filter 的 expected=1 预设（idx0=已在里面的 head）成立：
                  // 入口函数自身成为 idx1，第一条 ARG PASS 进 idx1 与 expected=1 对齐，真 enter edge 不再被误判为 noise 丢弃。
                  const headFrame = scope
                  const headState = headFrame
                    ? Object.assign({}, state, {
                        callstack: ((state as any).callstack || []).concat([headFrame]),
                        callsites: ((state as any).callsites || []).concat([{ code: '', nodeHash: undefined, loc: astNode?.loc }]),
                      })
                    : state
                  this.processCompileUnit(scope, astNode, headState)
                  this.checkerManager.checkAtSymbolInterpretOfEntryPointAfter(this, null, null, null, null)
                },
              },
              this.checkerManager?.resultManagerProxy,
              { monotonicClock: this.monotonicClock }
            )
          } catch (e) {
            const sourceFile = (
              entryPointRecord.entryPointSymVal as { ast?: { node?: { loc?: { sourcefile?: unknown } } } } | undefined
            )?.ast?.node?.loc?.sourcefile
            handleException(
              e,
              `[${sourceFile} symbolInterpret failed. Exception message saved in error log file`,
              `[${sourceFile} symbolInterpret failed. Exception message saved in error log file`
            )
          }
        } else {
          skipped = true
          skipReason = 'unsupported-entrypoint-type'
        }
      } finally {
        const timedOut = this.finalizeEntryPointTimeout(state, epIdx, totalEntryPoints, epLabel, attemptBudgetMs)
        if (timedOut && !skipped) {
          skipped = true
          skipReason = 'entrypoint-timeout'
        }
        // 单入口内存护栏 finalize：若本入口 exceeded，flush 已分析 finding 并记 diagnostics
        const guardResult = this.onEntryPointMemoryGuardFinalize(entryPoint, findingsBefore)
        if (guardResult.aborted) {
          memoryAborted = true
          if (!skipped) {
            skipped = true
            skipReason = `memory-guard-heap-exceeded:peak=${guardResult.peakHeapMb.toFixed(1)}MB,delta=${guardResult.deltaHeapMb.toFixed(1)}MB`
          }
        }
        this.recordEntryPointLoopMetric(entryPoint, metricStartTime, findingsBefore, skipped, skipReason, overloadCount)
        if (memoryAborted) {
          logger.warn(`[memory-guard] entrypoint ${epIdx}/${totalEntryPoints} skipped due to memory guard: ${epLabel}`)
        }
      }
    }
    return true
  }

  /**
   *
   * @param entryPoint
   */
  private getOverloadedEntryPoints(entryPoint: unknown): unknown[] {
    const entryPointRecord = entryPoint as { entryPointSymVal?: { overloaded?: unknown } }
    const overloaded = entryPointRecord.entryPointSymVal?.overloaded
    return Array.isArray(overloaded) ? overloaded : []
  }

  /**
   *
   * @param entryPoint
   * @param ast
   * @param state
   */
  executeCallEntryPoint(entryPoint: any, ast: any, state: any) {
    const fileFullPath = assembleFullPath(entryPoint.filePath, Config.maindir)
    const sourceNameList = getSourceNameList()
    this.refreshCtx(this.topScope.context.modules.members.get(fileFullPath)?.value, sourceNameList)
    this.refreshCtx(this.symbolTable.get(this.topScope.context.files[fileFullPath])?.value, sourceNameList)
    this.refreshCtx(this.topScope.context.packages.members.get(fileFullPath), sourceNameList)

    this.checkerManager.checkAtSymbolInterpretOfEntryPointBefore(this, null, null, null, null)

    const argValues: any[] = []
    try {
      const prevFindIdInCurScope = state?.findIdInCurScope
      if (state) state.findIdInCurScope = true
      try {
        for (const key in ast?.parameters) {
          argValues.push(this.processInstruction(entryPoint.entryPointSymVal, ast?.parameters[key]?.id, state))
        }
      } finally {
        if (state) {
          if (prevFindIdInCurScope === undefined) delete state.findIdInCurScope
          else state.findIdInCurScope = prevFindIdInCurScope
        }
      }
    } catch (e) {
      handleException(
        e,
        'Error occurred in PythonAnalyzer.symbolInterpret: process argValue err',
        'Error occurred in PythonAnalyzer.symbolInterpret: process argValue err'
      )
    }
    if (
      entryPoint?.entryPointSymVal?.parent?.vtype === 'class' &&
      entryPoint?.entryPointSymVal?.parent?.members?.get('_CTOR_')
    ) {
      this.executeCall(
        entryPoint.entryPointSymVal?.parent?.members?.get('_CTOR_')?.ast?.node,
        entryPoint.entryPointSymVal?.parent?.members?.get('_CTOR_'),
        state,
        entryPoint.entryPointSymVal?.parent?.members?.get('_CTOR_')?.ast?.node?.parent,
        INTERNAL_CALL
      )
    }
    try {
      // 入口点方法若被自定义装饰器包裹（如 Tornado handler 的 @error_catch），
      // executeCallWithDecorators 会执行 wrapper 函数体而非原始方法体，
      // 导致 wrapper 内闭包调用 method(self, *args, **kwargs) 无法解析到原始函数，
      // self.request.body 的 triggerAtMemberAccess 从未触发 → 0 Sources。
      // 解决：skipDecorators 标记的入口点执行前剥离装饰器，直接执行原始方法体。
      let entryFclos = entryPoint.entryPointSymVal
      if (entryPoint.skipDecorators && entryFclos?.decorators?.length > 0) {
        entryFclos = lodashCloneWithTag(entryFclos)
        entryFclos.decorators = []
      }
      this.executeCall(ast, entryFclos, state, entryFclos?.parent, {
        callArgs: this.buildCallArgs(ast, argValues, entryFclos),
      })
    } catch (e) {
      handleException(
        e,
        `[${entryPoint.entryPointSymVal?.ast?.node?.id?.name} symbolInterpret failed. Exception message saved in error log file`,
        `[${entryPoint.entryPointSymVal?.ast?.node?.id?.name} symbolInterpret failed. Exception message saved in error log file`
      )
    }
    this.checkerManager.checkAtSymbolInterpretOfEntryPointAfter(this, null, null, null, null)
  }

  /**
   * Python 的 **kwargs spread 在函数调用参数中需要保留 dict 的 key→value 结构，
   * 基类 processSpreadElement 会将 dict 展平为独立值的 Set 丢失键名，
   * 导致 resolveKwSpreadEntries 无法还原 keyword 参数绑定。
   * 仅对函数调用参数直接求值内部引用，返回完整的 ObjectValue；
   * dict literal 中的 {**params} 仍走基类展平逻辑。
   * @param scope
   * @param node
   * @param state
   */
  override processSpreadElement(scope: Scope, node: SpreadElement, state: State): any {
    if ((node as any).parent?.type === 'CallExpression') {
      return this.processInstruction(scope, node.argument, state)
    }
    return super.processSpreadElement(scope, node, state)
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processBinaryExpression(scope: Scope, node: BinaryExpression, state: State): BinaryExprValue {
    const new_left = this.processInstruction(scope, node.left, state)
    const new_right = this.processInstruction(scope, node.right, state)

    if (node.operator === 'push') {
      this.processOperator(new_left.parent ? new_left.parent : new_left, node.left, new_right, node.operator, state)
    }

    const has_tag = (new_left && new_left.taint?.isTaintedRec) || (new_right && new_right.taint?.isTaintedRec)

    // checkerManager 需要 newNode 兼容对象
    const newNode: any = { ...node, ast: node, left: new_left, right: new_right, isTainted: has_tag || null }
    if (node.operator === 'instanceof') {
      newNode._meta = { ...node._meta, type: node.right }
    }
    if (this.checkerManager && this.checkerManager.checkAtBinaryOperation)
      this.checkerManager.checkAtBinaryOperation(this, scope, node, state, { newNode })

    const result = new BinaryExprValue(scope.qid, node.operator, new_left, new_right, node, node.loc)
    if (has_tag) {
      result.taint?.mergeFrom([new_left, new_right])
    }
    return result
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processCallExpression(scope: Scope, node: CallExpression, state: State): any {
    if (this.checkerManager && this.checkerManager.checkAtFuncCallSyntax)
      this.checkerManager.checkAtFuncCallSyntax(this, scope, node, state, {
        pcond: state.pcond,
        einfo: state.einfo,
      })

    const fclos = this.processInstruction(scope, node.callee, state)
    if (!fclos) return new UndefinedValue()

    const argvalues: Value[] = []
    // 参数按原始顺序处理，由 buildPythonCallArgs 标记 kind，bindCallArgs 负责绑定
    const collectedArgs = node.arguments

    for (const arg of collectedArgs) {
      const argv = this.processInstruction(scope, arg, state)
      if (logger.isTraceEnabled()) logger.trace(`arg: ${this.formatScope(argv)}`)
      if (Array.isArray(argv)) argvalues.push(...argv)
      else argvalues.push(argv)
    }

    // 构建结构化 callInfo，携带 keyword/spread/kwspread 信息
    const callInfo: CallInfo = {
      callArgs: this.buildPythonCallArgs(collectedArgs, argvalues, fclos, node),
      callsiteNode: node,
    }
    callInfo.callArgs!.node = node

    if (argvalues && this.checkerManager) {
      this.checkerManager.checkAtFunctionCallBefore(this, scope, node, state, {
        callInfo,
        fclos,
        pcond: state.pcond,
        entry_fclos: this.entry_fclos,
        einfo: state.einfo,
        state,
        analyzer: this,
        ainfo: this.ainfo,
      })
    }

    return (
      this.processPythonCallExpressionDirect(scope, node, state, fclos, argvalues, callInfo) ?? new UndefinedValue()
    )
  }

  /**
   *
   * @param node
   * @param fclos
   * @param state
   * @param scope
   * @param callInfo
   */
  executeCallbackModelCall(
    node: CallExpression,
    fclos: Value,
    state: State,
    scope: Scope,
    callInfo: CallInfo
  ): boolean {
    const callbackState = { ...state, throwstack: undefined, throwstackScopeAndState: [] } as State
    try {
      this.executeCall(node, fclos, callbackState, scope, callInfo)
    } catch {
      return false
    }
    return callbackState.throwstackScopeAndState?.length === 0 && callbackState.throwstack === undefined
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   * @param fclos
   * @param argvalues
   * @param callInfo
   */
  private processPythonCallExpressionDirect(
    scope: Scope,
    node: CallExpression,
    state: State,
    fclos: Value,
    argvalues: Value[],
    callInfo: CallInfo
  ): Value | undefined {
    const collectedArgs = node.arguments

    // union callee 含 class 成员：拆出 class 走 propagateNewObject，其余交给 executeCall
    if (fclos.vtype === 'union' && Array.isArray(fclos.value)) {
      const classMembers = fclos.value.filter(
        (m: Value | undefined) => m && typeof m === 'object' && m.vtype === 'class'
      )
      if (classMembers.length > 0) {
        const results: Value[] = []
        for (const member of classMembers) {
          const signatureAst = member.members?.get('_CTOR_')?.fdef || member.fdef || member.ast
          if (signatureAst?.type === 'FunctionDefinition') {
            callInfo.boundCall = this.bindCallArgs(node, member, signatureAst, callInfo)
          }
          const r = this.executeWithSummary(
            scope,
            fclos,
            callInfo,
            state,
            () => this.propagateNewObject(scope, node, state, member, argvalues, callInfo),
            { getReplayValue: () => undefined }
          )
          if (r) {
            results.push(r)
          }
        }
        // 非 class 成员通过 executeCall 的 union 处理（已内置 checkAtFunctionCallAfter）
        const nonClassMembers = fclos.value.filter(
          (m: Value | undefined) => !m || typeof m !== 'object' || m.vtype !== 'class'
        )
        if (nonClassMembers.length > 0) {
          for (const member of nonClassMembers) {
            if (!member || typeof member !== 'object') continue
            const r = this.executeWithSummary(
              scope,
              fclos,
              callInfo,
              state,
              () => this.executeCall(node, member, state, scope, callInfo),
              { getReplayValue: () => undefined }
            )
            if (r) {
              results.push(r)
              if (this.checkerManager?.checkAtFunctionCallAfter) {
                this.checkerManager.checkAtFunctionCallAfter(this, scope, node, state, {
                  callInfo,
                  fclos: member,
                  ret: r,
                  pcond: state.pcond,
                  einfo: state.einfo,
                  callstack: state.callstack,
                })
              }
            }
          }
        }
        if (results.length === 1) return results[0]
        if (results.length > 1) {
          return new UnionValue(
            results,
            undefined,
            `${scope.qid}.<union@call:${node?.loc?.start?.line}:${node?.loc?.start?.column}>`,
            node
          )
        }
        return new UndefinedValue()
      }
    }

    if (fclos.vtype === 'class') {
      const signatureAst = fclos?.members?.get('_CTOR_')?.fdef || fclos?.fdef || fclos?.ast
      if (signatureAst?.type === 'FunctionDefinition') {
        callInfo.boundCall = this.bindCallArgs(node, fclos, signatureAst, callInfo)
      }
      return this.executeWithSummary(
        scope,
        fclos,
        callInfo,
        state,
        () => this.propagateNewObject(scope, node, state, fclos, argvalues, callInfo),
        { getReplayValue: () => undefined }
      )
    }
    // list.append(x)：将元素添加到列表，并传播污点
    if (
      node.callee.type === 'MemberAccess' &&
      node.callee.property.type === 'Identifier' &&
      node.callee.property.name === 'append' &&
      (fclos as any)?.object
    ) {
      const listObj = (fclos as any).object
      const appendedVal = argvalues[0]
      if (appendedVal) {
        // 将元素存入列表的下一个索引位置
        const nextIdx =
          listObj.length ??
          Object.keys(listObj.getRawValue?.() ?? {}).filter((k: string) => !k.startsWith('__yasa')).length
        if (listObj.value && typeof listObj.value === 'object') {
          listObj.value[nextIdx] = appendedVal
        }
        if (typeof listObj.length === 'number') {
          listObj.length++
        }
        // 传播污点：如果追加的元素有污点，列表也应该有污点
        if (appendedVal._taint?.isTaintedRec) {
          listObj.taint.propagateFrom(appendedVal)
        }
      }
      return undefined
    }
    const res = this.executeWithSummary(
      scope,
      fclos,
      callInfo,
      state,
      () => this.executeCall(node, fclos, state, scope, callInfo),
      { getReplayValue: () => undefined }
    )

    const callbackModelHandled = dispatchPythonCallbackApiModel({
      analyzer: this,
      scope,
      node,
      state,
      fclos,
      res,
      argvalues,
      callInfo,
      collectedArgs,
    })

    // 通用 first-arg-is-callee callgraph 解析（asyncio.to_thread / run_in_executor / functools.partial）
    // 在 executeFunctionInArguments 之前尝试，如果匹配则用正确参数调用 first-arg，跳过 executeFunctionInArguments 的空参数调用
    let firstArgCalleeHandled = false
    if (fclos.vtype !== 'fclos' && Config.invokeCallbackOnUnknownFunction && !callbackModelHandled) {
      firstArgCalleeHandled = tryExecuteFirstArgCallee(this, scope, node, state, fclos, argvalues, callInfo)
      if (!firstArgCalleeHandled) {
        this.executeFunctionInArguments(scope, fclos, node, argvalues, state)
      }
    }

    if (res && this.checkerManager?.checkAtFunctionCallAfter) {
      this.checkerManager.checkAtFunctionCallAfter(this, scope, node, state, {
        callInfo,
        fclos,
        ret: res,
        pcond: state.pcond,
        einfo: state.einfo,
        callstack: state.callstack,
      })
    }

    // MemberAccess 调用：receiver 有污点但返回值无污点时，传播 receiver taint 到返回值
    // 解决 executeSingleCall 不传播 receiver taint 的问题（如 dict.get() 返回值丢失污点）
    if (res && node.callee?.type === 'MemberAccess' && !res?.taint?.isTaintedRec) {
      const receiver = fclos?._this
      if (receiver?.taint?.isTaintedRec) {
        res.taint.mergeFrom([receiver])
        addElementToBuffer(res, receiver)
      }
    }

    handlePythonFrameworkCall({
      analyzer: this,
      scope,
      node,
      state,
      fclos,
      res,
      argvalues,
      callInfo,
      collectedArgs,
    })

    return res
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   * @param fclos
   * @param argvalues
   * @param callInfo
   */
  propagateNewObject(
    scope: Scope,
    node: CallExpression,
    state: State,
    fclos: Value,
    argvalues: Value[],
    callInfo: CallInfo
  ): Value {
    if (fclos.ast?.cdef) {
      const res = this.buildNewObject(fclos.ast.cdef, fclos, state, node, scope, callInfo)
      this.injectTornadoApplication(res, fclos)
      if (res && this.checkerManager?.checkAtFunctionCallAfter) {
        this.checkerManager.checkAtFunctionCallAfter(this, scope, node, state, {
          callInfo,
          fclos,
          ret: res,
          pcond: state.pcond,
          einfo: state.einfo,
          callstack: state.callstack,
        })
      }
      return res
    }
    const res = this.processLibArgToRet(node, fclos, argvalues, scope, state, callInfo)
    if (res && this.checkerManager?.checkAtFunctionCallAfter) {
      this.checkerManager.checkAtFunctionCallAfter(this, scope, node, state, {
        callInfo,
        fclos,
        ret: res,
        pcond: state.pcond,
        einfo: state.einfo,
        callstack: state.callstack,
      })
    }
    return res
  }

  private injectTornadoApplication(instance: Value, handler: Value): void {
    const application = getUniqueTornadoHandlerApplication(handler)
    if (!application || !instance || typeof instance !== 'object') return
    const setFieldValue = (instance as { setFieldValue?: (name: string, value: Value) => void }).setFieldValue
    if (typeof setFieldValue === 'function') setFieldValue.call(instance, 'application', application as Value)
  }
  /**
   * 构建 Python 结构化 CallArgs，识别 keyword / spread / kwspread 参数类型
   *
   * collectedArgs 经过 collectArgsFromArray 重排后与 argvalues 一一对应，
   * 通过 AST 节点类型判定参数 kind：
   * - VariableDeclaration → keyword（name=value 语法）
   * - DereferenceExpression → spread（*args 语法）
   * - SpreadElement → kwspread（**kwargs 语法）
   * - 其他 → positional
   * @param collectedArgs
   * @param argvalues
   * @param fclos
   * @param node
   */
  buildPythonCallArgs(
    collectedArgs: Array<Instruction | undefined>,
    argvalues: Value[],
    fclos: Value,
    node: CallExpression
  ): CallArgs {
    const args: CallArg[] = []
    const len = Math.min(argvalues.length, collectedArgs.length)

    for (let i = 0; i < len; i++) {
      const astNode = collectedArgs[i]
      let kind: CallArgKind = 'positional'
      let name: string | undefined

      if (UastSpec.isVariableDeclaration(astNode)) {
        kind = 'keyword'
        name = (astNode as VariableDeclaration).id?.name
      } else if (astNode?.type === 'DereferenceExpression') {
        kind = 'spread'
      } else if (astNode?.type === 'SpreadElement') {
        kind = 'kwspread'
      }

      args.push({ index: i, value: argvalues[i], node: astNode, name, kind })
    }

    // argvalues 因 Array.isArray(argv) 展开可能多于 collectedArgs，多出部分为 positional
    for (let i = len; i < argvalues.length; i++) {
      args.push({ index: i, value: argvalues[i], kind: 'positional' })
    }

    const receiver = this.getCallReceiver(fclos, node)
    return { receiver, args }
  }

  /**
   * 处理 Python import 语句
   *
   * @param scope
   * @param node
   * @param state
   */
  processImportDirect(scope: Scope, node: any, state: State): Value {
    const { from, imported } = node
    let sourcefile: string | undefined
    // 向上遍历 AST 查找 sourcefile，用独立变量避免死循环
    let current = imported
    const maxDepth = 50
    let depth = 0
    while (current && depth < maxDepth) {
      sourcefile = current.loc?.sourcefile
      if (sourcefile) break
      current = current.parent
      depth++
    }
    if (!sourcefile) {
      handleException(
        null,
        'Error occurred in PythonAnalyzer.processImportDirect: failed to sourcefile in ast',
        'Error occurred in PythonAnalyzer.processImportDirect: failed to sourcefile in ast'
      )
      return new UndefinedValue()
    }

    const sourceFileAbs = path.resolve(sourcefile.toString())
    const projectRoot = Config.maindir?.replace(/\/$/, '') || path.dirname(sourceFileAbs)

    // 入口级缓存：按 (sourcefile, from, imported) 生成 key，已处理则直接返回
    const importCacheKey = `${sourceFileAbs}|${from?.value || ''}|${imported?.name || imported?.value || ''}`
    const cachedImportResult = this._importCache.get(importCacheKey)
    if (cachedImportResult !== undefined) {
      this.bindImportToScope(scope, node, cachedImportResult)
      return cachedImportResult
    }

    let importPath: string | null = null
    let modulePath: string | null = null
    const fromValue = from?.value
    const importedName = imported?.name && imported.name !== '*' ? imported.name : null
    const onlyDots = fromValue?.startsWith('.') ? /^\.+$/.test(fromValue) : false

    if (!from) {
      // 处理 "import module" 形式的导入
      const importName = imported.value || imported.name
      if (importName) {
        importPath = resolveImportPath(importName, sourceFileAbs, this.fileList, projectRoot)
      }
    } else if (fromValue) {
      // 相对导入，需要区分两种情况：
      // 1. "from .. import moduleName" - 导入整个模块，fromValue 只有点号（如 ".."）
      // 2. "from ..moduleName import fieldName" - 从模块中导入字段，fromValue 包含点号和模块名（如 "..moduleName"）
      if (fromValue.startsWith('.'))
        if (onlyDots) {
          importPath = resolveRelativeImport(fromValue, sourceFileAbs, this.fileList, importedName || undefined)
          // 不设置 modulePath，因为这是导入整个模块，应该返回整个模块对象
        } else {
          importPath = resolveImportPath(fromValue, sourceFileAbs, this.fileList, projectRoot)
          modulePath = importedName
        }
      else {
        // 绝对导入
        importPath = resolveImportPath(fromValue, sourceFileAbs, this.fileList, projectRoot)
        modulePath = importedName
      }
    }

    // 缓存结果并返回的辅助函数
    const cacheAndReturn = (result: Value): Value => {
      this._importCache.set(importCacheKey, result)
      this.bindImportToScope(scope, node, result)
      return result
    }

    // 如果 resolver 找到了路径，加载模块
    if (importPath) {
      const normalizedPath = path.normalize(importPath)
      let candidatePaths: string[] = []

      const buildCandidatePaths = () => {
        if (!fromValue) return []
        if (fromValue.startsWith('.')) {
          if (onlyDots) {
            const resolvedPath = resolveRelativeImport(
              fromValue,
              sourceFileAbs,
              this.fileList,
              importedName || undefined
            )
            return resolvedPath ? [resolvedPath] : []
          }
          return getAllRelativeImportCandidates(
            fromValue,
            sourceFileAbs,
            this.fileList,
            undefined,
            modulePath || undefined
          )
        }
        const root = projectRoot || findProjectRoot(this.fileList, Config.maindir || process.cwd())
        const searchPaths = buildSearchPaths(sourceFileAbs, this.fileList, root)
        return getAllAbsoluteImportCandidates(fromValue, searchPaths, this.fileList, modulePath || undefined)
      }

      // 先收集全部候选路径，但保持 importPath 为首选
      candidatePaths = buildCandidatePaths()
      if (candidatePaths.length > 5) {
        logger.warn(
          `Large candidatePaths (${candidatePaths.length}) for import from=${fromValue}, imported=${importedName}`
        )
      }
      if (!candidatePaths.length) {
        candidatePaths = [importPath]
      } else if (!candidatePaths.some((p) => path.normalize(p) === normalizedPath)) {
        candidatePaths.unshift(importPath)
      } else if (path.normalize(candidatePaths[0]) !== normalizedPath) {
        candidatePaths = [importPath, ...candidatePaths.filter((p) => path.normalize(p) !== normalizedPath)]
      }

      const tryLoadModule = (
        targetPath: string,
        shouldExtractField: boolean = true
      ): { module: any; field: any } | null => {
        const isPackageDir = !targetPath.endsWith('.py')
        let actualPath = targetPath
        const fieldKey = shouldExtractField && modulePath ? modulePath : ''

        if (isPackageDir) {
          const initFile = path.join(targetPath, '__init__.py')
          const normalizedInitFile = path.normalize(initFile)
          if (this._normalizedFileSet.has(normalizedInitFile)) {
            actualPath = initFile
          }
        }

        // tryLoadModule 内部缓存，按 (actualPath, fieldKey) 缓存结果
        const tlmCacheKey = `${actualPath}|${fieldKey}`
        if (this._tryLoadModuleCache.has(tlmCacheKey)) {
          return this._tryLoadModuleCache.get(tlmCacheKey)!
        }

        const getField = (value: any) => (fieldKey ? value.members?.get(fieldKey) : undefined)

        const processingKey = `processing_${actualPath}`
        if ((this as any)[processingKey]) {
          logger.warn(`Circular import detected for: ${actualPath}`)
          return null
        }

        try {
          ;(this as any)[processingKey] = true

          const cachedModule = this.topScope.context.modules.members.get(actualPath)
          if (cachedModule) {
            const field = getField(cachedModule)
            delete (this as any)[processingKey]
            const result = { module: cachedModule, field: field || undefined }
            this._tryLoadModuleCache.set(tlmCacheKey, result)
            return result
          }

          const ast = this.pyAstParseManager[actualPath]
          if (ast) {
            const module = this.processModule(ast, actualPath)
            if (module) {
              const field = getField(module)
              delete (this as any)[processingKey]
              const result = { module, field: field || undefined }
              this._tryLoadModuleCache.set(tlmCacheKey, result)
              return result
            }
          }
          delete (this as any)[processingKey]
        } catch (e) {
          delete (this as any)[processingKey]
          handleException(
            e,
            `Error: PythonAnalyzer.processImportDirect: failed to loading: ${actualPath}`,
            `Error: PythonAnalyzer.processImportDirect: failed to loading: ${actualPath}`
          )
        }
        this._tryLoadModuleCache.set(tlmCacheKey, null)
        return null
      }

      const shouldExtractFieldForPath = (candidatePath: string) => !candidatePath.endsWith('.py') && modulePath !== null

      // 先尝试已找到的路径
      const firstResult = tryLoadModule(normalizedPath)
      if (firstResult?.field) {
        return cacheAndReturn(firstResult.field)
      }

      // 如果第一个路径找到了模块但没有所需字段，尝试其他候选路径
      if (modulePath && firstResult && !firstResult.field) {
        // 第一个是importPath，前面已经尝试过，跳过
        if (candidatePaths && candidatePaths.length > 1) {
          for (let i = 1; i < candidatePaths.length; i++) {
            const candidatePath = candidatePaths[i]
            const normalizedCandidatePath = path.normalize(candidatePath)
            // 避免重复尝试第一个路径
            if (normalizedCandidatePath !== normalizedPath) {
              // 判断候选路径是模块文件还是包目录：
              // 1. 如果是模块文件（.py），应该返回整个模块对象，不应该尝试提取字段
              // 2. 如果是包目录，才需要尝试提取字段
              const isModuleFile = normalizedCandidatePath.endsWith('.py')
              const shouldExtractField = shouldExtractFieldForPath(normalizedCandidatePath)

              const result = tryLoadModule(normalizedCandidatePath, shouldExtractField)

              if (result) {
                if (result.field) {
                  return cacheAndReturn(result.field)
                }
                if (isModuleFile) {
                  return cacheAndReturn(result.module)
                }
              }
            }
          }
        }
      }

      // 如果第一个路径找到了模块，返回它（即使没有所需字段）
      if (firstResult) {
        return cacheAndReturn(firstResult.module)
      }
    }

    // 如果所有候选路径都尝试过了，但都没有找到，尝试作为三方库处理
    const importName = from?.value || imported?.value || imported?.name
    if (importName) {
      return cacheAndReturn(
        this.loadPredefinedModule(scope, imported?.name || importName, from?.value || 'syslib_from')
      )
    }

    return cacheAndReturn(new UndefinedValue())
  }

  private bindImportToScope(scope: Scope, node: { from?: unknown; imported?: unknown; local?: unknown }, result: Value): void {
    const localName = (node.local as { name?: unknown } | undefined)?.name
    if (node.from) {
      if (typeof localName === 'string') scope.setFieldValue(localName, result)
      return
    }
    const importedName = (node.imported as { value?: unknown; name?: unknown } | undefined)?.value ??
      (node.imported as { name?: unknown } | undefined)?.name
    if (typeof importedName !== 'string') return
    const nameParts = importedName.split('.')
    if (!importedName.includes('.') || result.node_module !== true) {
      if (typeof localName === 'string') scope.setFieldValue(localName, result)
      return
    }
    if (typeof localName === 'string' && localName !== nameParts[0]) {
      scope.setFieldValue(localName, result)
      return
    }

    if (result.node_module !== true) return

    const rootName = nameParts[0]
    if (!rootName) return
    let parentModule = new SymbolValue(scope.qid, {
      sid: rootName,
      qid: `${scope.qid}.${rootName}`,
      parent: scope,
      node_module: true,
    })
    scope.setFieldValue(rootName, parentModule)
    for (let index = 1; index < nameParts.length; index++) {
      const segment = nameParts[index]
      const childModule = new SymbolValue(parentModule.qid, {
        sid: segment,
        qid: `${parentModule.qid}.${segment}`,
        parent: parentModule,
        node_module: true,
      })
      if (index === nameParts.length - 1) {
        childModule.value = result.value
        childModule.node_module = result.node_module
      }
      parentModule.setMemberValue(segment, childModule)
      parentModule = childModule
    }
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processMemberAccess(scope: Scope, node: MemberAccess, state: State): SymbolValueType {
    const defscope = this.processInstruction(scope, node.object, state)
    const prop = node.property
    let resolved_prop = prop
    if (node.computed) {
      resolved_prop = this.processInstruction(scope, prop, state)
    } else if (prop.type !== 'Identifier' && prop.type !== 'Literal') {
      resolved_prop = this.processInstruction(scope, prop, state)
    }
    if (prop.type === 'Identifier' && prop.name === '__init__' && prop.parent?.parent?.type === 'CallExpression') {
      resolved_prop.name = '_CTOR_'
    }
    if (!resolved_prop) return defscope
    const res = this.getMemberValue(defscope, resolved_prop, state)
    if (defscope?.node_module === true && res && typeof res === 'object') {
      res.node_module = true
    }
    if (node.object.type !== 'SuperExpression') {
      if (res.vtype !== 'union' || !Array.isArray(res.value)) {
        // 非 union 类型：直接绑定 _this
        res._this = defscope
      } else {
        // union + 数组：在 union 层级设置 _this，同时为每个尚未绑定 _this 的子成员设置
        res._this = defscope
        for (const member of res.value) {
          if (member && typeof member === 'object' && !member._this) {
            member._this = defscope
          }
        }
      }
    } else if (node.object.type === 'SuperExpression' && this.thisFClos) {
      // For super().method() calls, bind this/self to the current instance.
      // In Python semantics, super() only affects method dispatch, not self binding.
      res._this = this.thisFClos
    }
    if (this.checkerManager && (this.checkerManager as any).checkAtMemberAccess) {
      this.checkerManager.checkAtMemberAccess(this, defscope, node, state, { res })
    }
    return res
  }

  /**
   *
   * @param ast
   * @param filename
   */
  processModule(ast: any, filename: any) {
    if (!ast) {
      const sourceFile = filename
      Stat.fileIssues[sourceFile] = 'Parsing Error'
      handleException(
        null,
        `Error occurred in PythonAnalyzer.processModule: ${sourceFile} parse error`,
        `Error occurred in PythonAnalyzer.processModule: ${sourceFile} parse error`
      )
      return
    }
    this.preloadFileToPackage(ast, filename)
    let m = this.topScope.context.modules.members.get(filename)
    if (m && typeof m === 'object') return m
    let relateFileName = 'file'
    if (ast.loc?.sourcefile) {
      const prefix = ast.loc.sourcefile.substring(Config.maindirPrefix.length)
      const lastDotIndex = prefix.lastIndexOf('.')
      relateFileName = lastDotIndex >= 0 ? prefix.substring(0, lastDotIndex) : prefix
    }
    const modClos = new Scoped(this.topScope.qid, { sid: relateFileName, parent: this.topScope, decls: {}, ast })
    modClos.ast.fdef = ast
    this.topScope.context.modules.members.set(filename, modClos)
    this.fileManager[filename] = { uuid: modClos.uuid, astNode: modClos.ast.node }
    m = this.processModuleDirect(ast, filename, modClos)
    ;(m as any).ast = ast
    return m
  }

  /**
   *
   * @param node
   * @param filename
   * @param modClos
   */
  processModuleDirect(node: any, filename: any, modClos: any) {
    if (!node || node.type !== 'CompileUnit') {
      handleException(
        null,
        `node type should be CompileUnit, but ${node.type}`,
        `node type should be CompileUnit, but ${node.type}`
      )
      return undefined
    }

    this.entry_fclos = modClos
    this.thisFClos = modClos

    const state = this.initState(modClos)
    this.processInstruction(modClos, node, state)
    return modClos
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processNewObject(scope: Scope, node: NewExpression, state: State): any {
    const call = node
    let fclos = this.processInstruction(scope, node.callee, state)
    if (!fclos) return undefined
    if (fclos.vtype === 'union') {
      fclos = fclos.value[0]
    }

    let argvalues: any[] = []
    if (call.arguments) {
      let same_args = true
      for (const arg of call.arguments) {
        const argv = this.processInstruction(scope, arg, state)
        if (argv !== arg) same_args = false
        argvalues.push(argv)
      }
      if (same_args) argvalues = call.arguments
    }

    const fdef = fclos.ast?.fdef
    const obj = this.buildNewObject(fdef, fclos, state, node, scope, {
      callArgs: this.buildCallArgs(node, argvalues, fclos),
    })
    this.injectTornadoApplication(obj, fclos)
    if (logger.isTraceEnabled()) logger.trace(`new expression: ${this.formatScope(obj)}`)

    if (obj && this.checkerManager?.checkAtNewExprAfter) {
      this.checkerManager.checkAtNewExprAfter(this, scope, node, state, {
        argvalues,
        fclos,
        ret: obj,
        pcond: state.pcond,
        einfo: state.einfo,
        callstack: state.callstack,
      })
    }

    return obj
  }

  /**
   *
   * @param scope
   * @param node
   * @param argvalues
   * @param operator
   * @param state
   */
  processOperator(scope: any, node: any, argvalues: any, operator: any, state: any) {
    switch (operator) {
      case 'push': {
        this.saveVarInCurrentScope(scope, node, argvalues, state)
        const has_tag = (scope && scope.taint?.isTaintedRec) || (argvalues && argvalues.taint?.isTaintedRec)
        if (has_tag) {
          scope.taint?.mergeFrom([scope, argvalues])
        }
      }
    }
  }

  /**
   * @param scope
   * @param node
   * @param state
   */
  override processReturnStatement(scope: Scope, node: ReturnStatement, state: State): VoidValueType {
    if (node.argument) {
      const return_value = this.processInstruction(scope, node.argument, state)
      if (!node.isYield) {
        if (!(this as any).lastReturnValue) {
          ;(this as any).lastReturnValue = return_value
        } else if ((this as any).lastReturnValue.vtype === 'union' && !(this as any).lastReturnValue.isTuple) {
          ;(this as any).lastReturnValue.appendValue(return_value)
        } else {
          const tmp = new UnionValue(undefined, undefined, `${scope.qid}.<union@py_ret:${node.loc?.start?.line}>`, node)
          tmp.appendValue((this as any).lastReturnValue)
          tmp.appendValue(return_value)
          ;(this as any).lastReturnValue = tmp
        }
        if (!(node.argument.type === 'Identifier' && node.argument.name === 'self')) {
          if (node.loc && (this as any).lastReturnValue)
            (this as any).lastReturnValue = SourceLine.addSrcLineInfo(
              (this as any).lastReturnValue,
              node,
              node.loc.sourcefile,
              'Return Value: ',
              '[return value]'
            )
        }
      }
      return return_value
    }
    return new PrimitiveValue(scope.qid, 'undefined', null, null, 'Literal', node.loc)
  }

  /**
   * Python try-except 覆盖：except handler 通过 getDefScope 向上覆盖 try body 设置的绑定
   *
   * 问题根因：基类为 except handler 创建子 scope，但赋值通过 getDefScope 向上查找到
   * 父 scope 同名变量并覆盖（如 try-import/except-None 模式）。
   *
   * 修复策略：保存 try body 后的值快照，except handler 处理后，对被覆盖的变量创建
   * union（try 值 | except 值），由 processCallExpression 的 union 遍历处理调用。
   * @param scope
   * @param node
   * @param state
   */
  override processTryStatement(scope: Scope, node: TryStatement, state: State): VoidValueType {
    this.processInstruction(scope, node.body, state)

    const { handlers } = node
    if (handlers && handlers.length > 0) {
      // 保存 try body 后的 scope 值快照
      const trySnapshot: Record<string, any> = {}
      if (scope.value) {
        for (const key of Object.keys(scope.value)) {
          trySnapshot[key] = scope.value[key]
        }
      }

      for (const clause of handlers) {
        if (!clause) continue
        const exceptScope = ScopeClass.createSubScope(
          `<block_${node.loc?.start?.line}_${node.loc?.start?.column}_${node.loc?.end?.line}_${node.loc?.end?.column}>`,
          scope
        )
        clause.parameter.forEach((param: any) => this.processInstruction(exceptScope, param, state))
        this.processInstruction(exceptScope, clause.body, state)
      }

      // except handler 可能通过 getDefScope 覆盖了父 scope 的绑定
      // 对被覆盖的变量创建 union（try 值 | except 值），保留两条路径的分析能力
      if (scope.value) {
        for (const key of Object.keys(trySnapshot)) {
          const tryVal = trySnapshot[key]
          const exceptVal = scope.value[key]
          if (tryVal && exceptVal && tryVal !== exceptVal) {
            scope.value[key] = new UnionValue([tryVal, exceptVal], undefined, `${scope.qid}.${key}`, tryVal.ast)
          }
        }
      }
    }

    if (node.finalizer) this.processInstruction(scope, node.finalizer, state)
    return new UndefinedValue()
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processScopedStatement(scope: Scope, node: ScopedStatement, state: State): any {
    if (node.parent?.type === 'TryStatement') {
      node.body
        .filter((n: any) => needCompileFirst(n.type))
        .forEach((s: any) => this.processInstruction(scope, s, state))
      node.body
        .filter((n: any) => !needCompileFirst(n.type))
        .forEach((s: any) => this.processInstruction(scope, s, state))
    } else {
      const { loc } = node
      let scopeName
      if (loc) {
        scopeName = `<block_${loc.start?.line}_${loc.start?.column}_${loc.end?.line}_${loc.end?.column}>`
      } else {
        scopeName = `<block_${Uuid.v4()}>`
      }
      let blockScope = scope
      if (node.parent?.type === 'FunctionDefinition') {
        // 只对函数体内的块语句创建子作用域，python的其他块语句不创建子作用域
        blockScope = ScopeClass.createSubScope(scopeName, scope, 'scope')
      }
      node.body
        .filter((n: any) => needCompileFirst(n.type))
        .forEach((s: any) => this.processInstruction(blockScope, s, state))
      node.body
        .filter((n: any) => !needCompileFirst(n.type))
        .forEach((s: any) => this.processInstruction(blockScope, s, state))
    }

    if (this.checkerManager && this.checkerManager.checkAtEndOfBlock) {
      this.checkerManager.checkAtEndOfBlock(this, scope, node, state, {})
    }
    return undefined
  }

  /**
   *
   * @param scope
   * @param node
   * @param state
   */
  override processVariableDeclaration(scope: Scope, node: VariableDeclaration, state: State): SymbolValueType {
    const initialNode = node.init
    const { id } = node
    if (!id || (id.type === 'Identifier' && id.name === '_')) return new UndefinedValue()
    const idName = id.type === 'Identifier' ? id.name : (id as any).name

    let initVal: any
    if (!initialNode) {
      initVal = this.createVarDeclarationScope(id, scope)
      initVal.uninit = !initialNode
      initVal = SourceLine.addSrcLineInfo(initVal, id, id.loc && id.loc.sourcefile, 'Var Pass: ', idName)
    } else if (
      node?.parent?.type === 'CatchClause' &&
      node?._meta?.isCatchParam &&
      (state?.throwstack?.length ?? 0) > 0
    ) {
      initVal = state?.throwstack && state?.throwstack.shift()
      initVal = SourceLine.addSrcLineInfo(initVal, node, node.loc && node.loc.sourcefile, 'Var Pass: ', idName)
      delete node._meta.isCatchParm
    } else {
      initVal = this.processInstruction(scope, initialNode, state)
      if (!(id.type === 'Identifier' && id.name === 'self' && initialNode.type === 'ThisExpression')) {
        initVal = SourceLine.addSrcLineInfo(initVal, node, node.loc && node.loc.sourcefile, 'Var Pass: ', idName)
      }
    }

    if (this.checkerManager && this.checkerManager.checkAtPreDeclaration)
      this.checkerManager.checkAtPreDeclaration(this, scope, node, state, {
        lnode: id,
        rvalue: null,
        pcond: state.pcond,
        entry_fclos: (this as any).entry_fclos,
        fdef: state.callstack && state.callstack[state.callstack.length - 1],
      })
    if (idName === '*') {
      for (const x in initVal.value) {
        const v = initVal.value[x]
        if (!v) continue
        const v_copy = lodashCloneWithTag(v)
        scope.value[x] = v_copy
        v_copy._this = scope
        v_copy.parent = scope
      }
    } else {
      this.saveVarInCurrentScope(scope, id, initVal, state)
    }

    if (initVal && !Array.isArray(initVal) && !(initVal.name || initVal.sid)) {
      initVal.sid = idName
      delete initVal.id
    }

    if (idName) scope.ast.setDecl(idName, id)

    const typeQualifiedName = AstUtil.typeToQualifiedName(node.varType)
    let declTypeVal
    if (typeQualifiedName) {
      declTypeVal = this.getMemberValue(scope, typeQualifiedName, state)
    }

    return initVal
  }

  /**
   * Python 专属 SINGLE-UNROLL：iter1 后比对 scope 变量状态，有变化才跑 iter2。
   * 避免无条件 unroll-2 在大项目 OOM，同时保留回边累积污点的传播能力。
   * ITER-CONCRETE 分支（具体可枚举迭代体）逐元素行为完全保留。
   * 仅 Python override，避免 Go/Java MemberExpr 链式访问在第二轮 body 重入触发栈爆。
   * @param scope
   * @param node
   * @param state
   */
  override processRangeStatement(scope: Scope, node: any, state: State): any {
    const { key, value, right, body } = node
    scope = ScopeClass.createSubScope(
      `<block_${node.loc?.start?.line}_${node.loc?.start?.column}_${node.loc?.end?.line}_${node.loc?.end?.column}>`,
      scope
    )
    const rightVal = this.processInstruction(scope, right, state)
    if (
      !Array.isArray(rightVal) &&
      ((this as any).inRange ||
        rightVal?.vtype === 'primitive' ||
        Object.keys(rightVal.getRawValue()).filter((k: string) => !k.startsWith('__yasa')).length === 0 ||
        rightVal?.vtype === 'union')
    ) {
      if (value) {
        if (value.type === 'VariableDeclaration') {
          this.saveVarInCurrentScope(scope, value.id, rightVal, state)
        } else if (value.type === 'TupleExpression') {
          for (const ele of value.elements) {
            this.saveVarInCurrentScope(scope, ele.name, rightVal, state)
          }
        } else {
          this.saveVarInScope(scope, value, rightVal, state)
        }
      }
      if (key) {
        this.saveVarInScope(scope, key, rightVal, state)
      }
      const snapBefore = PythonAnalyzer.snapshotScopeStates(scope)
      const findingsBefore = this.countFindings()
      this.processInstruction(scope, body, state)
      const snapAfter = PythonAnalyzer.snapshotScopeStates(scope)
      const findingsAfter = this.countFindings()
      // 增量门控：iter1 已命中 sink → 跳过 iter2 避免重复 hop；iter1 未命中 sink 且状态变化 → 进 iter2 让回边累积污点被 sink 看见
      if (findingsAfter === findingsBefore && PythonAnalyzer.diffSnapshots(snapBefore, snapAfter)) {
        this.processInstruction(scope, body, state)
      }
    } else {
      ;(this as any).inRange = true
      if ((this as any).isNullLiteral(rightVal)) {
        ;(this as any).inRange = false
        return undefined as any
      }
      const itr = (this as any).getValueIterator(rightVal, filterDataFromScope)
      let countLimit = 30
      for (let { value: field, done } = itr.next(); !done; { value: field, done } = itr.next()) {
        if (countLimit-- === 0) break
        if (!field) continue
        let { k, v } = field
        if (key) {
          if (key.type === 'VariableDeclaration') {
            this.saveVarInCurrentScope(scope, key.id, k, state)
          } else {
            if (_.isString(k)) k = new PrimitiveValue(scope.qid, k, k, null, key.type, key.loc, key)
            this.saveVarInCurrentScope(scope, key, k, state)
          }
        }
        if (value) {
          if (value.type === 'VariableDeclaration') {
            this.saveVarInCurrentScope(scope, value.id, v, state)
          } else if (value.type === 'TupleExpression') {
            for (let i = 0; i < value.elements.length; i++) {
              const eleVal = v?.members?.get(String(i)) ?? v
              this.saveVarInCurrentScope(scope, value.elements[i].name, eleVal, state)
            }
          } else {
            this.saveVarInCurrentScope(scope, value, v, state)
          }
        }
        this.processInstruction(scope, body, state)
      }
      ;(this as any).inRange = false
    }
    return new VoidValue()
  }

  /**
   * scope 自身变量的 (vtype, taint tags, isTaintedRec) 轻量快照。
   * 仅看 scope.value 一层（不递归 enclosing scope），覆盖 SINGLE-UNROLL 分支内
   * body 直接修改的局部变量（key/value 形参 + body 内赋值）。
   * 跳过子作用域条目（vtype=scope/class 或 key 以 <block_ 开头），
   * 因为 createSubScope 产生的 Scoped/ClassValue 是结构性产物不属于语义变量状态变化，
   * 误纳入 diff 会导致 iter2 被无条件触发（子作用域在 body 首次执行时必然创建）。
   * @param scope
   */
  static snapshotScopeStates(scope: any): Map<string, { vtype: string; tags: string[]; tr: boolean }> {
    const m = new Map<string, { vtype: string; tags: string[]; tr: boolean }>()
    if (!scope?.value || typeof scope.value !== 'object') return m
    for (const k of Object.keys(scope.value)) {
      const v = (scope.value as any)[k]
      if (!v || typeof v !== 'object') continue
      // 跳过子作用域：createSubScope 产生的 Scoped/ClassValue 不参与变量状态 diff
      if (v.vtype === 'scope' || v.vtype === 'class') continue
      if (k.startsWith('<block_')) continue
      const tags: string[] = typeof v?._taint?.getTags === 'function' ? v._taint.getTags() : []
      const tr = !!v?._taint?.isTaintedRec
      const vtype = typeof v?.vtype === 'string' ? v.vtype : 'unknown'
      m.set(k, { vtype, tags, tr })
    }
    return m
  }

  /**
   * 比对前后两个 scope 状态快照，任意 (新增 / 删除 / vtype 变 / tags 集合变 / isTaintedRec 变)
   * 视为状态变化。tags 比较忽略顺序。
   * @param a
   * @param b
   */
  static diffSnapshots(
    a: Map<string, { vtype: string; tags: string[]; tr: boolean }>,
    b: Map<string, { vtype: string; tags: string[]; tr: boolean }>
  ): boolean {
    if (a.size !== b.size) return true
    for (const [k, sa] of a) {
      const sb = b.get(k)
      if (!sb) return true
      if (sa.vtype !== sb.vtype) return true
      if (sa.tr !== sb.tr) return true
      if (sa.tags.length !== sb.tags.length) return true
      // tags 集合比较（忽略顺序）
      const setB = new Set(sb.tags)
      for (const t of sa.tags) if (!setB.has(t)) return true
    }
    for (const k of b.keys()) if (!a.has(k)) return true
    return false
  }

  /**
   * "left = right", "left *= right", etc.
   * @param scope
   * @param node
   * @param state
   */
  override processAssignmentExpression(scope: Scope, node: AssignmentExpression, state: State): any {
    /*
    { operator,
      left,
      right,
      cloned
    }
    */
    switch (node.operator) {
      case '=': {
        const { left } = node
        const { right } = node
        let tmpVal = this.processInstruction(scope, right, state)
        if (node.cloned && !tmpVal?.runtime?.refCount) {
          tmpVal = lodashCloneWithTag(tmpVal)
          if (typeof tmpVal === 'object') {
            tmpVal.value = lodashCloneWithTag(tmpVal.value)
          }
        }
        const oldVal = this.processInstruction(scope, left, state)
        tmpVal = SourceLine.addSrcLineInfo(
          tmpVal,
          node,
          node.loc && node.loc.sourcefile,
          'Var Pass: ',
          left.type === 'TupleExpression' ? left.elements : (left as any).name || SymAddress.toStringID(left)
        )

        if (left.type === 'TupleExpression') {
          this.handleTupleAssign(scope, left, tmpVal, state)
        } else {
          if (!tmpVal) {
            tmpVal = new PrimitiveValue(scope.qid, 'undefined', null, null, 'Literal', right.loc)
          }
          if (typeof tmpVal !== 'object') {
            tmpVal = new PrimitiveValue(scope.qid, `<literal_${tmpVal}>`, tmpVal, null, 'Literal', right.loc)
          }
          const sid = SymAddress.toStringID(node.left)
          if (typeof tmpVal.sid === 'string' && tmpVal.sid.includes('<object')) {
            tmpVal.sid = sid
          }
          if (this.checkerManager && this.checkerManager.checkAtAssignment) {
            const lscope = this.getDefScope(scope, left)
            this.checkerManager.checkAtAssignment(this, scope, node, state, {
              lscope,
              lvalue: oldVal,
              rvalue: tmpVal,
              pcond: state.pcond,
              binfo: state.binfo,
              entry_fclos: this.entry_fclos,
              einfo: state.einfo,
              state,
              ainfo: this.ainfo,
            })
          }
          if (!(left as any).name && sid) {
            ;(left as any).name = sid
          }
          this.saveVarInScope(scope, left, tmpVal, state, oldVal)
        }
        return tmpVal
      }
      case '&=':
      case '^=':
      case '<<=':
      case '>>=':
      case '+=':
      case '-=':
      case '*=':
      case '/=':
      case '%=': {
        const pyBinLeft = this.processInstruction(scope, node.left, state)
        const pyBinRight = this.processInstruction(scope, node.right, state)
        const val = new BinaryExprValue(
          scope.qid,
          node.operator.substring(0, node.operator.length - 1),
          pyBinLeft,
          pyBinRight,
          node,
          node.loc,
          true
        )
        if (node.cloned) {
          const clonedValue = lodashCloneWithTag(val.right!.value)
          val.right = lodashCloneWithTag(val.right)
          val.right!.value = clonedValue
        }
        const { left } = node
        const oldVal = this.getMemberValueNoCreate(scope, left, state)

        const hasTags = (val.left && val.left.taint?.isTaintedRec) || (val.right && val.right.taint?.isTaintedRec)
        if (hasTags) val.taint?.mergeFrom([val.left, val.right])

        this.saveVarInScope(scope, node.left, val, state)

        if (this.checkerManager && this.checkerManager.checkAtAssignment) {
          const lscope = this.getDefScope(scope, node.left)
          this.checkerManager.checkAtAssignment(this, scope, node, state, {
            lscope,
            lvalue: oldVal,
            rvalue: val,
            pcond: state.pcond,
            binfo: state.binfo,
            entry_fclos: this.entry_fclos,
            einfo: state.einfo,
            state,
            ainfo: this.ainfo,
          })
          // this.recordSideEffect(lscope, node.left, val.left);
        }
        return val
      }
    }
    return new SymbolValue(scope.qid, { sid: '<assignment>', ast: node })
  }

  /**
   *
   * @param scope
   * @param left
   * @param rightVal
   * @param state
   */
  handleTupleAssign(scope: any, left: any, rightVal: any, state: any) {
    if (rightVal.vtype === 'union') {
      if (rightVal.isTuple) {
        // 直接 tuple：按索引 1-to-1 拆分
        const minLen = Math.min(left.elements.length, rightVal.value.length)
        for (let i = 0; i < minLen; i++) {
          this.saveVarInScope(scope, left.elements[i], rightVal.value[i], state)
        }
      } else {
        // union-of-returns：每个元素可能是 tuple 或单值，按位置提取后合并
        const leftCount = left.elements.length
        const perPos: any[][] = Array.from({ length: leftCount }, () => [])
        for (const elem of rightVal.value) {
          if (elem && elem.isTuple && elem.vtype === 'union') {
            // 某个 return 分支的 tuple，按位置提取
            for (let j = 0; j < leftCount; j++) {
              perPos[j].push(j < elem.value.length ? elem.value[j] : elem)
            }
          } else {
            // 非 tuple 值（单值 return），保守分配到所有位置
            for (let j = 0; j < leftCount; j++) {
              perPos[j].push(elem)
            }
          }
        }
        for (let i = 0; i < leftCount; i++) {
          const union = unionAllValues(perPos[i], state)
          this.saveVarInScope(scope, left.elements[i], union, state)
        }
      }
    } else if (Array.isArray(rightVal.value) && rightVal.value.length >= 1) {
      const minLen = Math.min(left.elements.length, rightVal.value.length)
      for (let i = 0; i < minLen; i++) {
        this.saveVarInScope(scope, left.elements[i], rightVal.value[i], state)
      }
    } else if (isSequentialNumericKeysMembers(rightVal)) {
      const minLen = Math.min(left.elements.length, rightVal.members.size)
      for (let i = 0; i < minLen; i++) {
        this.saveVarInScope(scope, left.elements[i], rightVal.members.get(String(i)), state)
      }
    } else {
      for (const i in left.elements) this.saveVarInScope(scope, left.elements[i], rightVal, state)
    }

    /**
     *
     * @param obj
     */
    function isSequentialNumericKeysMembers(obj: any) {
      if (!obj?.members || obj.members.size === 0) return false
      const keys = [...obj.members.keys()]
      const numericKeys = keys.map((k: string) => Number(k))
      if (numericKeys.some(isNaN)) return false
      numericKeys.sort((a: number, b: number) => a - b)
      for (let i = 0; i < numericKeys.length; i++) {
        if (numericKeys[i] !== i) return false
      }
      return true
    }
  }

  /**
   *
   * @param ast
   * @param source
   * @param filename
   */
  addASTInfo(ast: any, source: any, filename: any) {
    const { options } = this
    options.sourcefile = filename
    AstUtil.annotateAST(ast, options ? { sourcefile: filename } : null)
    // sourceCodeCache 已在 parseSingleFile/parseProject 中自动填充，或在调用 addASTInfo 之前已填充
    // 不需要在这里再次赋值
  }

  /**
   *
   * @param scope
   * @param importName
   * @param fname
   */
  loadPredefinedModule(scope: any, importName: any, fname: any) {
    let m = this.topScope.context.modules.members.get(fname)
    if (m && typeof m === 'object') {
      const fields = m.value
      if (_.has(fields, importName)) {
        return fields[importName]
      }
    } else {
      m = new SymbolValue(this.topScope.qid, { sid: fname, qid: fname, parent: this.topScope })
    }
    const objval = new SymbolValue(m.qid, {
      sid: `${importName}`,
      parent: m,
      node_module: true,
    })
    m.setFieldValue(importName, objval)
    this.topScope.context.modules.members.set(fname, m)
    return objval
  }

  /**
   *
   * @param ast
   * @param filename
   */
  preloadFileToPackage(ast: any, filename: any) {
    // 已缓存则跳过，避免 __init__.py 被反复处理
    if (this.topScope.context.modules.members.has(filename)) {
      return this.topScope.context.modules.members.get(filename)
    }

    const fullString = path.dirname(filename)
    const parts = Config.maindir.split('/')
    const appName = parts[parts.length - 1]
    let packageName = appName
    if (fullString) {
      if (fullString !== Config.maindir) {
        const index = fullString?.indexOf(appName)
        if (index === -1) {
          return ''
        }
        packageName = fullString.substring(index).replaceAll('/', '.')
      }
    }
    const packageScope = this.topScope.context.packages.getSubPackage(packageName, true)
    if (path.basename(filename) === '__init__.py') {
      // 先注册到 members 再处理，防止递归 import 重复触发 processModuleDirect
      this.topScope.context.modules.members.set(filename, packageScope)
      // 用 ast（CompileUnit）而非 packageScope.ast.node：getSubPackage 可能返回
      // 被同名函数 scope 污染的 PackageValue，其 ast.node 可能是 FunctionDefinition
      this.fileManager[filename] = { uuid: packageScope.uuid, astNode: ast }
      const m = this.processModuleDirect(ast, filename, packageScope)
      ;(m as any).ast = ast
      return m
    }
  }

  /**
   *
   * @param scope
   * @param cdef
   * @param state
   */
  override preProcessClassDefinition(scope: any, cdef: any, state: any) {
    if (!(cdef && cdef.body)) return new UndefinedValue()

    const fname = cdef.id?.name

    const cscope = ScopeClass.createSubScope(fname, scope, 'class')
    cscope.ast = cdef
    cscope.ast.cdef = cdef
    cscope.modifier = {}
    cscope.inits = new Set()
    this.resolveClassInheritance(cscope, state)

    if (!cscope.fdata) cscope.fdata = {}

    if (cdef) {
      const oldThisFClos = (this as any).thisFClos
      ;(this as any).entry_fclos = (this as any).thisFClos = cscope
      this.processInstruction(cscope, cdef.body, state)
      for (const x in cscope.value) {
        const v = cscope.value[x]
        v._this = cscope
      }
      cscope._this = cscope
      ;(this as any).thisFClos = oldThisFClos
    }

    return cscope
  }

  /**
   *
   * @param obj
   * @param blacklist
   */
  refreshCtx(obj: any, blacklist: any) {
    if (!obj || !blacklist) {
      return
    }
    for (const key in obj) {
      if (!obj[key]) {
        continue
      }
      if (blacklist.includes(obj[key].qid)) {
        obj[key].taint.sanitize()
        obj[key].value = {}
      } else if (obj[key].vtype === 'symbol' && blacklist.includes(obj[key].sid)) {
        obj[key].taint.sanitize()
        obj[key].value = {}
      }
    }
  }

  /**
   *
   * @param fclos
   * @param state
   */
  override resolveClassInheritance(fclos: any, state: any) {
    const fdef = fclos.ast.cdef
    const { supers } = fdef
    if (!supers || supers.length === 0) return

    const scope = fclos.parent

    for (const i in supers) {
      if (supers[i]) {
        _resolveClassInheritance.bind(this)(fclos, supers[i])
      }
    }

    /**
     *
     * @param fclos
     * @param superId
     */
    function _resolveClassInheritance(this: any, fclos: any, superId: any) {
      if (superId?.type === 'Identifier' && fclos?.sid === superId.name) {
        return
      }
      const superClos = this.processInstruction(scope, superId, state)
      if (!superClos) return new UndefinedValue()
      fclos.super = superClos

      const superValue = fclos.value.super || ScopeClass.createSubScope('super', fclos, 'fclos')
      superValue.parent = superClos
      for (const fieldName in superClos.value) {
        if (fieldName === 'super') continue
        const v = superClos.value[fieldName]
        if (v.runtime?.readonly) continue
        const v_copy = lodashCloneWithTag(v)
        if (!v_copy.func) v_copy.func = {}
        v_copy.func.inherited = true
        v_copy._this = fclos
        v_copy._base = superClos
        fclos.value[fieldName] = v_copy

        superValue.value[fieldName] = v_copy
        if (fieldName === '_CTOR_') {
          superValue.ast.node = v_copy.ast.fdef
          superValue.ast.fdef = v_copy.ast.fdef
          if (!superValue.overloaded) {
            superValue.overloaded = new AstRefList(() => superValue.getASTManager())
          }
          superValue.overloaded.push(fdef)
        }
      }

      for (const x of superClos.ast.declKeys) {
        const v = superClos.ast.getDecl(x)
        fclos.ast.setDecl(x, v)
      }
      for (const x in superClos.modifier) {
        const v = superClos.modifier[x]
        fclos.modifier[x] = v
      }
      if (superClos.inits) {
        for (const x of superClos.inits) {
          fclos.inits.add(x)
        }
      }
      if (superClos.fdata) {
        if (!fclos.fdata) fclos.fdata = {}
        for (const x in superClos.fdata) {
          fclos.fdata[x] = superClos.fdata[x]
        }
      }
    }
  }

  /**
   * 扫描并解析 Python 模块
   *
   * 注意：Python Analyzer 使用批量解析方式，流程如下：
   * 1. 先批量解析所有文件为 AST（parseCode）
   * 2. 然后逐个预加载模块信息（preload）
   * 3. 最后逐个处理模块（processModule）
   *
   * @param dir - 项目目录
   */
  async scanModules(dir: any) {
    const { options } = this
    const patterns: string[] = [
      '**/*.(py)',
      '!**/.claude/**',
      '!**/.codex/skills/**/*.py',
      '!**/.codefuse/skills/**/*.py',
      '!**/.venv/**',
      '!**/vendor/**',
      '!**/node_modules/**',
      '!**/site-packages/**',
    ]
    const modules = FileUtil.loadAllFileTextGlobby(patterns, dir)
    this.fileList = globby
      .sync(patterns, {
        cwd: dir,
        caseSensitiveMatch: false,
        dot: true,
      })
      .map((relativePath: string) => path.resolve(dir, relativePath))
    // 构建规范化文件路径集合，用于 O(1) 查找
    this._normalizedFileSet = new Set<string>(this.fileList.map((f: string) => path.normalize(f)))
    if (modules.length === 0) {
      return
    }

    // 预先填充 sourceCodeCache，避免 parseProject 中的 postProcessProjectResult 重复读取
    for (const mod of modules) {
      this.sourceCodeCache.set(mod.file, mod.content.split(/\n/))
    }

    this.performanceTracker.start('preProcess.parseCode')
    this.pyAstParseManager = await Parser.parseProject(dir, options, this.sourceCodeCache)
    for (const mod of modules) {
      if (this.pyAstParseManager[mod.file]) continue
      const ast = Parser.parseSingleFile(mod.file, { ...options, sourcefile: mod.file }, this.sourceCodeCache)
      if (ast) {
        this.pyAstParseManager[mod.file] = ast
      }
    }
    this.performanceTracker.end('preProcess.parseCode')

    this.performanceTracker.start('preProcess.preload')
    for (const mod of modules) {
      const filename = mod.file
      const ast = this.pyAstParseManager[filename]
      if (ast) {
        this.addASTInfo(ast, mod.content, mod.file)
      }
    }
    this.performanceTracker.end('preProcess.preload')

    // 开始 ProcessModule 阶段：处理所有模块（分析 AST）
    this.performanceTracker.start('preProcess.processModule')
    this.callSummarySessions[0].beginForLanguage('Python')
    try {
      for (let i = 0; i < modules.length; i++) {
        const mod = modules[i]
        const filename = mod.file
        const ast = this.pyAstParseManager[filename]
        if (ast) {
          this.processModule(ast, filename)
        }
        // 每个文件处理完后触发 checker 回调，用于逐步解析 pending 的 include()
        if (this.checkerManager && this.checkerManager.checkAtEndOfCompileUnit) {
          this.checkerManager.checkAtEndOfCompileUnit(this, null, null, null, null)
        }
      }
    } finally {
      this.callSummarySessions[0].finish()
      this.performanceTracker.end('preProcess.processModule')
    }
  }

  /**
   * 判断 fclos 是否有 @classmethod 装饰器
   * @param fclos
   */
  hasClassmethodDecorator(fclos: any): boolean {
    const decorators = fclos.fdef?._meta?.decorators || fclos.ast?._meta?.decorators
    if (!Array.isArray(decorators)) return false
    return decorators.some(
      (d: any) =>
        (d.type === 'Identifier' && d.name === 'classmethod') ||
        (d.type === 'MemberAccess' && d.property?.name === 'classmethod')
    )
  }

  /**
   * 从 classmethod 的 fclos 解析出所属的 class 对象
   * @param fclos
   */
  resolveClassForClassmethod(fclos: any): any {
    const thisObj = fclos._this
    if (!thisObj) return null
    if (thisObj.vtype === 'class') return thisObj
    if (thisObj._this?.vtype === 'class') return thisObj._this
    if (thisObj.cdef) return thisObj.cdef
    return thisObj
  }

  /**
   * Python 装饰器路径下 params.forEach(processInstruction) 对 Parameter 类型无 handler，
   * 从不触发 SOURCE mark。此处对每个 param.id 显式触发 checkAtIdentifier，与 baseline
   * 直接 entrypoint 路径语义对齐；非 entrypoint 形参 sourceScope 无匹配 rule 不会误 mark。
   * @param fscope
   * @param params
   * @param state
   * @param node
   */
  protected override onParamsBound(fscope: any, params: any[], state: State, node: any): void {
    for (const param of params || []) {
      const pid = param?.id
      if (!pid?.name) continue
      const paramVal = this._getMemberValueDirect(fscope, pid, state, false, 0, new Set())
      if (!paramVal) continue
      const info = { res: paramVal }
      this.checkerManager?.checkAtIdentifier(this, fscope, pid, state, info)
      if (info.res && info.res !== paramVal) {
        this.saveVarInCurrentScope(fscope, pid, info.res, state)
      }
    }
  }

  /**
   * Python 专属：处理 `from X import *` 引入 outer fclos 后，同模块同名 `def` 覆盖 scope 导致
   * 装饰器 `@<name>` sid 反查命中本地 self-fclos 而非 outer（LEGB shadow）的形态。
   * Python 求值顺序：`from X import *` → 装饰器 `@name` 求值（读 scope[name]=outer） → `def name(): pass`（覆盖）。
   * PFD 静态扫描不按求值顺序，后来居上直接盖掉 outer，装饰器反查错路径。
   * 修复：本地 def 走超类注册逻辑完成后，把 scope[name] 还原为 import 来源，本地 def 改挂 `<localDef_${name}>`，
   * 让 EP 索引（按 ast.node.id.name 收集）仍能找到本体。仅当 existing 是不同源文件的 fclos 时触发。
   * @param node
   * @param scope
   */
  createFuncScope(node: any, scope: any): any {
    const funcName: string | undefined = node?.id?.name
    if (!funcName || typeof funcName !== 'string') {
      return super.createFuncScope(node, scope)
    }
    const existing = scope?.value?.[funcName]
    const existingSrc: string | undefined =
      existing?.vtype === 'fclos' ? existing?.ast?.fdef?.loc?.sourcefile : undefined
    const nodeSrc: string | undefined = node?.loc?.sourcefile
    const isClassOverride = scope?.vtype === 'class'
    const isImportShadow = !isClassOverride && !!(existingSrc && nodeSrc && existingSrc !== nodeSrc)
    if (!isImportShadow) {
      return super.createFuncScope(node, scope)
    }
    const savedImport = existing
    delete scope.value[funcName]
    const localFclos = super.createFuncScope(node, scope)
    scope.value[funcName] = savedImport
    scope.value[`<localDef_${funcName}>`] = localFclos
    return localFclos
  }
}

/**
 *
 * @param type
 */
function needCompileFirst(type: any) {
  return ['FunctionDefinition', 'ClassDefinition'].indexOf(type) !== -1
}

export = PythonAnalyzer

import type { BaseNode, CallExpression, FunctionDefinition, NewExpression } from '../../types/uast'
import type { CallArg, FunctionCallInfo } from '../../engine/analyzer/common/call-args'
import type { EntryPoint } from '../../engine/analyzer/common/entrypoint/entrypoint'
import type { IResultManager } from '../../engine/analyzer/common/result-manager'
import type { FunctionValue } from '../../engine/analyzer/common/value/function'

const Checker = require('../common/checker')
const Config = require('../../config')
const EntryPointClass = require('../../engine/analyzer/common/entrypoint/entrypoint')
const { ENGIN_START_FUNCALL } = require('../../util/constant')

// Use the resolved package identity, including ES default imports. Local methods
// named schedule() or from() and parameters shadowing an import must not match.
function schedulerApi(info: FunctionCallInfo): string | undefined {
  const target = info.fclos
  if (target?.vtype !== 'symbol') return
  const match = /^<global>\.moduleManager\.(node-cron|node-schedule|cron)\.(?:default\.)?(.+)$/.exec(target.qid)
  if (match) return `${match[1]}.${match[2]}`
}

// node-schedule accepts (spec, job, callback?) and (name, spec, job, callback?).
// The optional completion callback is not the task.
function scheduledJob(args: CallArg[]): CallArg | undefined {
  if (args.length < 3) return args[1]
  const first = args[0].value
  if (first?.vtype === 'primitive' && typeof first.value === 'string' && first.value) return args[2]
  if (first?.vtype === 'object') return args[1]
}

function isSourceFunction(value?: FunctionValue): value is FunctionValue & { ast: { node: FunctionDefinition } } {
  return value?.vtype === 'fclos' && value.ast?.node?.type === 'FunctionDefinition'
}

class JsScheduledJobChecker extends Checker {
  private inline = new WeakMap<BaseNode, FunctionValue>()
  private readonly entries = new Map<string, EntryPoint>()
  private collecting = Config.analyzer === 'JavaScriptAnalyzer' && Config.entryPointMode !== 'ONLY_CUSTOM'

  constructor(manager: IResultManager) {
    super(manager, 'js_scheduled_job_entrypoints')
  }

  triggerAtFunctionDefinition(
    _analyzer: unknown,
    _scope: unknown,
    node: FunctionDefinition,
    _state: unknown,
    info: { fclos: FunctionValue }
  ): void {
    // For an unmodelled call YASA may evaluate an inline callback while building
    // the arguments. Retain its closure, not the value returned by that call.
    if (this.collecting && node.parent?.type === 'CallExpression') this.inline.set(node, info.fclos)
  }

  triggerAtFunctionCallBefore(
    _analyzer: unknown,
    _scope: unknown,
    node: CallExpression,
    _state: unknown,
    info: FunctionCallInfo
  ): void {
    if (!this.collecting || node?.type !== 'CallExpression') return
    const api = schedulerApi(info)
    const args = info.callInfo?.callArgs?.args
    if (!api || !args?.length || args.some((arg) => arg.kind === 'spread')) return
    switch (api) {
      case 'node-cron.schedule':
      case 'node-cron.createTask':
        this.addArgument(api, args[1])
        break
      case 'node-schedule.scheduleJob':
        this.addArgument(api, scheduledJob(args))
        break
      case 'cron.CronJob.from': {
        const options = args[0].value?.members
        if (options?.has('cronTime')) this.addHandler(api, options.get('onTick'))
        break
      }
    }
  }

  triggerAtNewExprAfter(
    _analyzer: unknown,
    _scope: unknown,
    _node: NewExpression,
    _state: unknown,
    info: FunctionCallInfo
  ): void {
    if (!this.collecting || schedulerApi(info) !== 'cron.CronJob') return
    const args = info.callInfo?.callArgs?.args
    if (args?.[0]?.kind === 'positional') this.addArgument('cron.CronJob', args[1])
  }

  private addArgument(api: string, arg?: CallArg): void {
    if (!arg || arg.kind !== 'positional') return
    this.addHandler(api, (arg.node && this.inline.get(arg.node)) ?? arg.value)
  }

  private addHandler(api: string, handler?: FunctionValue): void {
    if (!isSourceFunction(handler) || !handler.ast.node.loc?.sourcefile) return
    const { sourcefile, start, end } = handler.ast.node.loc
    const key = `${api}:${sourcefile}:${start.line}:${start.column}`
    if (this.entries.has(key)) return

    const entry: EntryPoint = new EntryPointClass(ENGIN_START_FUNCALL)
    entry.entryPointSymVal = handler
    entry.scopeVal = handler.parent
    entry.filePath = sourcefile
    entry.functionName = handler.sid
    entry.funcLocStart = start.line
    entry.funcLocEnd = end.line
    entry.attribute = api
    this.entries.set(key, entry)
  }

  triggerAtStartOfAnalyze(analyzer: { entryPoints: EntryPoint[] }): void {
    // Only collect registrations from module initialization. Do not grow the
    // entry point list while the engine is interpreting the handlers.
    this.collecting = false
    this.inline = new WeakMap()
    for (const entry of this.entries.values()) analyzer.entryPoints.push(entry)
    this.entries.clear()
  }
}

module.exports = JsScheduledJobChecker

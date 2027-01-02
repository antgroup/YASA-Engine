import { VISITOR_KEYS } from '@ant-yasa/uast-spec'
import reachingDefinitions from './reaching-definitions'
import buildICFG from './icfg'
import explore from './kotlin-flow'

const Analyzer = require('../common/analyzer')
const Parser = require('../../parser/parser')
const CheckerManager = require('../common/checker-manager')
const Rules = require('../../../checker/common/rules-basic-handler')

/** Index declarations before linking direct calls across compilation units. */
class KotlinAnalyzer extends Analyzer {
  flow: ReturnType<typeof explore> | undefined

  icfg?: ReturnType<typeof buildICFG>

  decisions = new Map<string, boolean>()

  pruned = 0

  private syntax = new Map<string, any[]>()

  units: any[] = []

  symbols = new Map<string, any>()

  classes = new Map<string, any>()

  roots = new Set<string>()

  abstractSymbols = new Set<string>()

  edges: Array<{
    caller: string
    target: string
    line: number
    file: string
    conditions: string[]
    dispatch: string
    declaredTarget: string
  }> = []

  /** Initialize the standard checker lifecycle.
   * @param options CLI options
   */
  constructor(options: any) {
    super(new CheckerManager(options, options.checkerIds, options.checkerPackIds, options.printers, Rules), options)
  }

  /** Resolve a source root in one compiler session.
   * @param dir Kotlin source directory
   */
  async preProcess(dir: string) {
    this.units = Object.values(await Parser.parseProject(dir, { language: 'kotlin' }, this.sourceCodeCache))
  }

  /** Use the standard single-file parser.
   * @param _source Source supplied by the driver
   * @param file Source path
   */
  preProcess4SingleFile(_source: string, file: string) {
    this.units = [Parser.parseSingleFile(file, { language: 'kotlin' }, this.sourceCodeCache)]
  }

  /** Collect declarations before linking.
   * @param fn Callable node
   * @param topLevel Whether declared at file scope
   */
  private indexCallable(fn: any, topLevel: boolean) {
    const key = fn._meta.kotlinSymbol
    if (!key || this.symbols.has(key)) throw Error(`Invalid or duplicate Kotlin declaration: ${key}`)
    this.symbols.set(key, fn)
    if (fn._meta.kotlinCFG) reachingDefinitions(fn._meta.kotlinCFG)
    if (fn._meta.kotlinAbstract) this.abstractSymbols.add(key)
    if (fn._meta.jvmEntry) this.roots.add(key)
    if (topLevel && !fn._meta.kotlinReceiver && /(^|\.)main\(\)$/.test(key)) this.roots.add(key)
  }

  /** Traverse calls in evaluation order.
   * @param caller Enclosing function
   * @param node Expression
   * @param conditions Evaluation guards
   */
  private visit(caller: string, node: any, conditions: string[] = []): void {
    if (!node) return
    if (node._meta?.kotlinGuard) this.visit(caller, node._meta.kotlinGuard, conditions)
    if (node.type === 'BinaryExpression' && node.operator === '??') {
      this.visit(caller, node.left, conditions)
      this.visit(caller, node.right, [...conditions, 'left-is-null'])
      return
    }
    if (node.type === 'MemberAccess') {
      this.visit(caller, node.object, conditions)
      return
    }
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') {
      for (const key of VISITOR_KEYS[node.type] ?? []) {
        const child = node[key]
        if (Array.isArray(child)) child.forEach((c) => this.visit(caller, c, conditions))
        else if (child?.type) this.visit(caller, child, conditions)
      }
      return
    }
    if (!this.syntax.has(caller)) this.syntax.set(caller, [])
    this.syntax.get(caller)!.push({ node, conditions })
    this.visit(caller, node.callee, conditions)
    const guards = node._meta.kotlinSafe ? [...conditions, 'receiver-non-null'] : conditions
    node.arguments.forEach((arg: any) => this.visit(caller, arg, guards))
    this.link(caller, node, guards)
  }

  /** Link possible targets.
   * @param caller Enclosing function
   * @param node Call site
   * @param guards Conditions at the call
   */
  private link(caller: string, node: any, guards: string[]) {
    const declaredTarget = node._meta.kotlinTarget
    if (!declaredTarget) throw Error('Missing Kotlin call binding')
    const candidates = node._meta.kotlinCandidates
    const unresolved = candidates?.length === 0
    const dispatch = unresolved ? 'unresolved' : (node._meta.kotlinDispatch ?? 'direct')
    for (const target of unresolved || !candidates ? [declaredTarget] : candidates) {
      this.edges.push({
        caller,
        target,
        declaredTarget,
        dispatch,
        line: node.loc.start.line,
        file: node.loc.sourcefile,
        conditions: guards,
      })
    }
  }

  /** Register a top-level declaration and its member functions.
   * @param item Function or class
   */
  private indexItem(item: any) {
    if (item.type === 'FunctionDefinition') this.indexCallable(item, true)
    else {
      this.classes.set(item._meta.kotlinClass, item)
      for (const fn of item.body) if (fn.type === 'FunctionDefinition') this.indexCallable(fn, false)
    }
  }

  /** Expose Kotlin roots before the common entrypoint dump and scan summary. */
  startAnalyze() {
    super.startAnalyze()
    for (const unit of this.units) {
      for (const item of unit.body) {
        this.indexItem(item)
      }
    }
    this.entryPoints = [...this.roots].map((functionName) => {
      const node = this.symbols.get(functionName)
      return { functionName, filePath: node.loc.sourcefile, type: 'main', entryPointSymVal: { ast: { node } } }
    })
  }

  /** Publish attributed definitions to the standard checker checkpoints.
   */
  private notifyDefinitions() {
    for (const unit of this.units) {
      const info = { icfg: this.icfg, unit }
      this.checkerManager.checkAtCompileUnit(this, null, unit, null, info)
      for (const item of unit.body) {
        const members = item.type === 'FunctionDefinition' ? [item] : item.body
        for (const fn of members)
          if (fn.type === 'FunctionDefinition') {
            const symbol = fn._meta.kotlinSymbol
            this.checkerManager.checkAtFunctionDefinition(this, unit, fn, null, {
              ...info,
              symbol,
              procedure: this.icfg?.procedures[symbol],
            })
            for (const { node, conditions } of this.syntax.get(symbol) ?? [])
              this.checkerManager.checkAtFuncCallSyntax(this, fn, node, null, {
                ...info,
                caller: symbol,
                conditions,
                target: node._meta.kotlinTarget,
              })
          }
      }
      this.checkerManager.checkAtEndOfCompileUnit(this, null, unit, null, info)
    }
  }

  /** Link callable bodies and parameter default expressions.
   * @returns {Promise<boolean>} Successful graph construction
   */
  async symbolInterpret() {
    this.roots = new Set(this.entryPoints.map((ep: any) => ep.functionName))
    for (const [caller, fn] of this.symbols) {
      const init = `${caller.split('(')[0].split('.').slice(0, -1).join('.')}.<clinit>()`
      if (init !== caller && this.symbols.has(init))
        this.edges.push({
          caller,
          target: init,
          declaredTarget: init,
          dispatch: 'initialize',
          file: fn.loc.sourcefile,
          line: fn.loc.start.line,
          conditions: ['first-active-use'],
        })
      for (const param of fn.parameters) if (param.init) this.visit(caller, param.init, ['argument-omitted'])
      for (const stmt of fn.body.body) this.visit(caller, stmt)
    }
    if (this.units[0]?._meta.kotlinFrontend !== 'k2-jvm') {
      this.icfg = buildICFG(this.symbols, this.roots, this.classes)
      this.decisions.clear()
      this.pruned = 0
      for (const n of this.icfg.nodes) {
        const choice = n.normalState?.branch
        if (choice && choice.yes !== choice.no)
          this.decisions.set([n.owner, n.at.line, n.at.column].join(':'), choice.yes)
      }
      this.notifyDefinitions()
      this.syntax.clear()
      this.flow = explore(this)
    }
    return true
  }
}
export = KotlinAnalyzer

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const completeEntryPoint = require('../common-kit/entry-points-util')
const { markTaintSource } = require('../common-kit/source-util')

const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')
const path = require('path')
const { resolveImportPath } = require('../../../engine/analyzer/python/common/python-import-resolver')

interface ASTObject {
  body?: any[]

  [key: string]: any
}

/** 待延迟处理的 include() 调用信息 */
interface PendingInclude {
  includeCall: ASTObject
  analyzer: ASTObject
  state: ASTObject
}

/** 待延迟处理的视图函数（processInstruction 返回 symbol 而非 fclos） */
interface PendingView {
  analyzer: any
  scope: any
  state: any
  viewFunction: ASTObject
  targetSrcName: string[]
}

/** 待延迟处理的 CBV as_view() 调用（类符号尚未解析出 HTTP 动词方法绑定） */
interface PendingClassView {
  analyzer: any
  scope: any
  state: any
  viewFunction: ASTObject
  targetSrcName: string[]
}

/** ValueRefMap 的接口子集，用于 modules.members */
interface ModuleMembers {
  get(key: string): ASTObject | null
  keys(): IterableIterator<string>
  entries(): [string, ASTObject][]
  size: number
}

/**
 * Django entrypoint采集以及框架source添加
 */
class DjangoTaintChecker extends PythonTaintAbstractChecker {
  /** 已注册为 Django urls.py 的规范化文件路径集合（实例级，避免跨分析污染） */
  private registerFile: Set<string> = new Set<string>()

  /** 延迟处理的 include() 调用列表，随文件逐个加载逐步清空 */
  private pendingIncludes: PendingInclude[] = []

  /** 延迟处理的视图函数列表，等待模块加载后重新解析 */
  private pendingViews: PendingView[] = []

  /** 延迟处理的 CBV as_view() 列表，等待类符号方法绑定解析后重新枚举 */
  private pendingClassViews: PendingClassView[] = []

  /** 循环引用防护：已访问的 include 文件路径集合 */
  private visitedFiles: Set<string> = new Set<string>()

  /** 已识别的 Django CBV 生效方法 4 坐标 span 集合，用于在 triggerAtMemberAccess 内精确限定 self.kwargs/self.args 污染范围 */
  private cbvMethodSpans: Set<string> = new Set<string>()

  /** 已注册的 Django CBV 入口方法 4 坐标 span 集合，用于校验当前调用栈属于 CBV 执行上下文 */
  private cbvEntryPointSpans: Set<string> = new Set<string>()

  /** 已注册的入口去重键集合，避免声明收集与 include 重收集重复 push */
  private registeredEntryPointKeys: Set<string> = new Set<string>()

  /** 本轮通过 Django 路由收集追加到 sourceScope.value 的条目集合，便于同实例跨轮次精准清理 */
  private djangoSourceEntries: Set<any> = new Set<any>()

  /** 已追加的 Django 参数源去重键集合，防止重复注册产生重复 sourceScope 条目 */
  private djangoSourceKeys: Set<string> = new Set<string>()

  /** 最近一次预处理关联的 analyzer 实例 */
  private lastAnalyzer: any = null

  /** 标记本轮 startAnalyze 已执行，下一轮预处理前需清理跨轮残留状态 */
  private analysisFinished: boolean = false

  /** Django CBV 中承载 URL 路径参数的实例属性名 */
  private static readonly CBV_URL_KWARG_ATTRS: Set<string> = new Set<string>(['kwargs', 'args'])

  /** AST parent 向上遍历深度上限，防止异常循环导致栈或死循环 */
  private static readonly MAX_PARENT_DEPTH: number = 256

  /** extractElementsFromNode 递归深度上限，防止循环 BinaryExpression */
  private static readonly MAX_EXTRACT_DEPTH: number = 64

  /** Django CBV 内除 HTTP 动词外消费 URL kwargs 的常见 hook 方法 */
  private static readonly CBV_HOOK_METHODS: Set<string> = new Set<string>([
    'get_context_data',
    'form_valid',
    'form_invalid',
    'dispatch',
  ])

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_django_input')
  }

  /**
   * Reset preProcess-stage routing state at the start of analyze and mark the run ready for reset on next preProcess.
   * CBV spans and Django source entries stay intact until the next preProcess starts because startAnalyze runs before symbolInterpret.
   */
  triggerAtStartOfAnalyze(): void {
    this.clearPreProcessQueues()
    this.analysisFinished = true
  }

  /**
   * Clear preProcess-only routing queues and registered url file sets.
   */
  private clearPreProcessQueues(): void {
    this.registerFile.clear()
    this.pendingIncludes = []
    this.pendingViews = []
    this.pendingClassViews = []
    this.visitedFiles.clear()
  }

  /**
   * Reset all per-run Django state when a new analysis run begins on the same checker instance.
   * Preserves non-Django entries in sourceScope.value (such as rule-config TaintSource entries).
   */
  private resetAllRunState(): void {
    this.clearPreProcessQueues()
    this.cbvMethodSpans.clear()
    this.cbvEntryPointSpans.clear()
    this.registeredEntryPointKeys.clear()
    if (this.djangoSourceEntries.size > 0 && Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: any) => !this.djangoSourceEntries.has(entry)
      )
    }
    this.djangoSourceEntries.clear()
    this.djangoSourceKeys.clear()
    this.analysisFinished = false
  }

  /**
   * Ensure stale state from a completed or different analyzer run is cleared at preProcess entry.
   * @param analyzer Python analyzer instance for the current compile unit
   */
  private ensureCurrentRunState(analyzer: any): void {
    const isAnalyzerSwitch =
      typeof analyzer?.processInstruction === 'function' &&
      this.lastAnalyzer !== null &&
      this.lastAnalyzer !== analyzer
    if (this.analysisFinished || isAnalyzerSwitch) {
      this.resetAllRunState()
    }
    if (analyzer && typeof analyzer === 'object') {
      this.lastAnalyzer = analyzer
    }
  }

  /**
   * Append a Django-derived source entry once per stable parameter identity, tracking it for cross-run cleanup.
   * @param entry sourceScope entry created from a Django view or CBV parameter
   */
  private addDjangoSourceEntry(entry: any): void {
    const key = [
      entry?.path ?? '',
      entry?.kind ?? '',
      entry?.scopeFile ?? '',
      entry?.scopeFunc ?? '',
      entry?.locStart ?? '',
      entry?.locEnd ?? '',
    ].join('|')
    if (this.djangoSourceKeys.has(key)) return
    this.djangoSourceKeys.add(key)
    this.djangoSourceEntries.add(entry)
    this.sourceScope.value.push(entry)
  }

  /**
   * Normalize path separators to forward slashes for cross-platform matching.
   * @param filePath source or module file path
   * @returns {string} path with forward slashes only
   */
  private normalizeFilePath(filePath: string): string {
    return filePath.replace(/\\/g, '/')
  }

  /**
   * Check whether a source path refers to a Django urls.py module on POSIX or Windows.
   * @param filePath source file path from the compile unit location
   * @returns {boolean} true when the path basename is urls.py
   */
  private isUrlsFile(filePath: string): boolean {
    const normalized = this.normalizeFilePath(filePath)
    return normalized === 'urls.py' || normalized.endsWith('/urls.py')
  }

  /**
   * Compute scopeFile matching node.loc.sourcefile across POSIX, Windows, mixed-separator, trailing-slash, and relative paths.
   * Falls back to sourceFile when prefix does not match Config.maindir or relative separators cannot match sourceFile.includes().
   * @param sourceFile source file path of the parameter node
   * @returns {string|null} scope path guaranteed to be a substring of sourceFile when non-null
   */
  private getScopeFile(sourceFile: string | undefined): string | null {
    if (typeof sourceFile !== 'string' || !sourceFile) return null
    const maindir = typeof Config.maindir === 'string' ? Config.maindir : ''
    if (!maindir) return null
    const normSource = this.normalizeFilePath(sourceFile)
    const normMain = this.normalizeFilePath(maindir).replace(/\/+$/, '')
    let relative: string
    if (normMain && normSource.startsWith(`${normMain}/`)) {
      relative = normSource.slice(normMain.length)
    } else if (normMain && normSource === normMain) {
      return sourceFile
    } else {
      return sourceFile
    }
    if (sourceFile.includes(relative)) return relative
    const winRelative = relative.replace(/\//g, '\\')
    if (sourceFile.includes(winRelative)) return winRelative
    return sourceFile
  }

  /**
   * Build a strict 4-coordinate location key for a function definition.
   * Requires non-empty sourcefile, finite integer coordinates (line >= 1, column >= 0), and non-inverted span.
   * @param loc AST location object with sourcefile, start, and end coordinates
   * @returns {string|null} canonical 4-coordinate span key, or null when invalid
   */
  private getFunctionSpanKey(loc: any): string | null {
    const sf = loc?.sourcefile
    const startLine = loc?.start?.line
    const startCol = loc?.start?.column
    const endLine = loc?.end?.line
    const endCol = loc?.end?.column
    if (typeof sf !== 'string' || !sf.trim()) return null
    if (
      !Number.isInteger(startLine) ||
      !Number.isInteger(startCol) ||
      !Number.isInteger(endLine) ||
      !Number.isInteger(endCol)
    ) {
      return null
    }
    if (startLine < 1 || endLine < 1 || startCol < 0 || endCol < 0) return null
    if (endLine < startLine || (endLine === startLine && endCol < startCol)) return null
    return `${this.normalizeFilePath(sf)}:${startLine}:${startCol}:${endLine}:${endCol}`
  }

  /**
   * Find the nearest enclosing FunctionDefinition via parent links with cycle and depth guards.
   * Stops at the first function boundary so nested classes or functions do not inherit outer CBV scope.
   * @param node AST node whose enclosing function is needed
   * @returns {any|null} nearest enclosing FunctionDefinition node, or null
   */
  private findEnclosingFunctionDef(node: any): any | null {
    const visited = new Set<object>()
    let current = node?.parent
    let depth = 0
    while (current && typeof current === 'object' && depth < DjangoTaintChecker.MAX_PARENT_DEPTH) {
      if (visited.has(current)) return null
      visited.add(current)
      if (current.type === 'FunctionDefinition') {
        return current
      }
      current = current.parent
      depth++
    }
    return null
  }

  /**
   * Register an entrypoint at most once per canonical span or fallback symbol identity.
   * @param analyzer Python analyzer instance
   * @param ep function closure symbol to register as an entrypoint
   * @returns {boolean} true when newly registered, false when skipped as duplicate
   */
  private registerUniqueEntryPoint(analyzer: any, ep: any): boolean {
    const fdef = ep?.ast?.fdef
    const spanKey = this.getFunctionSpanKey(fdef?.loc)
    const dedupKey = spanKey || `${ep?.qid || ''}:${fdef?.id?.name || ''}`
    if (dedupKey !== ':' && this.registeredEntryPointKeys.has(dedupKey)) {
      return false
    }
    if (dedupKey !== ':') {
      this.registeredEntryPointKeys.add(dedupKey)
    }
    analyzer.entryPoints.push(completeEntryPoint(ep))
    return true
  }

  /**
   * Select effective methods on a resolved CBV class symbol, preferring <localDef_xxx> overrides over inherited copies.
   * Skips non-fclos entries and the super slot.
   * @param clsSymVal resolved class symbol value
   * @returns {Array<{ baseName: string; value: any }>} effective method entries
   */
  private getEffectiveClassMethods(clsSymVal: any): Array<{ baseName: string; value: any }> {
    const LOCAL_DEF_PREFIX = '<localDef_'
    const effective: Array<{ baseName: string; value: any }> = []
    const clsValue = clsSymVal?.value
    if (!clsValue || typeof clsValue !== 'object') return effective
    for (const [key, value] of Object.entries(clsValue) as [string, any][]) {
      if (key === 'super' || value?.vtype !== 'fclos') continue
      const isLocalDef = key.startsWith(LOCAL_DEF_PREFIX) && key.endsWith('>')
      const baseName = isLocalDef
        ? key.slice(LOCAL_DEF_PREFIX.length, key.length - 1)
        : key
      if (!isLocalDef) {
        const localDefKey = `${LOCAL_DEF_PREFIX}${key}>`
        if (clsValue[localDefKey]?.vtype === 'fclos') continue
      }
      effective.push({ baseName, value })
    }
    return effective
  }

  /**
   * Verify that the current callstack root entrypoint belongs to a registered CBV handler.
   * @param state current analysis state passed to triggerAtMemberAccess
   * @returns {boolean} true when execution is rooted in a verified CBV entrypoint
   */
  private isInVerifiedCbvCallstack(state: any): boolean {
    const callstack = state?.callstack
    if (!Array.isArray(callstack) || callstack.length === 0) return false
    const rootLoc = callstack[0]?.ast?.fdef?.loc
    const rootSpanKey = this.getFunctionSpanKey(rootLoc)
    if (!rootSpanKey) return false
    return this.cbvEntryPointSpans.has(rootSpanKey)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtCompileUnit(analyzer: any, scope: any, node: any, state: any, info: any): boolean | undefined {
    this.ensureCurrentRunState(analyzer)
    const fileName = node.loc?.sourcefile
    if (!fileName) return
    if (!this.isUrlsFile(fileName)) return
    if (!Array.isArray(node.body)) return
    const normalizedFile = this.normalizeFilePath(fileName)
    node.body.forEach((exp: any) => {
      if (exp?.type === 'VariableDeclaration') {
        if (exp.init?.type !== 'ImportExpression') return
        const str = AstUtil.prettyPrint(exp)
        if (str.includes('django') && str.includes('urls') && (str.includes('re_path') || str.includes('path'))) {
          this.registerFile.add(normalizedFile)
        } else if (str.includes('django') && str.includes('conf') && str.includes('urls') && str.includes('url')) {
          this.registerFile.add(normalizedFile)
        }
      }
    })
  }

  /**
   * Collect annotated urlpatterns declarations (e.g. `urlpatterns: list = [...]`).
   * @param analyzer Python analyzer instance
   * @param scope current module scope
   * @param node variable declaration AST node
   * @param state current analysis state
   */
  triggerAtPreDeclaration(analyzer: any, scope: any, node: any, state: any): void {
    const fileName = node?.loc?.sourcefile
    if (!fileName) return
    if (this.registerFile.size === 0 || !this.registerFile.has(this.normalizeFilePath(fileName))) {
      return
    }
    if (node?.type === 'VariableDeclaration' && node?.id?.name === 'urlpatterns' && node.init) {
      this.collectDjangoEntrypointAndSource(analyzer, scope, state, node.init)
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, info: any): boolean | undefined {
    const fileName = node.loc?.sourcefile
    if (!fileName) return
    if (this.registerFile.size === 0 || !this.registerFile.has(this.normalizeFilePath(fileName))) {
      return
    }

    if (node.left?.name === 'urlpatterns') {
      const { right } = node
      this.collectDjangoEntrypointAndSource(analyzer, scope, state, right)
    }
  }

  /**
   * 每个文件处理完后尝试解析待处理的 include() 和未解析的视图函数
   * 随着文件逐个加载，目标模块的 scope 逐渐可用，pending 队列逐步清空
   * 确保 entrypoints 在 symbolInterpret 之前全部注册
   */
  triggerAtEndOfCompileUnit(analyzer: any, scope: any, node: any, state: any, info: any): void {
    // 处理待解析的 include()
    if (this.pendingIncludes.length > 0) {
      const stillPendingIncludes: PendingInclude[] = []

      for (const pending of this.pendingIncludes) {
        const resolved = this.tryResolveInclude(
          pending.analyzer as any,
          pending.state as any,
          pending.includeCall
        )
        if (!resolved) {
          stillPendingIncludes.push(pending)
        }
      }

      this.pendingIncludes = stillPendingIncludes
    }

    // 处理待解析的视图函数（模块加载后重新解析 MemberAccess 引用）
    if (this.pendingViews.length > 0) {
      const stillPendingViews: PendingView[] = []

      for (const pending of this.pendingViews) {
        const resolved = this.tryResolvePendingView(pending)
        if (!resolved) {
          stillPendingViews.push(pending)
        }
      }

      this.pendingViews = stillPendingViews
    }

    // 处理待解析的 CBV as_view()（类符号方法绑定在首次 processInstruction 时未就绪）
    if (this.pendingClassViews.length > 0) {
      const stillPendingClassViews: PendingClassView[] = []

      for (const pending of this.pendingClassViews) {
        const resolved = this.tryResolvePendingClassView(pending)
        if (!resolved) {
          stillPendingClassViews.push(pending)
        }
      }

      this.pendingClassViews = stillPendingClassViews
    }
  }

  /**
   * 尝试解析待处理的视图函数
   * 重新调用 processInstruction，若目标模块已加载则返回 fclos
   */
  private tryResolvePendingView(pending: PendingView): boolean {
    const { analyzer, scope, state, viewFunction, targetSrcName } = pending
    const ep = analyzer.processInstruction(scope, viewFunction, state)
    if (ep.vtype === 'fclos') {
      this.registerFuncViewEntrypoint(analyzer, ep, targetSrcName)
      return true
    }
    // processInstruction 仍返回 symbol，尝试从已加载模块中直接查找函数定义
    if (ep.vtype === 'symbol' && viewFunction.type === 'MemberAccess') {
      const funcName: string | undefined = viewFunction.property?.name
      const moduleName: string | undefined = viewFunction.object?.name
      if (!funcName || !moduleName) return false

      const resolved = this.resolveViewFromModules(analyzer, scope, state, moduleName, funcName)
      if (resolved) {
        this.registerFuncViewEntrypoint(analyzer, resolved, targetSrcName)
        return true
      }
    }
    return false
  }

  /**
   * 从已加载的模块 scope 中查找视图函数的 fclos 值
   * 处理 MemberAccess 形式（如 views.api_pipeline_detail）在模块尚未完全解析时的情况
   */
  private resolveViewFromModules(
    analyzer: any,
    scope: any,
    state: any,
    moduleName: string,
    funcName: string
  ): any | null {
    // 从 scope 中获取模块引用
    const moduleVal = scope?.value?.[moduleName]
    if (!moduleVal) return null

    // 如果模块已解析，直接从 value 中获取函数
    const funcVal = moduleVal.value?.[funcName]
    if (funcVal?.vtype === 'fclos') return funcVal

    // 回退：遍历已加载模块的 members，查找匹配文件中的函数定义
    const members: ModuleMembers | undefined =
      analyzer.topScope?.context?.modules?.members
    if (!members) return null

    for (const [filePath, moduleScope] of members.entries()) {
      // 匹配模块名：import views from demoapp → 查找 demoapp 目录下的 views.py
      const normalizedPath = this.normalizeFilePath(filePath)
      if (
        !normalizedPath.endsWith('/views.py') &&
        normalizedPath !== 'views.py' &&
        !normalizedPath.endsWith(`/${moduleName}.py`) &&
        normalizedPath !== `${moduleName}.py`
      ) {
        continue
      }

      const scopeValue = (moduleScope as any)?.value
      if (!scopeValue) continue

      const targetFunc = scopeValue[funcName]
      if (targetFunc?.vtype === 'fclos') return targetFunc
    }

    return null
  }

  /**
   * 尝试解析单个 include()，成功返回 true，目标模块尚未加载时返回 false
   * 目录级 include 会在每轮 endOfCompileUnit 重新扫描，捕获新加载的文件
   */
  private tryResolveInclude(
    analyzer: any,
    state: any,
    includeCall: ASTObject
  ): boolean {
    if (!includeCall.arguments || includeCall.arguments.length < 1) return true

    const firstArg = includeCall.arguments[0]
    if (firstArg.type !== 'Literal' || typeof firstArg.value !== 'string') return true

    const modulePath: string = firstArg.value
    const currentFile: string | undefined = includeCall.loc?.sourcefile
    if (!currentFile || !analyzer.fileList) return true

    const resolvedPath: string | null = resolveImportPath(
      modulePath,
      currentFile,
      analyzer.fileList,
      Config.maindir
    )
    if (!resolvedPath) return true

    const isDirectFile: boolean = resolvedPath.endsWith('.py')

    // 单文件 include：已处理则跳过
    if (isDirectFile && this.visitedFiles.has(resolvedPath)) return true

    const members: ModuleMembers | undefined =
      analyzer.topScope?.context?.modules?.members
    if (!members) return false

    const moduleScopes: Array<{ scope: ASTObject; filePath: string }> =
      this.resolveModuleScopes(resolvedPath, members)

    // 目标模块尚未加载，保留在 pending 列表
    if (moduleScopes.length === 0) return false

    // 过滤出尚未处理的新文件
    const newScopes: Array<{ scope: ASTObject; filePath: string }> =
      moduleScopes.filter(s => !this.visitedFiles.has(s.filePath))

    // 处理新文件
    for (const { scope, filePath } of newScopes) {
      this.visitedFiles.add(filePath)
      this.collectUrlpatternsFromScope(analyzer, scope, state, this.visitedFiles)
    }

    // 单文件 include：标记并完成
    if (isDirectFile) {
      this.visitedFiles.add(resolvedPath)
      return true
    }

    // 目录级 include：始终保持 pending，因为后续可能有更多文件加载
    // 开销极低：每轮只做 members 遍历 + visitedFiles 过滤
    return false
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param state
   * @param value
   * @param visitedFiles - 已访问的 include 文件路径集合，用于防止循环引用
   */
  collectDjangoEntrypointAndSource(
    analyzer: any,
    scope: any,
    state: any,
    value: any,
    visitedFiles?: Set<string>
  ) {
    const visited = visitedFiles || new Set<string>()
    const elementGroups: any[] = []
    this.extractElementsFromNode(elementGroups, value)

    for (const element of elementGroups) {
      if (element.type === 'CallExpression' && element.callee) {
        const { callee } = element
        // 处理 MemberAccess (如 django.urls.path) 和 Identifier (如直接导入的 path)
        let methodName: string | null = null
        if (callee.type === 'MemberAccess' && callee.property?.name) {
          methodName = callee.property.name
        } else if (callee.type === 'Identifier') {
          methodName = callee.name || null
        }
        if (methodName !== 'path' && methodName !== 're_path' && methodName !== 'url') {
          continue
        }
        // 获取 path() 调用的参数，支持位置参数和关键字参数
        const args: ASTObject[] = element.arguments || []
        if (args.length < 2) continue

        const { routeArg, viewArg } = this.extractPathArgs(args)
        if (!viewArg) continue

        const routeValue: string = routeArg?.value ?? routeArg?.init?.value ?? ''
        const targetSrcName = this.extractParamNames(routeValue)
        const viewFunction: ASTObject = viewArg

        if (viewFunction.type === 'Identifier' || viewFunction.type === 'MemberAccess') {
          this.collectFuncViewEntrypointAndSource(analyzer, scope, state, viewFunction, targetSrcName)
        } else if (viewFunction.type === 'CallExpression' && viewFunction.callee) {
          const viewCallName = this.extractCallName(viewFunction.callee)
          if (viewCallName === 'as_view') {
            this.collectClassViewEntrypointAndSource(analyzer, scope, state, viewFunction, targetSrcName)
          } else if (viewCallName === 'include') {
            // include() 延迟到 endOfCompileUnit 逐步处理，等待目标模块加载
            this.pendingIncludes.push({
              includeCall: viewFunction,
              analyzer: analyzer,
              state: state,
            })
          }
        }
      }
    }
  }

  /**
   * 从 path()/re_path()/url() 调用中提取 route 和 view 参数
   * 支持位置参数和关键字参数（VariableDeclaration）两种形式
   */
  extractPathArgs(args: ASTObject[]): { routeArg: ASTObject | null; viewArg: ASTObject | null } {
    const isKeywordArg = (arg: ASTObject): boolean =>
      arg.type === 'VariableDeclaration' && !!arg.id?.name

    if (args.length >= 2 && !isKeywordArg(args[0])) {
      // 位置参数形式：path('route/', view_func)
      return { routeArg: args[0], viewArg: args[1] }
    }

    // 关键字参数形式：path(route='...', view=view_func)
    let routeArg: ASTObject | null = null
    let viewArg: ASTObject | null = null
    for (const arg of args) {
      if (!isKeywordArg(arg)) continue
      const keyName: string = arg.id.name
      if (keyName === 'route' || keyName === 'regex' || keyName === 'pattern') {
        routeArg = arg.init || null
      } else if (keyName === 'view') {
        viewArg = arg.init || null
      }
    }
    return { routeArg, viewArg }
  }

  /**
   * 从 CallExpression 的 callee 节点中提取方法名
   */
  extractCallName(callee: ASTObject): string | null {
    if (callee.type === 'MemberAccess' && callee.property?.name) {
      return callee.property.name
    }
    if (callee.type === 'Identifier') {
      return callee.name || null
    }
    return null
  }

  /**
   * 根据解析路径查找所有相关的模块 scope
   * 处理两种情况：直接文件匹配 和 包目录（含 __init__.py）
   * 当 __init__.py 无有效 urlpatterns 时，回退扫描同目录 *_urls.py 文件
   */
  resolveModuleScopes(
    resolvedPath: string,
    members: ModuleMembers
  ): Array<{ scope: ASTObject; filePath: string }> {
    const results: Array<{ scope: ASTObject; filePath: string }> = []
    const normalizedResolved: string = path.normalize(resolvedPath)

    // 直接匹配：resolvedPath 本身（.py 文件的情况）
    const directScope: ASTObject | null = members.get(normalizedResolved)
    if (directScope) {
      results.push({ scope: directScope, filePath: normalizedResolved })
      return results
    }

    // 包目录匹配：resolvedPath 是目录时，查找 __init__.py
    const initFilePath: string = path.normalize(
      path.join(normalizedResolved, '__init__.py')
    )
    const initScope: ASTObject | null = members.get(initFilePath)
    if (initScope) {
      const hasUrlpatterns: boolean = this.scopeHasUrlpatterns(initScope)
      if (hasUrlpatterns) {
        results.push({ scope: initScope, filePath: initFilePath })
        return results
      }
    }

    // exec() 动态加载的 fallback：__init__.py 无有效 urlpatterns，扫描同目录 *_urls.py 文件
    const dirPrefix: string = normalizedResolved + path.sep
    for (const [filePath, scope] of members.entries()) {
      const normalizedFilePath: string = path.normalize(filePath)
      const baseName: string = path.basename(normalizedFilePath)
      if (
        normalizedFilePath.startsWith(dirPrefix) &&
        baseName.endsWith('_urls.py')
      ) {
        results.push({ scope: scope as ASTObject, filePath: normalizedFilePath })
      }
    }

    return results
  }

  /**
   * 判断 scope 中是否包含非空的 urlpatterns 赋值
   */
  private scopeHasUrlpatterns(scope: ASTObject): boolean {
    const urlpatternsVal = scope.value?.urlpatterns
    if (!urlpatternsVal) return false

    const ast = urlpatternsVal.ast?.node
    if (!ast) return false

    // 仅列表字面量且包含元素时视为有效 urlpatterns
    // exec() 动态加载产生的 BinaryExpression（如 urlpatterns += frontend_urls）无法静态分析
    if (ast.type !== 'ObjectExpression') return false
    if (!ast.properties || ast.properties.length === 0) return false

    return true
  }

  /**
   * 从模块 scope 中查找 urlpatterns 并递归采集 entrypoint
   */
  collectUrlpatternsFromScope(
    analyzer: any,
    scope: ASTObject,
    state: any,
    visitedFiles: Set<string>
  ): void {
    const urlpatternsVal = scope.value?.urlpatterns
    if (!urlpatternsVal) return

    const urlpatternsAst = urlpatternsVal.ast?.node
    if (urlpatternsAst) {
      this.collectDjangoEntrypointAndSource(
        analyzer, scope, state, urlpatternsAst, visitedFiles
      )
    }
  }

  /**
   * 采集函数视图的 entrypoint 和 source
   * 当 processInstruction 返回 symbol 而非 fclos 时，延迟到后续文件加载后重试
   */
  collectFuncViewEntrypointAndSource(
    analyzer: any,
    scope: any,
    state: any,
    viewFunction: ASTObject,
    targetSrcName: string[]
  ) {
    const ep = analyzer.processInstruction(scope, viewFunction, state)
    if (ep.vtype === 'fclos') {
      this.registerFuncViewEntrypoint(analyzer, ep, targetSrcName)
    } else if (ep.vtype === 'symbol') {
      // 模块尚未加载，延迟处理
      this.pendingViews.push({ analyzer, scope, state, viewFunction, targetSrcName })
    }
  }

  /**
   * 注册函数视图 entrypoint 及其 source 参数
   */
  private registerFuncViewEntrypoint(
    analyzer: any,
    ep: any,
    targetSrcName: string[]
  ): void {
    // 入口去重与参数源合并解耦：同一视图被多条路由绑定时保留单个入口，但合并所有路由的参数源
    this.registerUniqueEntryPoint(analyzer, ep)
    const targetNameSet = new Set(targetSrcName)
    for (const param of ep.ast.fdef.parameters) {
      const paramName = param?.id?.name
      if (!paramName) continue
      if (targetNameSet.has(paramName) || paramName === 'request') {
        this.addDjangoSourceEntry({
          path: paramName,
          kind: 'PYTHON_INPUT',
          scopeFile: this.getScopeFile(param?.loc?.sourcefile),
          scopeFunc: ep.ast.fdef?.id?.name,
          locStart: param.loc.start?.line,
          locEnd: param.loc.end?.line,
        })
      }
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param state
   * @param viewFunction
   * @param targetSrcName
   */
  collectClassViewEntrypointAndSource(
    analyzer: any,
    scope: any,
    state: any,
    viewFunction: ASTObject,
    targetSrcName: string[]
  ) {
    // 提取类名
    const clsObj = viewFunction.callee.object
    const clsSymVal = analyzer.processInstruction(scope, clsObj, state)
    // 类符号方法绑定尚未就绪时延迟到 endOfCompileUnit 重试
    // 覆盖三种未解析形态：
    //   (a) vtype === 'symbol'（类引用未解析为对象）
    //   (b) value 完全为空对象 {}（Identifier 形态从 `from .views import XxxView` 导入）
    //   (c) value 仅含 as_view 且非 fclos（MemberAccess 形态 `views.XxxView.as_view()`，类 body 未就绪）
    if (!this.classSymbolResolved(clsSymVal)) {
      this.pendingClassViews.push({ analyzer, scope, state, viewFunction, targetSrcName })
      return
    }
    this.registerClassViewEntrypointsFromSym(analyzer, clsSymVal, targetSrcName)
  }

  /**
   * 判定类符号是否已解析出可枚举的方法绑定
   * 只要 value 中存在任一 fclos，即认为类 body 已就绪，可放行注册
   * 接受多种已解析 vtype：'obj'/'oref'（实例化/引用）/'class'（类对象本身）
   */
  private classSymbolResolved(clsSymVal: any): boolean {
    if (!clsSymVal) return false
    // symbol：未解析；fclos：函数（不应作为 class 候选）；其它已解析的复合 vtype 都允许，
    // 由 value 中是否含 HTTP 动词 fclos 最终决定
    if (clsSymVal.vtype === 'symbol' || clsSymVal.vtype === 'fclos') return false
    const value = clsSymVal.value
    if (!value || typeof value !== 'object') return false
    for (const v of Object.values(value) as any[]) {
      if (v && v.vtype === 'fclos') return true
    }
    return false
  }

  /**
   * 尝试解析待处理的 CBV as_view()，成功则注册 entrypoint 并返回 true
   */
  private tryResolvePendingClassView(pending: PendingClassView): boolean {
    const { analyzer, scope, state, viewFunction, targetSrcName } = pending
    const clsObj = viewFunction.callee?.object
    if (!clsObj) return false
    const clsSymVal = analyzer.processInstruction(scope, clsObj, state)
    if (this.classSymbolResolved(clsSymVal)) {
      this.registerClassViewEntrypointsFromSym(analyzer, clsSymVal, targetSrcName)
      return true
    }
    // 旁路：从 modules.members 直接拿目标 module scope，取类 symbol 的方法绑定
    // urls.py scope 上下文下 processInstruction 对 `views.XxxView` 这类 MemberAccess 解析不到类对象方法表
    // （typically 只挂 as_view 占位），需绕开 scope 直接读已加载模块
    const fallbackSym = this.resolveClassSymbolFromModules(analyzer, scope, clsObj)
    if (fallbackSym && this.classSymbolResolved(fallbackSym)) {
      this.registerClassViewEntrypointsFromSym(analyzer, fallbackSym, targetSrcName)
      return true
    }
    return false
  }

  /**
   * 旁路：从已加载模块 scope 中查找类符号的方法绑定 dict
   * 处理 MemberAccess 形态（如 `views.XxxView`）和 Identifier 形态（如 `from .views import XxxView`）
   * 与 resolveViewFromModules 同思路，但目标是 class 而非 function
   */
  private resolveClassSymbolFromModules(
    analyzer: any,
    scope: any,
    clsObj: ASTObject
  ): any | null {
    let clsName: string | undefined
    let moduleName: string | undefined
    if (clsObj.type === 'MemberAccess') {
      clsName = clsObj.property?.name
      moduleName = clsObj.object?.name
    } else if (clsObj.type === 'Identifier') {
      clsName = clsObj.name
    }
    if (!clsName) return null

    // 优先：当前 urls.py scope 已 import 的 module 引用
    if (moduleName) {
      const moduleVal = scope?.value?.[moduleName]
      const direct = moduleVal?.value?.[clsName]
      if (this.classSymbolResolved(direct)) return direct
    }

    // 次选：遍历 modules.members 找包含同名 class 的 module scope
    // MemberAccess 形态（如 `views.WebScanResultGetView`）：moduleName='views' 仅作路径提示，不强制 endsWith /views.py，
    //   因 Django 中 views 常以包形态存在（views/__init__.py + views/scan.py），class 散在子模块
    // Identifier 形态（如 `from .views import XxxView`）：moduleName 缺失，直接按 clsName 全局搜索
    const members: ModuleMembers | undefined =
      analyzer.topScope?.context?.modules?.members
    if (!members) return null
    let firstMatch: any = null
    for (const [filePath, moduleScope] of members.entries()) {
      if (!filePath.endsWith('.py')) continue
      const scopeValue = (moduleScope as any)?.value
      const candidate = scopeValue?.[clsName]
      if (!this.classSymbolResolved(candidate)) continue
      // moduleName 提示命中（文件路径含 /<moduleName>/ 或 /<moduleName>.py）：直接返回
      const normalizedPath = this.normalizeFilePath(filePath)
      if (
        moduleName &&
        (normalizedPath.includes(`/${moduleName}/`) ||
          normalizedPath.endsWith(`/${moduleName}.py`))
      ) {
        return candidate
      }
      // 否则记录首个匹配，作为兜底
      if (!firstMatch) firstMatch = candidate
    }
    return firstMatch
  }

  /**
   * 从已解析的类符号枚举 HTTP 动词 / CBV hook 方法，注册 entrypoint 并标记 source
   */
  private registerClassViewEntrypointsFromSym(
    analyzer: any,
    clsSymVal: any,
    targetSrcName: string[]
  ): void {
    const httpMethods = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])

    // 统一生效方法选择与 span 收集口径：优先 <localDef_xxx> 子类覆盖版本，排除 super 与被覆盖的继承方法
    const effectiveMethods = this.getEffectiveClassMethods(clsSymVal)
    const entrypoints: any[] = []
    for (const { baseName, value } of effectiveMethods) {
      const spanKey = this.getFunctionSpanKey(value?.ast?.fdef?.loc)
      if (spanKey) {
        this.cbvMethodSpans.add(spanKey)
      }
      const isEntryPoint = httpMethods.has(baseName) || DjangoTaintChecker.CBV_HOOK_METHODS.has(baseName)
      if (!isEntryPoint) continue
      entrypoints.push(value)
      if (spanKey) {
        this.cbvEntryPointSpans.add(spanKey)
      }
    }
    // 为每个 entrypoint 形参打 source：
    // - targetSrcName 命中：URL 路径参数按命名形参模型（历史行为，保留）
    // - request：Django CBV 的 HTTP 请求对象
    // - **kwargs / 名为 'kwargs' 的形参：Django CBV 运行时 URL 路径参数实际通过
    //   as_view 闭包 self.kwargs = kwargs 落入实例属性，命名形参模型失配，需以
    //   **kwargs 为载体打 source
    const targetNameSet = new Set(targetSrcName)
    for (const ep of entrypoints as any[]) {
      // 入口去重与参数源合并解耦：同一 CBV 方法绑定多条路由时保留单个入口并合并全部合法参数源
      this.registerUniqueEntryPoint(analyzer, ep)
      for (const param of ep.ast.fdef.parameters) {
        const paramName: string | undefined = param?.id?.name
        if (!paramName) continue
        const isVarkw = param?._meta?.varkw === true || paramName === 'kwargs'
        const shouldMark =
          targetNameSet.has(paramName) || paramName === 'request' || isVarkw
        if (!shouldMark) continue
        this.addDjangoSourceEntry({
          path: paramName,
          kind: 'PYTHON_INPUT',
          scopeFile: this.getScopeFile(param?.loc?.sourcefile),
          scopeFunc: ep.ast.fdef?.id?.name,
          locStart: param.loc.start?.line,
          locEnd: param.loc.end?.line,
        })
      }
    }
  }

  /**
   * Django CBV 实例属性 source 注入：
   * 当 MemberAccess 为 self.kwargs / self.args，且最近外层函数定义属于已识别的 CBV 生效方法
   * 且当前调用栈根入口属于已注册 CBV handler 时，将其返回值标记为 PYTHON_INPUT source。
   *
   * 根因：Django as_view 闭包 `self.kwargs = kwargs` 把 URL 路径参数写入实例属性，
   * 但引擎不跨闭包传播该属性赋值，故**kwargs 形参级 source 无法到达 self.kwargs 读点。
   * 通过访问点直接注入 source 绕过该传播断点。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res) return
    if (!this.isSelfUrlKwargAccess(node)) return
    const nodeFile = node?.loc?.sourcefile
    if (typeof nodeFile !== 'string' || !nodeFile) return
    const enclosingFn = this.findEnclosingFunctionDef(node)
    const spanKey = this.getFunctionSpanKey(enclosingFn?.loc)
    if (!spanKey || !this.cbvMethodSpans.has(spanKey)) return
    if (this.normalizeFilePath(nodeFile) !== this.normalizeFilePath(enclosingFn.loc.sourcefile)) return
    if (!this.isInVerifiedCbvCallstack(state)) return
    markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
  }

  /**
   * 判定 node 是否为 self.kwargs / self.args（Django CBV URL 路径参数容器）
   * @param node
   */
  private isSelfUrlKwargAccess(node: any): boolean {
    if (node?.type !== 'MemberAccess') return false
    const obj = node.object
    if (obj?.type !== 'Identifier' || obj?.name !== 'self') return false
    const prop = node.property?.name
    if (typeof prop !== 'string') return false
    return DjangoTaintChecker.CBV_URL_KWARG_ATTRS.has(prop)
  }

  /**
   * Collect route call nodes from list literals and nested BinaryExpressions with cycle and depth guards.
   * @param elementGroups accumulator array for extracted AST elements
   * @param node current AST node to inspect
   * @param visited set of already visited nodes to avoid cycles
   * @param depth current recursion depth
   */
  extractElementsFromNode(
    elementGroups: any[],
    node: ASTObject | null,
    visited: Set<object> = new Set<object>(),
    depth: number = 0
  ): void {
    if (!node || typeof node !== 'object' || depth > DjangoTaintChecker.MAX_EXTRACT_DEPTH) return
    if (visited.has(node)) return
    visited.add(node)
    if (node.type === 'ObjectExpression' && Array.isArray(node.properties)) {
      elementGroups.push(...(node.properties.map((prop: any) => prop.value).filter(Boolean) as ASTObject[]))
    } else if (node.type === 'BinaryExpression') {
      // 处理 urlpatterns = [] + [...]
      this.extractElementsFromNode(elementGroups, node.left || null, visited, depth + 1)
      this.extractElementsFromNode(elementGroups, node.right || null, visited, depth + 1)
    }
  }

  /**
   *
   * @param routeStr
   * @param route
   */
  extractParamNames(route: string): string[] {
    // 匹配 <type:param> 或 <param>
    const regex = /<(?:(?:\w+):)?(\w+)>/g
    const params: string[] = []
    let match: RegExpExecArray | null
    while ((match = regex.exec(route)) !== null) {
      params.push(match[1])
    }
    return params
  }
}

module.exports = DjangoTaintChecker

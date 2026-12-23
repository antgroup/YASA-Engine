const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const completeEntryPoint = require('../common-kit/entry-points-util')
const { extractRelativePath } = require('../../../util/file-util')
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

const DJANGO_VIEW_DECORATOR_NAMES = new Set<string>([
  'csrf_exempt',
  'csrf_protect',
  'requires_csrf_token',
  'ensure_csrf_cookie',
  'login_required',
  'permission_required',
  'user_passes_test',
  'staff_member_required',
  'never_cache',
  'cache_page',
  'cache_control',
  'gzip_page',
  'vary_on_headers',
  'vary_on_cookie',
  'require_http_methods',
  'require_GET',
  'require_POST',
  'require_safe',
  'xframe_options_exempt',
  'xframe_options_deny',
  'xframe_options_sameorigin',
  'api_view',
])

/**
 * 将路径分隔符统一为 POSIX 正斜杠，确保 Windows 与 POSIX 下路径匹配一致
 * @param filePath - 原始路径
 * @returns {string} 统一分隔符后的路径
 */
function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 判断源文件路径是否为 Django URL 配置文件（urls.py 或 *_urls.py）
 * @param filePath - 源文件路径
 * @returns {boolean} 是否匹配 Django URL 文件名
 */
function isDjangoUrlsFile(filePath: string): boolean {
  const posixPath = toPosixPath(filePath)
  const baseName = posixPath.slice(posixPath.lastIndexOf('/') + 1)
  return baseName === 'urls.py' || baseName.endsWith('_urls.py')
}

/**
 * 基于结构化 AST 字段判断是否为 Django URL 路由导入
 * @param init - ImportExpression AST 节点
 * @returns {boolean} 是否命中 Django URL 导入
 */
function matchesDjangoUrlsAstImport(init: ASTObject): boolean {
  const fromVal: string = typeof init.from?.value === 'string' ? init.from.value : ''
  const importedName: string = init.imported?.name || init.imported?.value || ''
  if (fromVal === 'django.urls') {
    return ['path', 're_path', 'include', '*'].includes(importedName)
  }
  if (fromVal === 'django.conf.urls') {
    return ['url', 'include', '*'].includes(importedName)
  }
  return !fromVal && (importedName === 'django.urls' || importedName === 'django.conf.urls')
}

/**
 * 基于 prettyPrint 字符串兜底判断是否为 Django URL 路由导入
 * @param exp - VariableDeclaration AST 节点
 * @returns {boolean} 是否命中 Django URL 导入
 */
function matchesDjangoUrlsPrintedImport(exp: ASTObject): boolean {
  const str = AstUtil.prettyPrint(exp)
  if (!str.includes('django') || !str.includes('urls')) {
    return false
  }
  if (str.includes('re_path') || str.includes('path')) {
    return true
  }
  return str.includes('conf') && str.includes('url')
}

/**
 * 判断单条导入声明是否为 Django URL 路由相关导入
 * @param exp - VariableDeclaration AST 节点
 * @returns {boolean} 是否为 Django URL 导入
 */
function isDjangoUrlsImport(exp: ASTObject): boolean {
  if (exp?.type !== 'VariableDeclaration' || exp.init?.type !== 'ImportExpression') {
    return false
  }
  return matchesDjangoUrlsAstImport(exp.init) || matchesDjangoUrlsPrintedImport(exp)
}

/**
 * 在语句列表（含 Sequence/Try/If 容器）中检查是否包含 Django URL 导入
 * @param nodes - 语句节点或数组
 * @returns {boolean} 是否检测到 Django URL 导入
 */
function containsDjangoUrlsImport(nodes: any): boolean {
  if (!nodes) return false
  if (Array.isArray(nodes)) {
    return nodes.some((item) => containsDjangoUrlsImport(item))
  }
  if (typeof nodes !== 'object') return false
  if (isDjangoUrlsImport(nodes)) return true
  if (nodes.type === 'Sequence' && Array.isArray(nodes.expressions)) {
    return nodes.expressions.some((expr: any) => containsDjangoUrlsImport(expr))
  }
  if (nodes.type === 'ScopedStatement' && Array.isArray(nodes.body)) {
    return containsDjangoUrlsImport(nodes.body)
  }
  if (nodes.type === 'TryStatement') {
    return containsDjangoUrlsImport(nodes.body) || containsDjangoUrlsImport(nodes.handlers)
  }
  if (nodes.type === 'CatchClause') {
    return containsDjangoUrlsImport(nodes.body)
  }
  if (nodes.type === 'IfStatement') {
    return containsDjangoUrlsImport(nodes.consequent) || containsDjangoUrlsImport(nodes.alternative)
  }
  return false
}

/**
 * 从 modules.members 中跨平台查找模块 scope（兼容 \ 与 / 键）
 * @param members - 模块成员映射
 * @param targetPath - 待查找路径
 * @returns {{ scope: ASTObject; filePath: string } | null} 命中的模块 scope 与路径
 */
function lookupModuleMember(
  members: ModuleMembers,
  targetPath: string
): { scope: ASTObject; filePath: string } | null {
  const normalizedTarget = path.normalize(targetPath)
  const posixTarget = toPosixPath(normalizedTarget)
  const candidates = Array.from(new Set([targetPath, normalizedTarget, posixTarget]))
  for (const candidate of candidates) {
    const scope = members.get(candidate)
    if (scope) {
      return { scope, filePath: toPosixPath(candidate) }
    }
  }
  return null
}

/**
 * 判断模块路径是否匹配视图模块命名提示
 * @param posixPath - POSIX 风格模块路径
 * @param moduleName - 可选模块名提示
 * @returns {boolean} 是否匹配视图模块路径
 */
function matchesViewModulePath(posixPath: string, moduleName?: string): boolean {
  if (posixPath.endsWith('/views.py') || posixPath.includes('/views/')) {
    return true
  }
  if (!moduleName) {
    return false
  }
  return posixPath.endsWith(`/${moduleName}.py`) || posixPath.includes(`/${moduleName}/`)
}

/**
 * 从当前作用域直接查找视图函数闭包
 * @param scope - 当前作用域
 * @param funcName - 视图函数名
 * @param moduleName - 可选模块名
 * @returns {any | null} 命中的函数闭包或 null
 */
function lookupViewInScope(scope: any, funcName: string, moduleName?: string): any | null {
  const container = moduleName ? scope?.value?.[moduleName]?.value : scope?.value
  const funcVal = container?.[funcName]
  return funcVal?.vtype === 'fclos' ? funcVal : null
}

/**
 * Django entrypoint采集以及框架source添加
 */
class DjangoTaintChecker extends PythonTaintAbstractChecker {
  /** 已注册的 Django urls.py 集合（实例级，避免跨分析任务状态串扰） */
  private registerFile: Set<string> = new Set()

  /** 延迟处理的 include() 调用列表，随文件逐个加载逐步清空 */
  private pendingIncludes: PendingInclude[] = []

  /** 延迟处理的视图函数列表，等待模块加载后重新解析 */
  private pendingViews: PendingView[] = []

  /** 延迟处理的 CBV as_view() 列表，等待类符号方法绑定解析后重新枚举 */
  private pendingClassViews: PendingClassView[] = []

  /** 循环引用防护：已访问的 include 文件路径集合 */
  private visitedFiles: Set<string> = new Set<string>()

  /** 已识别的 Django CBV 类源文件路径集合，用于在 triggerAtMemberAccess 内限定 self.kwargs/self.args 污染范围 */
  private cbvSourceFiles: Set<string> = new Set<string>()

  /** Django CBV 中承载 URL 路径参数的实例属性名 */
  private static readonly CBV_URL_KWARG_ATTRS: Set<string> = new Set<string>(['kwargs', 'args'])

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
   * 分析开始时为规则配置中的 source 统一补齐 PYTHON_INPUT 标签
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.addSourceTagForcheckerRuleConfigContent('PYTHON_INPUT', this.checkerRuleConfigContent)
  }

  /**
   * 识别包含 Django 路由导入的 urls.py 文件
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   * @returns {boolean | undefined}
   */
  triggerAtCompileUnit(analyzer: any, scope: any, node: any, state: any, info: any): boolean | undefined {
    const fileName = node?.loc?.sourcefile
    if (!fileName || !isDjangoUrlsFile(fileName)) return
    if (containsDjangoUrlsImport(node.body)) {
      this.registerFile.add(toPosixPath(fileName))
    }
  }

  /**
   * 采集 urls.py 中 urlpatterns 赋值对应的视图入口与 source
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   * @returns {boolean | undefined}
   */
  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, info: any): boolean | undefined {
    const fileName = node?.loc?.sourcefile
    if (!fileName) return
    const normalizedFileName = toPosixPath(fileName)
    if (this.registerFile.size === 0 || !this.registerFile.has(normalizedFileName)) {
      return
    }

    if (node?.left?.name === 'urlpatterns') {
      const { right } = node
      this.visitedFiles.add(normalizedFileName)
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
   * 兼容 MemberAccess（views.foo）与 Identifier（from .views import * / foo）两种引用形态
   * @param pending - 待解析视图信息
   * @returns {boolean} 是否解析成功
   */
  private tryResolvePendingView(pending: PendingView): boolean {
    const { analyzer, scope, state, viewFunction, targetSrcName } = pending
    const ep = analyzer.processInstruction(scope, viewFunction, state)
    if (ep.vtype === 'fclos') {
      this.registerFuncViewEntrypoint(analyzer, ep, targetSrcName)
      return true
    }
    if (ep.vtype !== 'symbol') return false
    const { moduleName, funcName } = this.extractViewReference(viewFunction)
    if (!funcName) return false

    const resolved = this.resolveViewFromModules(
      analyzer,
      scope,
      moduleName,
      funcName,
      viewFunction.loc?.sourcefile
    )
    if (resolved) {
      this.registerFuncViewEntrypoint(analyzer, resolved, targetSrcName)
      return true
    }
    return false
  }

  /**
   * 从视图 AST 节点提取模块名与函数名
   * @param viewFunction - 视图 AST 节点
   * @returns {{ moduleName?: string; funcName?: string }} 模块名与函数名
   */
  private extractViewReference(viewFunction: ASTObject): { moduleName?: string; funcName?: string } {
    if (viewFunction.type === 'MemberAccess') {
      return {
        moduleName: viewFunction.object?.name,
        funcName: viewFunction.property?.name,
      }
    }
    if (viewFunction.type === 'Identifier') {
      return { funcName: viewFunction.name }
    }
    return {}
  }

  /**
   * 从已加载的模块 scope 中查找视图函数的 fclos 值
   * 处理 MemberAccess（如 views.home）和 Identifier（如 from .views import *）两种形态
   * @param analyzer - 分析器实例
   * @param scope - 当前作用域
   * @param moduleName - 可选模块名提示
   * @param funcName - 视图函数名
   * @param urlsFilePath - 声明该路由的 urls.py 路径（用于同目录优先匹配）
   * @returns {any | null} 视图函数闭包或 null
   */
  private resolveViewFromModules(
    analyzer: any,
    scope: any,
    moduleName: string | undefined,
    funcName: string,
    urlsFilePath?: string
  ): any | null {
    const direct = lookupViewInScope(scope, funcName, moduleName)
    if (direct) return direct

    const members: ModuleMembers | undefined = analyzer.topScope?.context?.modules?.members
    if (!members) return null

    const urlsDirPosix = urlsFilePath ? toPosixPath(path.dirname(urlsFilePath)) : ''
    let fallbackMatch: any = null

    for (const [filePath, moduleScope] of members.entries()) {
      const targetFunc = (moduleScope as any)?.value?.[funcName]
      if (targetFunc?.vtype !== 'fclos') continue

      const posixPath = toPosixPath(filePath)
      const matchesHint = matchesViewModulePath(posixPath, moduleName)
      if (!matchesHint && moduleName) continue

      if (urlsDirPosix && posixPath.startsWith(`${urlsDirPosix}/`)) {
        return targetFunc
      }
      if (!fallbackMatch && matchesHint) {
        fallbackMatch = targetFunc
      }
    }

    return fallbackMatch
  }

  /**
   * 尝试解析单个 include()，成功返回 true，目标模块尚未加载时返回 false
   * 目录级 include 会在每轮 endOfCompileUnit 重新扫描，捕获新加载的文件
   * @param analyzer
   * @param state
   * @param includeCall
   * @returns {boolean} 是否解析完成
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

    const normalizedResolvedPosix = toPosixPath(path.normalize(resolvedPath))
    const isDirectFile: boolean = normalizedResolvedPosix.endsWith('.py')

    // 单文件 include：已处理则跳过
    if (isDirectFile && this.visitedFiles.has(normalizedResolvedPosix)) return true

    const members: ModuleMembers | undefined =
      analyzer.topScope?.context?.modules?.members
    if (!members) return false

    const moduleScopes: Array<{ scope: ASTObject; filePath: string }> =
      this.resolveModuleScopes(resolvedPath, members)

    // 目标模块尚未加载，保留在 pending 列表
    if (moduleScopes.length === 0) return false

    // 过滤出尚未处理的新文件
    const newScopes: Array<{ scope: ASTObject; filePath: string }> =
      moduleScopes.filter((s) => !this.visitedFiles.has(toPosixPath(s.filePath)))

    // 处理新文件
    for (const { scope, filePath } of newScopes) {
      this.visitedFiles.add(toPosixPath(filePath))
      this.collectUrlpatternsFromScope(analyzer, scope, state, this.visitedFiles)
    }

    // 单文件 include：标记并完成
    if (isDirectFile) {
      this.visitedFiles.add(normalizedResolvedPosix)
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
        const viewFunction: ASTObject = this.unwrapViewDecoratorCall(viewArg)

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
              analyzer,
              state,
            })
          }
        }
      }
    }
  }

  /**
   * 剥离路由注册中内联的视图装饰器调用（如 csrf_exempt(views.foo)、login_required(MyView.as_view())）
   * @param viewNode - path()/re_path() 的 view 参数 AST 节点
   * @returns {ASTObject} 剥离装饰器后的实际视图节点
   */
  private unwrapViewDecoratorCall(viewNode: ASTObject): ASTObject {
    let current = viewNode
    for (let depth = 0; depth < 5; depth++) {
      if (current?.type !== 'CallExpression' || !current.callee) break
      const callName = this.extractCallName(current.callee)
      if (callName === 'as_view' || callName === 'include') break
      const innerCallName =
        current.callee.type === 'CallExpression' ? this.extractCallName(current.callee.callee) : null
      const matchedName = callName || innerCallName
      if (!matchedName || !DJANGO_VIEW_DECORATOR_NAMES.has(matchedName)) break
      const firstArg = Array.isArray(current.arguments) ? current.arguments[0] : null
      if (!firstArg) break
      current = firstArg
    }
    return current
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
   * @param resolvedPath - 解析后的模块或目录路径
   * @param members - 已加载模块映射
   * @returns {Array<{ scope: ASTObject; filePath: string }>} 命中的模块列表
   */
  resolveModuleScopes(
    resolvedPath: string,
    members: ModuleMembers
  ): Array<{ scope: ASTObject; filePath: string }> {
    const results: Array<{ scope: ASTObject; filePath: string }> = []
    const normalizedResolved: string = path.normalize(resolvedPath)

    // 直接匹配：resolvedPath 本身（.py 文件的情况）
    const directHit = lookupModuleMember(members, normalizedResolved)
    if (directHit) {
      results.push(directHit)
      return results
    }

    // 包目录匹配：resolvedPath 是目录时，查找 __init__.py
    const initFilePath: string = path.normalize(path.join(normalizedResolved, '__init__.py'))
    const initHit = lookupModuleMember(members, initFilePath)
    if (initHit && this.scopeHasUrlpatterns(initHit.scope)) {
      results.push(initHit)
      return results
    }

    // exec() 动态加载的 fallback：__init__.py 无有效 urlpatterns，扫描同目录 *_urls.py 文件
    const dirPrefixPosix = `${toPosixPath(normalizedResolved).replace(/\/+$/, '')}/`
    for (const [filePath, scope] of members.entries()) {
      const posixFilePath = toPosixPath(path.normalize(filePath))
      const baseName = posixFilePath.slice(posixFilePath.lastIndexOf('/') + 1)
      if (posixFilePath.startsWith(dirPrefixPosix) && baseName.endsWith('_urls.py')) {
        results.push({ scope: scope as ASTObject, filePath: posixFilePath })
      }
    }

    return results
  }

  /**
   * 判断 scope 中是否包含非空的 urlpatterns 赋值
   * @param scope - 模块作用域
   * @returns {boolean} 是否存在可静态提取的 urlpatterns
   */
  private scopeHasUrlpatterns(scope: ASTObject): boolean {
    const urlpatternsVal = scope.value?.urlpatterns
    if (!urlpatternsVal) return false

    const ast = urlpatternsVal.ast?.node
    if (!ast) return false

    if (ast.type === 'ObjectExpression') {
      return Array.isArray(ast.properties) && ast.properties.length > 0
    }
    if (ast.type === 'BinaryExpression') {
      const elements: any[] = []
      this.extractElementsFromNode(elements, ast)
      return elements.some((el) => el?.type === 'CallExpression')
    }
    return false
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
   * @param analyzer - 分析器实例
   * @param ep - 函数闭包符号
   * @param targetSrcName - URL 路由参数名列表
   */
  private registerFuncViewEntrypoint(
    analyzer: any,
    ep: any,
    targetSrcName: string[]
  ): void {
    const entryPoint = completeEntryPoint(ep)
    // 被自定义或框架装饰器（如 @csrf_exempt / @login_required）包裹时直接执行原视图函数体
    if (ep.decorators?.length > 0) {
      entryPoint.skipDecorators = true
    }
    analyzer.entryPoints.push(entryPoint)

    const parameters = Array.isArray(ep.ast?.fdef?.parameters) ? ep.ast.fdef.parameters : []
    const targetNameSet = new Set(targetSrcName)
    for (const param of parameters) {
      const paramName: string | undefined = param?.id?.name
      if (!paramName) continue
      if (targetNameSet.has(paramName) || paramName === 'request') {
        this.sourceScope.value.push({
          path: paramName,
          kind: 'PYTHON_INPUT',
          scopeFile: extractRelativePath(param?.loc?.sourcefile, Config.maindir),
          scopeFunc: ep.ast?.fdef?.id?.name,
          locStart: param?.loc?.start?.line,
          locEnd: param?.loc?.end?.line,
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
      const posixPath = toPosixPath(filePath)
      if (!posixPath.endsWith('.py')) continue
      const scopeValue = (moduleScope as any)?.value
      const candidate = scopeValue?.[clsName]
      if (!this.classSymbolResolved(candidate)) continue
      // moduleName 提示命中（文件路径含 /<moduleName>/ 或 /<moduleName>.py）：直接返回
      if (moduleName && (posixPath.includes(`/${moduleName}/`) || posixPath.endsWith(`/${moduleName}.py`))) {
        return candidate
      }
      // 否则记录首个匹配，作为兜底
      if (!firstMatch) firstMatch = candidate
    }
    return firstMatch
  }

  /**
   * 从已解析的类符号枚举 HTTP 动词 / CBV hook 方法，注册 entrypoint 并标记 source
   * @param analyzer
   * @param clsSymVal
   * @param targetSrcName
   */
  private registerClassViewEntrypointsFromSym(
    analyzer: any,
    clsSymVal: any,
    targetSrcName: string[]
  ): void {
    const httpMethods = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
    const LOCAL_DEF_PREFIX = '<localDef_'

    // CBV entrypoint 候选：HTTP 动词方法 + CBV hook 方法（消费 self.kwargs 的常见入口）
    // 优先选择 <localDef_xxx> 子类覆盖版本（sourcefile 指向子类文件），而非继承版本（指向基类文件）
    const entrypoints: any[] = []
    for (const [key, value] of Object.entries(clsSymVal.value) as [string, any][]) {
      if (value.vtype !== 'fclos') continue
      const baseName = key.startsWith(LOCAL_DEF_PREFIX)
        ? key.slice(LOCAL_DEF_PREFIX.length, key.length - 1)
        : key
      const isEntryPoint = httpMethods.has(baseName) || DjangoTaintChecker.CBV_HOOK_METHODS.has(baseName)
      if (!isEntryPoint) continue
      // 若存在 <localDef_xxx> 版本且当前 key 不是 <localDef_>，跳过继承版本
      if (!key.startsWith(LOCAL_DEF_PREFIX)) {
        const localDefKey = `${LOCAL_DEF_PREFIX}${key}>`
        if (clsSymVal.value[localDefKey]?.vtype === 'fclos') continue
      }
      entrypoints.push(value)
    }

    // 记录 CBV 类源文件，供 triggerAtMemberAccess 限定 self.kwargs/self.args 污染范围
    // 同时收集 <localDef_xxx> 子类覆盖方法的 sourcefile（即使它们不是 entrypoint 候选）
    // 根因：继承方法的 sourcefile 指向基类文件，子类覆盖方法的 sourcefile 指向子类文件；
    // triggerAtMemberAccess 在子类文件中遇到 self.kwargs 时需要 cbvSourceFiles 包含子类文件路径
    for (const [, value] of Object.entries(clsSymVal.value) as [string, any][]) {
      if (value.vtype !== 'fclos') continue
      const sf: string | undefined = value?.ast?.fdef?.loc?.sourcefile
      if (!sf) continue
      this.cbvSourceFiles.add(toPosixPath(sf))
    }
    // 为每个 entrypoint 形参打 source：
    // - targetSrcName 命中：所有 URL 路径参数按命名形参模型打 source
    // - request：Django CBV 的 HTTP 请求对象
    // - **kwargs / 名为 'kwargs' 的形参：Django CBV 运行时 URL 路径参数实际通过
    //   as_view 闭包 self.kwargs = kwargs 落入实例属性，命名形参模型失配，需以
    //   **kwargs 为载体打 source
    const targetNameSet = new Set(targetSrcName)
    for (const ep of entrypoints as any[]) {
      const parameters = Array.isArray(ep.ast?.fdef?.parameters) ? ep.ast.fdef.parameters : []
      for (const param of parameters) {
        const paramName: string | undefined = param?.id?.name
        if (!paramName) continue
        const isVarkw = param?._meta?.varkw === true || paramName === 'kwargs'
        const shouldMark = targetNameSet.has(paramName) || paramName === 'request' || isVarkw
        if (!shouldMark) continue
        this.sourceScope.value.push({
          path: paramName,
          kind: 'PYTHON_INPUT',
          scopeFile: extractRelativePath(param?.loc?.sourcefile, Config.maindir),
          scopeFunc: ep.ast?.fdef?.id?.name,
          locStart: param?.loc?.start?.line,
          locEnd: param?.loc?.end?.line,
        })
      }
      const entryPoint = completeEntryPoint(ep)
      if (ep.decorators?.length > 0) {
        entryPoint.skipDecorators = true
      }
      analyzer.entryPoints.push(entryPoint)
    }
  }

  /**
   * Django CBV 实例属性 source 注入：
   * 当 MemberAccess 为 self.kwargs / self.args，且宿主文件属于已识别的 CBV 类源文件时，
   * 将其返回值标记为 PYTHON_INPUT source。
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
    const sf: string | undefined = node?.loc?.sourcefile
    if (!sf || !this.cbvSourceFiles.has(toPosixPath(sf))) return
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
   *
   * @param elementGroups
   * @param node
   */
  extractElementsFromNode(elementGroups: any[], node: ASTObject | null): void {
    if (!node) return
    if (node.type === 'ObjectExpression' && node.properties) {
      elementGroups.push(...(node.properties.map((prop: any) => prop.value).filter(Boolean) as ASTObject[]))
    } else if (node.type === 'BinaryExpression') {
      // 处理 urlpatterns = [] + [...]
      this.extractElementsFromNode(elementGroups, node.left || null)
      this.extractElementsFromNode(elementGroups, node.right || null)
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

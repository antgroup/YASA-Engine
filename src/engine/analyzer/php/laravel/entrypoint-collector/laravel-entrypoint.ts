/**
 * Laravel 框架 entrypoint 与 source 采集器
 *
 * 支持以下 Laravel 路由与控制器模式：
 * 1. Route::* 静态调用与 $router->* 实例调用（支持链式 prefix / namespace / controller / group 嵌套）：
 *    - 数组回调：[UserController::class, 'search']
 *    - 关联动作数组：['uses' => 'MediaController@index', ...] / ['uses' => 'MoveMediaController']
 *    - 字符串回调：'UserController@runCmd' / 'Admin\UserController@exec'
 *    - Route::controller(OrderController::class)->group(...) 中的短方法名 'show'
 *    - 单动作控制器：ShowProfileController::class（映射到 __invoke）
 *    - 闭包路由：Route::get('/ping', function (Request $request) { ... })
 *    - 资源路由：Route::resource / Route::apiResource（映射到 CRUD 方法）
 * 2. FormRequest 子类继承链识别（FormRequest / BaseFormRequest 等）。
 * 3. Laravel 控制器兜底（仅在检测到 Laravel 项目特征时启用）：
 *    - 扫描 Controller 子类的 public 方法（包含 0 参方法与 __invoke），与路由结果去重。
 */
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger = require('../../../../../util/logger')(__filename)
const {
  buildClassInheritanceMap,
  isControllerClass,
  EXCLUDED_METHODS,
} = require('../../sparta/entrypoint-collector/sparta-default-entrypoint')

/** Laravel HTTP 路由注册方法（handler 在第 2 个参数） */
const ROUTE_HTTP_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'any'])

/** Laravel 路由链式修饰方法 */
const ROUTE_CHAIN_MODIFIERS = new Set([
  'prefix',
  'namespace',
  'controller',
  'middleware',
  'name',
  'as',
  'domain',
  'where',
  'withoutMiddleware',
])

/** Laravel 路由根特征方法 */
const ROUTE_SPECIAL_METHODS = new Set(['match', 'resource', 'apiResource', 'fallback', 'group'])

/** Laravel 资源路由默认方法 */
const RESOURCE_METHODS = ['index', 'create', 'store', 'show', 'edit', 'update', 'destroy']
const API_RESOURCE_METHODS = ['index', 'store', 'show', 'update', 'destroy']

/** FormRequest 基类标识 */
const FORM_REQUEST_BASE_NAMES = new Set(['FormRequest', 'BaseFormRequest'])

/** Laravel 中允许作为单动作控制器入口的魔术方法 */
const LARAVEL_EXCLUDED_METHODS = new Set(Array.from(EXCLUDED_METHODS).filter((m) => m !== '__invoke'))
const LARAVEL_DI_METHODS = new Set(['setinstance', 'getinstance', 'middleware'])

interface ClassCandidate {
  className: string
  namespace: string
  classVal: any
  filePath: string
}

interface RouteGroupContext {
  prefix: string
  namespace: string
  controller: string | null
}

interface RouteCollectorState {
  analyzer: any
  modClos: any
  routeFilePath: string
  classLookup: Map<string, ClassCandidate[]>
  entryPoints: any[]
  seen: Set<string>
}

interface LaravelReturnSourceRule {
  fsig: string
  calleeType?: '*'
  values: ['0']
  scopeFile: 'all'
  scopeFunc: 'all'
}

/**
 * 递归遍历 AST，查找满足条件的节点
 * @param node 当前 AST 节点
 * @param visitor 节点访问回调
 * @param visited 已访问节点集合（防止循环引用）
 * @returns {void}
 */
function walkAst(node: any, visitor: (n: any) => void, visited = new Set<any>()): void {
  if (!node || typeof node !== 'object' || visited.has(node)) return
  visited.add(node)

  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visitor, visited)
    return
  }

  if (typeof node.type === 'string') {
    visitor(node)
  }

  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    const val = node[key]
    if (val && typeof val === 'object') {
      walkAst(val, visitor, visited)
    }
  }
}

/**
 * 判断调用节点是否为 Laravel 路由对象调用（Route::* 或 $router->*）
 * @param callNode CallExpression 节点
 * @returns {boolean} 是否匹配路由调用
 */
function isRouteCalleeObject(callNode: any): boolean {
  if (callNode?.type !== 'CallExpression' || callNode.callee?.type !== 'MemberAccess') return false
  const obj = callNode.callee.object
  if (obj?.type !== 'Identifier') return false
  const isStatic = Boolean(callNode.callee._meta?.isStatic)
  return (obj.name === 'Route' && isStatic) || (obj.name === 'router' && !isStatic)
}

/**
 * 判断单个 AST 节点是否包含 Laravel 项目特征
 * @param node AST 节点
 * @returns {boolean} 是否命中 Laravel 特征
 */
function isLaravelFeatureNode(node: any): boolean {
  if (node.type === 'ImportExpression' && typeof node.from?.value === 'string') {
    return node.from.value.replace(/^\\+/, '').startsWith('Illuminate\\')
  }
  if (!isRouteCalleeObject(node)) return false
  const method = node.callee?.property?.name
  return ROUTE_HTTP_VERBS.has(method) || ROUTE_CHAIN_MODIFIERS.has(method) || ROUTE_SPECIAL_METHODS.has(method)
}

/**
 * 判断模块集合是否包含 Laravel 特征
 * @param moduleScopes PhpAnalyzer 的 moduleScopes
 * @returns {boolean} 是否为 Laravel 项目
 */
function isLaravelProject(moduleScopes: Map<string, any>): boolean {
  for (const [filename, modClos] of moduleScopes) {
    const normPath = filename.replace(/\\/g, '/').toLowerCase()
    if (/\/routes\/(web|api|console|channels)\.php$/.test(normPath)) return true
    const rootAst = modClos?.ast?.node || modClos?.ast
    if (!rootAst) continue

    let detected = false
    walkAst(rootAst, (n: any) => {
      if (!detected && isLaravelFeatureNode(n)) detected = true
    })
    if (detected) return true
  }
  return false
}

/**
 * 从文件路径推断粗略命名空间（用于多同名 Controller 消歧）
 * @param filePath 相对文件路径
 * @returns {string} 归一化后的路径命名空间
 */
function inferNamespaceFromPath(filePath: string): string {
  const norm = filePath.replace(/\\/g, '/').replace(/\.php$/i, '')
  const parts = norm.split('/').filter(Boolean)
  return parts.length <= 1 ? '' : parts.slice(0, -1).join('\\')
}

/**
 * 从类引用节点提取规范化类名（保留命名空间前缀便于消歧）
 * @param node AST 节点
 * @returns {string | null} 类名字符串或 null
 */
function extractClassRef(node: any): string | null {
  if (!node) return null
  if (
    node.type === 'MemberAccess' &&
    node.property?.name === 'class' &&
    node.object?.type === 'Identifier' &&
    node.object?.name
  ) {
    return String(node.object.name).replace(/^\\+/, '')
  }
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value.replace(/^\\+/, '')
  }
  return null
}

/**
 * 取类名的短名称
 * @param classRef 完整或短类名
 * @returns {string} 短类名
 */
function toShortClassName(classRef: string): string {
  const clean = classRef.replace(/^\\+/, '')
  return clean.includes('\\') ? clean.split('\\').pop() || clean : clean
}

/**
 * 构建短类名 → ClassCandidate[] 索引表，避免不同命名空间下的同名 Controller 互相覆盖
 * @param moduleScopes PhpAnalyzer 的 moduleScopes
 * @param dir 项目根目录
 * @returns {Map<string, ClassCandidate[]>} 类名索引表
 */
function buildClassLookup(moduleScopes: Map<string, any>, dir: string): Map<string, ClassCandidate[]> {
  const map = new Map<string, ClassCandidate[]>()
  for (const [filename, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    const shortFileName = extractRelativePath(filename, dir)
    const ns = inferNamespaceFromPath(shortFileName)

    for (const key of Object.keys(modClos.value)) {
      const classVal = modClos.value[key]
      const cdef = classVal?.ast?.cdef
      const className = cdef?.type === 'ClassDefinition' ? cdef.id?.name : null
      if (!className) continue

      const list = map.get(className) || []
      list.push({ className, namespace: ns, classVal, filePath: shortFileName })
      map.set(className, list)
    }
  }
  return map
}

/**
 * 递归检查 className 是否直接或间接继承自 FormRequest
 * @param className 类名
 * @param inheritanceMap 类继承关系表
 * @param visited 已访问集合
 * @returns {boolean} 是否为 FormRequest 子类
 */
function isFormRequestClass(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited = new Set<string>()
): boolean {
  const shortName = toShortClassName(className)
  if (FORM_REQUEST_BASE_NAMES.has(shortName)) return true
  if (visited.has(shortName) || visited.size >= 10) return false
  visited.add(shortName)

  const parents = inheritanceMap.get(shortName)
  if (!parents) return false
  for (const parent of parents) {
    if (isFormRequestClass(parent, inheritanceMap, visited)) return true
  }
  return false
}

/**
 * 收集项目中所有继承自 FormRequest 的自定义请求子类名
 * @param moduleScopes PhpAnalyzer 的 moduleScopes
 * @param inheritanceMap 类继承关系表
 * @returns {Set<string>} FormRequest 子类名集合
 */
function collectFormRequestClasses(
  moduleScopes: Map<string, any>,
  inheritanceMap: Map<string, Set<string>>
): Set<string> {
  const result = new Set<string>(['Request', 'FormRequest'])
  for (const [, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    for (const key of Object.keys(modClos.value)) {
      const cdef = modClos.value[key]?.ast?.cdef
      const className = cdef?.type === 'ClassDefinition' ? cdef.id?.name : null
      if (className && isFormRequestClass(className, inheritanceMap)) {
        result.add(className)
      }
    }
  }
  return result
}

/**
 * 判断修饰符列表中是否包含非公开或抽象关键字
 * @param modifiers 方法修饰符列表
 * @returns {boolean} 是否为非公开或抽象方法
 */
function hasNonPublicModifier(modifiers: any[]): boolean {
  for (const m of modifiers) {
    const kw = typeof m === 'string' ? m : m?.name || m?.value || m?.kind
    if (!kw) continue
    const lower = String(kw).toLowerCase()
    if (lower === 'private' || lower === 'protected' || lower === 'abstract') return true
  }
  return false
}

/**
 * 判断类方法是否为合法 Laravel public action（允许 0 参和 __invoke）
 * @param funcDef FunctionDefinition 节点
 * @returns {boolean} 是否为合法 action 方法
 */
function isLaravelActionMethod(funcDef: any): boolean {
  const name = funcDef.id?.name
  if (!name || LARAVEL_EXCLUDED_METHODS.has(name)) return false
  if (LARAVEL_DI_METHODS.has(name.toLowerCase())) return false
  return !hasNonPublicModifier(funcDef.modifiers || [])
}

/**
 * 构造并添加去重后的 EntryPoint
 * @param state 采集器状态
 * @param fclos 函数符号闭包
 * @param filePath 文件路径
 * @param functionName 函数名
 * @returns {void}
 */
function pushUniqueEntryPoint(state: RouteCollectorState, fclos: any, filePath: string, functionName: string): void {
  if (!fclos || fclos.vtype !== 'fclos') return
  const line = fclos.ast?.fdef?.loc?.start?.line ?? ''
  const key = `${filePath}::${functionName}::${line}`
  if (state.seen.has(key)) return
  state.seen.add(key)

  const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  ep.scopeVal = fclos.parent
  ep.argValues = []
  ep.functionName = functionName
  ep.filePath = filePath
  ep.attribute = 'LaravelHTTP'
  ep.packageName = undefined
  ep.entryPointSymVal = fclos
  state.entryPoints.push(ep)
}

/**
 * 在候选类中按命名空间与路由文件模块目录优先匹配拥有指定方法的 Controller
 * @param candidates 同名类候选列表
 * @param methodName 目标方法名
 * @param groupNs 当前路由组命名空间
 * @param routeFilePath 路由文件路径
 * @returns {ClassCandidate[]} 匹配的候选列表
 */
function selectMatchingCandidates(
  candidates: ClassCandidate[],
  methodName: string,
  groupNs: string,
  routeFilePath: string
): ClassCandidate[] {
  const withMethod = candidates.filter((c) => c.classVal.value?.[methodName]?.vtype === 'fclos')
  if (withMethod.length <= 1) return withMethod

  const normGroupNs = groupNs.replace(/^\\+|\\+$/g, '').toLowerCase()
  if (normGroupNs) {
    const nsMatched = withMethod.filter((c) => c.namespace.toLowerCase().includes(normGroupNs))
    if (nsMatched.length > 0) return nsMatched
  }

  const routeModule = routeFilePath.replace(/\\/g, '/').split('/').slice(0, 3).join('/').toLowerCase()
  const moduleMatched = withMethod.filter((c) => c.filePath.replace(/\\/g, '/').toLowerCase().startsWith(routeModule))
  return moduleMatched.length > 0 ? moduleMatched : withMethod
}

/**
 * 将类引用和方法名解析为 EntryPoint
 * @param state 采集器状态
 * @param classRef 类引用（可含命名空间）
 * @param methodName 方法名
 * @param ctx 路由组上下文
 * @returns {void}
 */
function addControllerMethodEntryPoints(
  state: RouteCollectorState,
  classRef: string,
  methodName: string,
  ctx: RouteGroupContext
): void {
  const shortClass = toShortClassName(classRef)
  const candidates = state.classLookup.get(shortClass)
  if (!candidates || candidates.length === 0) return

  const explicitNs = classRef.includes('\\') ? classRef.slice(0, classRef.lastIndexOf('\\')) : ''
  const combinedNs = explicitNs || ctx.namespace
  const matched = selectMatchingCandidates(candidates, methodName, combinedNs, state.routeFilePath)
  for (const target of matched) {
    pushUniqueEntryPoint(state, target.classVal.value[methodName], target.filePath, methodName)
  }
}

/**
 * 从 ObjectExpression 关联数组中按键名提取字面量值
 * @param objNode ObjectExpression 节点
 * @param keyName 目标键名
 * @returns {any} 对应值的 AST 节点或 null
 */
function getAssocPropertyValue(objNode: any, keyName: string): any {
  if (objNode?.type !== 'ObjectExpression' || !Array.isArray(objNode.properties)) return null
  for (const prop of objNode.properties) {
    const k = prop?.key?.type === 'Literal' ? String(prop.key.value) : prop?.key?.name
    if (k === keyName) return prop.value
  }
  return null
}

/**
 * 解析字符串形式 handler：'Controller@method'、单动作控制器 'MoveMediaController' 或 controller group 下的 'show'
 * @param rawStr 字符串字面量
 * @param state 采集器状态
 * @param ctx 路由组上下文
 * @returns {void}
 */
function resolveStringHandler(rawStr: string, state: RouteCollectorState, ctx: RouteGroupContext): void {
  if (rawStr.includes('@')) {
    const [rawClass, methodName] = rawStr.split('@')
    if (rawClass && methodName) {
      addControllerMethodEntryPoints(state, rawClass, methodName, ctx)
    }
    return
  }
  if (ctx.controller) {
    addControllerMethodEntryPoints(state, ctx.controller, rawStr, ctx)
    return
  }
  addControllerMethodEntryPoints(state, rawStr, '__invoke', ctx)
}

/**
 * 解析数组/关联数组形式 handler（[Controller::class, 'method'] 或 ['uses' => '...']）
 * @param handlerNode ObjectExpression 节点
 * @param state 采集器状态
 * @param ctx 路由组上下文
 * @returns {void}
 */
function resolveObjectHandler(handlerNode: any, state: RouteCollectorState, ctx: RouteGroupContext): void {
  const usesNode = getAssocPropertyValue(handlerNode, 'uses')
  if (usesNode) {
    if (usesNode.type === 'Literal' && typeof usesNode.value === 'string') {
      resolveStringHandler(usesNode.value, state, ctx)
    } else {
      const ref = extractClassRef(usesNode)
      if (ref) addControllerMethodEntryPoints(state, ref, '__invoke', ctx)
    }
    return
  }
  const props = handlerNode.properties
  if (!Array.isArray(props) || props.length < 2) return
  const classRef = extractClassRef(props[0]?.value)
  const methodNode = props[1]?.value
  const methodName = methodNode?.type === 'Literal' ? String(methodNode.value) : null
  if (classRef && methodName) addControllerMethodEntryPoints(state, classRef, methodName, ctx)
}

/**
 * 解析 Laravel 路由 handler 节点
 * @param handlerNode handler AST 节点
 * @param routeMethod 路由方法名
 * @param state 采集器状态
 * @param ctx 路由组上下文
 * @returns {void}
 */
function resolveRouteHandler(
  handlerNode: any,
  routeMethod: string,
  state: RouteCollectorState,
  ctx: RouteGroupContext
): void {
  if (!handlerNode) return

  if (handlerNode.type === 'FunctionDefinition') {
    const line = handlerNode.loc?.start?.line ?? 0
    const fnName = handlerNode.id?.name || `laravel_route_closure_L${line}`
    pushUniqueEntryPoint(state, state.analyzer.createFuncScope(handlerNode, state.modClos), state.routeFilePath, fnName)
    return
  }

  if (routeMethod === 'resource' || routeMethod === 'apiResource') {
    const classRef = extractClassRef(handlerNode)
    if (!classRef) return
    const methods = routeMethod === 'apiResource' ? API_RESOURCE_METHODS : RESOURCE_METHODS
    for (const m of methods) addControllerMethodEntryPoints(state, classRef, m, ctx)
    return
  }

  if (handlerNode.type === 'ObjectExpression') {
    resolveObjectHandler(handlerNode, state, ctx)
    return
  }

  if (handlerNode.type === 'Literal' && typeof handlerNode.value === 'string') {
    resolveStringHandler(handlerNode.value, state, ctx)
    return
  }

  const invokableRef = extractClassRef(handlerNode)
  if (invokableRef) addControllerMethodEntryPoints(state, invokableRef, '__invoke', ctx)
}

/**
 * 合并父子 RouteGroupContext
 * @param base 父级上下文
 * @param patch 子级增量属性
 * @returns {RouteGroupContext} 合并后的新上下文
 */
function mergeRouteContext(base: RouteGroupContext, patch: Partial<RouteGroupContext>): RouteGroupContext {
  const joinPath = (a: string, b?: string): string =>
    [a, b || '']
      .map((s) => s.replace(/^\/+|\/+$/g, ''))
      .filter(Boolean)
      .join('/')
  const joinNs = (a: string, b?: string): string =>
    [a, b || '']
      .map((s) => s.replace(/^\\+|\\+$/g, ''))
      .filter(Boolean)
      .join('\\')
  return {
    prefix: joinPath(base.prefix, patch.prefix),
    namespace: joinNs(base.namespace, patch.namespace),
    controller: patch.controller !== undefined ? patch.controller : base.controller,
  }
}

/**
 * 将单个路由链式修饰步骤合入上下文补丁
 * @param patch 上下文补丁对象
 * @param step 链式调用步骤
 * @param step.method 链式修饰方法名
 * @param step.args 链式修饰参数列表
 * @returns {void}
 */
function applyChainStepToPatch(patch: Partial<RouteGroupContext>, step: { method: string; args: any[] }): void {
  const firstArg = step.args[0]
  if (step.method === 'prefix' && firstArg?.type === 'Literal') {
    patch.prefix = String(firstArg.value)
  } else if (step.method === 'namespace' && firstArg?.type === 'Literal') {
    patch.namespace = String(firstArg.value)
  } else if (step.method === 'controller') {
    patch.controller = extractClassRef(firstArg)
  }
}

/**
 * 从链式路由表达式中提取根路由调用及链上的 prefix/namespace/controller 修饰
 * @param callNode 链尾 CallExpression（如 Route::prefix('admin')->namespace('Admin')->group(...)）
 * @returns {object | null} 若为路由链则返回链信息，否则返回 null
 */
function unwrapRouteChain(callNode: any): { method: string; args: any[]; patch: Partial<RouteGroupContext> } | null {
  if (callNode?.type !== 'CallExpression' || callNode.callee?.type !== 'MemberAccess') return null
  const terminalMethod = callNode.callee.property?.name
  if (!terminalMethod) return null

  const chain: Array<{ method: string; args: any[] }> = []
  let curr: any = callNode
  let isRouteRoot = false

  while (curr?.type === 'CallExpression' && curr.callee?.type === 'MemberAccess') {
    chain.unshift({ method: curr.callee.property?.name, args: curr.arguments || [] })
    if (isRouteCalleeObject(curr)) {
      isRouteRoot = true
      break
    }
    curr = curr.callee.object
  }
  if (!isRouteRoot) return null

  const patch: Partial<RouteGroupContext> = {}
  for (let i = 0; i < chain.length - 1; i++) {
    applyChainStepToPatch(patch, chain[i])
  }
  return { method: terminalMethod, args: callNode.arguments || [], patch }
}

/**
 * 从 group([...], fn) 的数组参数提取 prefix / namespace / controller
 * @param attrNode group 第一参数（ObjectExpression）
 * @returns {Partial<RouteGroupContext>} 上下文补丁
 */
function extractGroupArrayPatch(attrNode: any): Partial<RouteGroupContext> {
  const patch: Partial<RouteGroupContext> = {}
  const prefixVal = getAssocPropertyValue(attrNode, 'prefix')
  if (prefixVal?.type === 'Literal') patch.prefix = String(prefixVal.value)

  const nsVal = getAssocPropertyValue(attrNode, 'namespace')
  if (nsVal?.type === 'Literal') patch.namespace = String(nsVal.value)

  const ctrlRef = extractClassRef(getAssocPropertyValue(attrNode, 'controller'))
  if (ctrlRef) patch.controller = ctrlRef
  return patch
}

/**
 * 分发单个直接路由注册调用（get/post/match/fallback/resource/apiResource）
 * @param method 路由方法名
 * @param args 参数列表
 * @param state 采集器状态
 * @param ctx 路由组上下文
 * @returns {boolean} 是否命中直接路由注册
 */
function dispatchDirectRouteCall(
  method: string,
  args: any[],
  state: RouteCollectorState,
  ctx: RouteGroupContext
): boolean {
  if ((ROUTE_HTTP_VERBS.has(method) || method === 'resource' || method === 'apiResource') && args.length >= 2) {
    resolveRouteHandler(args[1], method, state, ctx)
    return true
  }
  if (method === 'match' && args.length >= 3) {
    resolveRouteHandler(args[2], method, state, ctx)
    return true
  }
  if (method === 'fallback' && args.length >= 1) {
    resolveRouteHandler(args[0], method, state, ctx)
    return true
  }
  return false
}

/**
 * 解析 group 调用参数并返回需要递归遍历的闭包体与子上下文
 * @param args group 参数列表
 * @param baseCtx 已合并链式修饰的上下文
 * @returns {object | null} 子闭包体与子上下文，无法解析时返回 null
 */
function resolveRouteGroupBody(
  args: any[],
  baseCtx: RouteGroupContext
): { body: any; childCtx: RouteGroupContext } | null {
  if (args.length === 1 && args[0]?.type === 'FunctionDefinition') {
    return { body: args[0].body, childCtx: baseCtx }
  }
  if (args.length >= 2 && args[1]?.type === 'FunctionDefinition') {
    return { body: args[1].body, childCtx: mergeRouteContext(baseCtx, extractGroupArrayPatch(args[0])) }
  }
  return null
}

/**
 * 尝试把当前节点作为路由链（group 或直接路由注册）处理
 * @param node 当前 AST 节点
 * @param state 采集器状态
 * @param ctx 当前路由组上下文
 * @param visitGroupBody 递归遍历分组闭包体的回调
 * @returns {boolean} 已作为路由链消费则返回 true
 */
function tryHandleRouteCallNode(
  node: any,
  state: RouteCollectorState,
  ctx: RouteGroupContext,
  visitGroupBody: (body: any, childCtx: RouteGroupContext) => void
): boolean {
  if (node.type !== 'CallExpression') return false
  const chainInfo = unwrapRouteChain(node)
  if (!chainInfo) return false

  const mergedCtx = mergeRouteContext(ctx, chainInfo.patch)
  if (chainInfo.method === 'group') {
    const groupTarget = resolveRouteGroupBody(chainInfo.args, mergedCtx)
    if (groupTarget) visitGroupBody(groupTarget.body, groupTarget.childCtx)
    return true
  }
  return dispatchDirectRouteCall(chainInfo.method, chainInfo.args, state, mergedCtx)
}

/**
 * 遍历语句块/AST 并维护 RouteGroupContext 栈，解析嵌套的 Route::group 与路由注册
 * @param node 当前 AST 节点
 * @param state 采集器状态
 * @param ctx 当前路由组上下文
 * @param visited 已访问节点集合
 * @returns {void}
 */
function collectRoutesWithContext(
  node: any,
  state: RouteCollectorState,
  ctx: RouteGroupContext,
  visited = new Set<any>()
): void {
  if (!node || typeof node !== 'object' || visited.has(node)) return
  visited.add(node)

  if (Array.isArray(node)) {
    for (const item of node) collectRoutesWithContext(item, state, ctx, visited)
    return
  }

  const handled = tryHandleRouteCallNode(node, state, ctx, (body, childCtx) => {
    collectRoutesWithContext(body, state, childCtx, visited)
  })
  if (handled) return

  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    const val = node[key]
    if (val && typeof val === 'object') collectRoutesWithContext(val, state, ctx, visited)
  }
}

/**
 * 从单个 Controller 类体中采集 public action 方法
 * @param classVal 类符号值
 * @param shortFileName 相对文件路径
 * @param state 采集器状态
 * @returns {void}
 */
function collectControllerClassMethods(classVal: any, shortFileName: string, state: RouteCollectorState): void {
  const cdef = classVal?.ast?.cdef
  const body = Array.isArray(cdef?.body) ? cdef.body : cdef?.body?.body
  if (!body) return
  for (const member of body) {
    if (member.type !== 'FunctionDefinition' || !isLaravelActionMethod(member)) continue
    const methodName = member.id.name
    pushUniqueEntryPoint(state, classVal.value?.[methodName], shortFileName, methodName)
  }
}

/**
 * 阶段 2 兜底：扫描 Laravel Controller 子类的 public 方法（含 0 参方法与 __invoke），排除 FormRequest 子类
 * @param moduleScopes PhpAnalyzer 的 moduleScopes
 * @param dir 项目根目录
 * @param inheritanceMap 类继承关系表
 * @param formRequestClasses FormRequest 子类集合
 * @param state 采集器状态
 * @returns {void}
 */
function collectLaravelControllerFallback(
  moduleScopes: Map<string, any>,
  dir: string,
  inheritanceMap: Map<string, Set<string>>,
  formRequestClasses: Set<string>,
  state: RouteCollectorState
): void {
  for (const [filename, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    const shortFileName = extractRelativePath(filename, dir)
    for (const key of Object.keys(modClos.value)) {
      const classVal = modClos.value[key]
      const cdef = classVal?.ast?.cdef
      const className = cdef?.type === 'ClassDefinition' ? cdef.id?.name : null
      if (!className || formRequestClasses.has(className)) continue
      if (!isControllerClass(className, inheritanceMap)) continue
      const lowerName = className.toLowerCase()
      if (lowerName === 'basecontroller' || lowerName === 'controller') continue
      collectControllerClassMethods(classVal, shortFileName, state)
    }
  }
}

/**
 * 采集 Laravel 路由与 Controller entrypoints
 * @param analyzer PhpAnalyzer 实例
 * @param dir 项目根目录
 * @returns {object} 包含 isLaravel 标识、entryPoints 与 formRequestClasses 的采集结果
 */
function findLaravelEntryPoints(
  analyzer: any,
  dir: string
): { isLaravel: boolean; entryPoints: any[]; formRequestClasses: Set<string> } {
  const entryPoints: any[] = []
  const moduleScopes: Map<string, any> = analyzer.moduleScopes || new Map()
  if (moduleScopes.size === 0 || !isLaravelProject(moduleScopes)) {
    return { isLaravel: false, entryPoints, formRequestClasses: new Set<string>() }
  }

  const classLookup = buildClassLookup(moduleScopes, dir)
  const inheritanceMap = buildClassInheritanceMap(moduleScopes)
  const formRequestClasses = collectFormRequestClasses(moduleScopes, inheritanceMap)
  const sharedState: RouteCollectorState = {
    analyzer,
    modClos: null,
    routeFilePath: '',
    classLookup,
    entryPoints,
    seen: new Set<string>(),
  }

  const emptyCtx: RouteGroupContext = { prefix: '', namespace: '', controller: null }
  for (const [filename, modClos] of moduleScopes) {
    const rootAst = modClos?.ast?.node || modClos?.ast
    if (!rootAst) continue
    sharedState.modClos = modClos
    sharedState.routeFilePath = extractRelativePath(filename, dir)
    collectRoutesWithContext(rootAst, sharedState, emptyCtx)
  }

  collectLaravelControllerFallback(moduleScopes, dir, inheritanceMap, formRequestClasses, sharedState)

  logger.info(
    `[LaravelEntrypoint] 发现 ${entryPoints.length} 个 Laravel HTTP entrypoints（FormRequest 类 ${formRequestClasses.size} 个）`
  )
  return { isLaravel: true, entryPoints, formRequestClasses }
}

/**
 * Laravel 框架专用 Request / FormRequest source 列表（仅在检测到 Laravel 项目时注入）
 * 注意：不将 all/get/only 等泛型方法设为 calleeType='*'，避免误伤 Eloquent User::all() 等查询；
 * 控制器入参 $request / FormRequest 子类本身已标为污点，调用其方法会自动继承污点。
 * @returns {object} Laravel 返回值 source 配置对象
 */
function getLaravelSourceList(): { selfCollectFuncCallReturnValueTaintSource: LaravelReturnSourceRule[] } {
  const laravelRequestGetters = [
    'query',
    'post',
    'header',
    'cookie',
    'getContent',
    'file',
    'allFiles',
    'validated',
    'safe',
  ]
  return {
    selfCollectFuncCallReturnValueTaintSource: [
      { fsig: 'request', values: ['0'], scopeFile: 'all', scopeFunc: 'all' },
      ...laravelRequestGetters.map(
        (fsig): LaravelReturnSourceRule => ({
          fsig,
          calleeType: '*',
          values: ['0'],
          scopeFile: 'all',
          scopeFunc: 'all',
        })
      ),
    ],
  }
}

module.exports = {
  findLaravelEntryPoints,
  getLaravelSourceList,
  isLaravelProject,
  isLaravelActionMethod,
  isFormRequestClass,
  collectFormRequestClasses,
}

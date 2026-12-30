const fs = require('fs')
const path = require('path')
const fg = require('fast-glob')
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const config = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')
const {
  LANGCHAIN_CALLBACK_BASE_NAMES,
  LANGCHAIN_CALLBACK_LIFECYCLE_METHODS,
  LANGCHAIN_CHAIN_BASE_NAMES,
  LANGCHAIN_CHAIN_LIFECYCLE_METHODS,
  LANGCHAIN_IGNORED_PARAM_NAMES,
  LANGCHAIN_PACKAGE_PREFIXES,
  LANGCHAIN_RUNNABLE_BASE_NAMES,
  LANGCHAIN_RUNNABLE_LIFECYCLE_METHODS,
  LANGCHAIN_TOOL_BASE_NAMES,
  LANGCHAIN_TOOL_LIFECYCLE_METHODS,
  asRecord,
  collectLangChainImportsFromBody,
  getAstQualifiedName,
  getStringField,
  markLangChainFile,
  registerLangChainFileImports,
  resetLangChainRegistry,
} = require('../langchain-common')

type LangChainClassKind = 'tool' | 'chain' | 'runnable' | 'callback'

interface ClassInfo {
  className: string
  moduleName: string
  filename: string
  node: Record<string, unknown>
  bases: string[]
  imports: Map<string, string>
}

interface LangChainCollectorResult {
  langChainEntryPointArray: unknown[]
  langChainEntryPointSourceArray: unknown[]
}

/**
 * 规范化 Python 模块名，去除前导点号与文件后缀
 * @param value 原始路径或模块名
 * @returns {string} 规范化模块名
 */
function normalizeModuleName(value: string): string {
  return value.replace(/^\.+/, '').replace(/^\/+/, '').replace(/\.py$/, '').replace(/[\\/]/g, '.')
}

/**
 * 根据文件绝对路径计算项目相对模块名
 * @param filename 文件路径
 * @param dir 项目根目录
 * @returns {string} 模块名
 */
function moduleNameFromFilename(filename: string, dir: string): string {
  const relative = extractRelativePath(filename, dir) || path.relative(dir, filename)
  const withoutExt = normalizeModuleName(relative.replace(/\.py$/, ''))
  return withoutExt.endsWith('.__init__') ? withoutExt.slice(0, -'.__init__'.length) : withoutExt
}

/**
 * 检测项目依赖清单是否声明了 LangChain 生态依赖
 * @param dir 项目根目录
 * @returns {boolean} 是否检测到 LangChain 依赖
 */
function hasLangChainDependency(dir: string): boolean {
  if (!dir) return false
  const depFiles = fg.sync(
    ['**/requirements*.txt', '**/pyproject.toml', '**/setup.py', '**/setup.cfg', '**/Pipfile', '**/poetry.lock'],
    {
      cwd: dir,
      absolute: true,
      dot: true,
      ignore: ['**/node_modules/**', '**/.git/**', '**/dist/**', '**/build/**'],
    }
  ) as string[]
  for (const file of depFiles) {
    try {
      const content = fs.readFileSync(file, 'utf8').toLowerCase()
      if (
        LANGCHAIN_PACKAGE_PREFIXES.some(
          (pkg: string) => content.includes(pkg.replace(/_/g, '-')) || content.includes(pkg)
        )
      ) {
        return true
      }
    } catch (_err) {
      // 忽略无法读取的依赖文件，依赖 AST 导入证据兜底
    }
  }
  return false
}

/**
 * 从单个文件 AST 中索引类定义信息
 * @param filename 绝对路径
 * @param body 文件 AST 语句列表
 * @param imports 文件 LangChain 导入表
 * @param dir 项目根目录
 * @param classIndex 输出类索引
 */
function indexClassesInFile(
  filename: string,
  body: unknown[],
  imports: Map<string, string>,
  dir: string,
  classIndex: Map<string, ClassInfo>
): void {
  const moduleName = moduleNameFromFilename(filename, dir)
  for (const node of body) {
    const rec = asRecord(node)
    const className = getStringField(rec?.id, 'name')
    if (rec?.type !== 'ClassDefinition' || !className) continue
    const supers = Array.isArray(rec.supers) ? rec.supers : []
    const bases = supers
      .map((base: unknown) => getAstQualifiedName(base))
      .filter((b: string | undefined): b is string => Boolean(b))
    classIndex.set(`${moduleName}.${className}`, {
      className,
      moduleName,
      filename,
      node: rec,
      bases,
      imports,
    })
  }
}

/**
 * 收集全项目所有类的定义信息与所属文件 LangChain 导入表
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 项目根目录
 * @returns {{ classIndex: Map<string, ClassInfo>; fileImportMap: Map<string, Map<string, string>> }} 类索引与导入表
 */
function indexProjectClassesAndImports(
  filenameAstObj: Record<string, any>,
  dir: string
): {
  classIndex: Map<string, ClassInfo>
  fileImportMap: Map<string, Map<string, string>>
} {
  const classIndex = new Map<string, ClassInfo>()
  const fileImportMap = new Map<string, Map<string, string>>()

  for (const filename in filenameAstObj) {
    if (!Object.prototype.hasOwnProperty.call(filenameAstObj, filename)) continue
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) continue
    const imports = collectLangChainImportsFromBody(body)
    fileImportMap.set(filename, imports)
    if (imports.size > 0) {
      registerLangChainFileImports(filename, imports)
      const rel = extractRelativePath(filename, dir)
      if (rel) registerLangChainFileImports(rel, imports)
    }
    indexClassesInFile(filename, body, imports, dir, classIndex)
  }
  return { classIndex, fileImportMap }
}

/**
 * 判断基类名称是否直接指向指定集合中的 LangChain 基类
 * @param info 当前类信息
 * @param base 基类写法
 * @param expectedBases 目标基类名集合
 * @returns {boolean} 是否匹配
 */
function isDirectLangChainBase(info: ClassInfo, base: string, expectedBases: Set<string>): boolean {
  const parts = base.split('.')
  const rootCanonical = info.imports.get(parts[0])
  if (!rootCanonical) return false
  const fullCanonical = parts.length > 1 ? `${rootCanonical}.${parts.slice(1).join('.')}` : rootCanonical
  const shortName = fullCanonical.split('.').pop() || ''
  return expectedBases.has(shortName)
}

/**
 * 按模块名和短类名在项目类索引中查找父类定义
 * @param classIndex 项目类索引
 * @param moduleName 当前模块名
 * @param base 基类写法
 * @returns {ClassInfo | undefined} 父类信息
 */
function findClassByName(classIndex: Map<string, ClassInfo>, moduleName: string, base: string): ClassInfo | undefined {
  const exact = classIndex.get(`${moduleName}.${base}`) || classIndex.get(base)
  if (exact) return exact
  const shortBase = base.split('.').pop() || base
  for (const candidate of classIndex.values()) {
    if (candidate.className === shortBase) return candidate
  }
  return undefined
}

/**
 * 递归判断类是否直接或间接继承自指定 LangChain 基类集合
 * @param info 当前类信息
 * @param classIndex 项目类索引
 * @param expectedBases 目标基类名集合
 * @param seen 已访问类集合（防环）
 * @returns {boolean} 是否继承自目标基类
 */
function hasInheritedLangChainBase(
  info: ClassInfo,
  classIndex: Map<string, ClassInfo>,
  expectedBases: Set<string>,
  seen: Set<string> = new Set()
): boolean {
  const key = `${info.moduleName}.${info.className}`
  if (seen.has(key)) return false
  seen.add(key)
  for (const base of info.bases) {
    if (isDirectLangChainBase(info, base, expectedBases)) return true
    const parentClass = findClassByName(classIndex, info.moduleName, base)
    if (parentClass && hasInheritedLangChainBase(parentClass, classIndex, expectedBases, seen)) return true
  }
  return false
}

/**
 * 根据继承关系对 LangChain 自定义子类分类
 * @param info 类信息
 * @param classIndex 项目类索引
 * @returns {LangChainClassKind | null} 子类类别
 */
function classifyLangChainClass(info: ClassInfo, classIndex: Map<string, ClassInfo>): LangChainClassKind | null {
  if (hasInheritedLangChainBase(info, classIndex, LANGCHAIN_TOOL_BASE_NAMES)) return 'tool'
  if (hasInheritedLangChainBase(info, classIndex, LANGCHAIN_CALLBACK_BASE_NAMES)) return 'callback'
  if (hasInheritedLangChainBase(info, classIndex, LANGCHAIN_CHAIN_BASE_NAMES)) return 'chain'
  if (hasInheritedLangChainBase(info, classIndex, LANGCHAIN_RUNNABLE_BASE_NAMES)) return 'runnable'
  return null
}

/**
 * 计算函数需要标记为 TaintSource 的非框架形参下标列表
 * @param funcNode FunctionDefinition AST 节点
 * @returns {number[]} 需标污点的形参下标数组
 */
function collectTaintableParamIndices(funcNode: Record<string, unknown>): number[] {
  const params = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  const indices: number[] = []
  for (let i = 0; i < params.length; i++) {
    const paramRec = asRecord(params[i])
    const name = getStringField(paramRec?.id, 'name') ?? getStringField(paramRec, 'name')
    if (!name || LANGCHAIN_IGNORED_PARAM_NAMES.has(name)) continue
    indices.push(i)
  }
  return indices
}

/**
 * 创建函数级 LangChain EntryPoint 并按需生成参数 TaintSource
 * @param filename 绝对文件路径
 * @param dir 项目根目录
 * @param funcName 函数名
 * @param funcNode FunctionDefinition 节点
 * @param attribute 入口属性标签
 * @param entryPoints 入口点输出列表
 * @param sources 污点源输出列表
 * @param seen 去重集合
 */
function appendFuncEntryPoint(
  filename: string,
  dir: string,
  funcName: string,
  funcNode: Record<string, unknown>,
  attribute: string,
  entryPoints: unknown[],
  sources: unknown[],
  seen: Set<string>
): void {
  const loc = asRecord(funcNode.loc)
  const startLine = (asRecord(loc?.start)?.line as number | undefined) ?? 0
  const endLine = asRecord(loc?.end)?.line as number | undefined
  const key = `${filename}:${funcName}:${startLine}:${attribute}`
  if (seen.has(key)) return
  seen.add(key)

  const relPath = extractRelativePath(filename, dir) || filename
  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = relPath
  entryPoint.functionName = funcName
  entryPoint.attribute = attribute
  entryPoint.framework = 'langchain'
  entryPoint.funcLocStart = startLine || undefined
  entryPoint.funcLocEnd = endLine
  entryPoints.push(entryPoint)

  if (config.entryPointAndSourceAtSameTime) {
    const taintableIndices = collectTaintableParamIndices(funcNode)
    if (taintableIndices.length > 0) {
      const paramSources = findSourceOfFuncParam(filename, funcName, funcNode, taintableIndices)
      if (Array.isArray(paramSources) && paramSources.length > 0) {
        sources.push(...paramSources)
      }
    }
  }
}

/**
 * 收集类定义下命中的 LangChain 生命周期方法入口点
 * @param info 类信息
 * @param kind 类角色类别
 * @param dir 项目根目录
 * @param entryPoints 入口点输出列表
 * @param sources 污点源输出列表
 * @param seen 去重集合
 */
function collectClassMethodEntryPoints(
  info: ClassInfo,
  kind: LangChainClassKind,
  dir: string,
  entryPoints: unknown[],
  sources: unknown[],
  seen: Set<string>
): void {
  const body = Array.isArray(info.node.body) ? info.node.body : []
  const methodMap: Record<LangChainClassKind, { methods: string[]; attr: string }> = {
    tool: { methods: LANGCHAIN_TOOL_LIFECYCLE_METHODS, attr: 'LangChainTool' },
    chain: { methods: LANGCHAIN_CHAIN_LIFECYCLE_METHODS, attr: 'LangChainChain' },
    runnable: { methods: LANGCHAIN_RUNNABLE_LIFECYCLE_METHODS, attr: 'LangChainRunnable' },
    callback: { methods: LANGCHAIN_CALLBACK_LIFECYCLE_METHODS, attr: 'LangChainCallback' },
  }
  const spec = methodMap[kind]
  const methodSet = new Set(spec.methods)
  for (const member of body) {
    const rec = asRecord(member)
    const methodName = getStringField(rec?.id, 'name')
    if (rec?.type !== 'FunctionDefinition' || !methodName || !methodSet.has(methodName)) continue
    markLangChainFile(info.filename)
    appendFuncEntryPoint(info.filename, dir, methodName, rec, spec.attr, entryPoints, sources, seen)
  }
}

/**
 * 判断函数装饰器是否为来自 LangChain 导入的 @tool 或 @chain
 * @param deco 装饰器 AST 节点
 * @param imports 当前文件的 LangChain 导入映射
 * @returns {'LangChainTool' | 'LangChainChain' | null} 命中入口属性或 null
 */
function matchLangChainDecorator(
  deco: unknown,
  imports: Map<string, string>
): 'LangChainTool' | 'LangChainChain' | null {
  const rec = asRecord(deco)
  if (!rec) return null
  const target = rec.type === 'CallExpression' ? rec.callee : rec
  const qname = getAstQualifiedName(target)
  if (!qname) return null
  const parts = qname.split('.')
  const rootCanonical = imports.get(parts[0])
  if (!rootCanonical) return null
  const fullCanonical = parts.length > 1 ? `${rootCanonical}.${parts.slice(1).join('.')}` : rootCanonical
  const shortName = fullCanonical.split('.').pop()
  if (shortName === 'tool') return 'LangChainTool'
  if (shortName === 'chain') return 'LangChainChain'
  return null
}

/**
 * 判断 CallExpression 是否调用 LangChain 的 Tool / StructuredTool 构造或 from_function 工厂
 * @param callRec CallExpression 节点记录
 * @param imports 文件 LangChain 导入表
 * @returns {string | null} 命中时返回工厂尾名（Tool / StructuredTool / from_function），否则返回 null
 */
function matchToolFactoryCallTail(callRec: Record<string, unknown>, imports: Map<string, string>): string | null {
  const calleeName = getAstQualifiedName(callRec.callee)
  if (!calleeName) return null
  const parts = calleeName.split('.')
  const rootCanonical = imports.get(parts[0])
  if (!rootCanonical) return null
  const fullCanonical = parts.length > 1 ? `${rootCanonical}.${parts.slice(1).join('.')}` : rootCanonical
  const segs = fullCanonical.split('.')
  const tail = segs[segs.length - 1]
  const prev = segs.length >= 2 ? segs[segs.length - 2] : ''
  const isFactory =
    tail === 'Tool' ||
    tail === 'StructuredTool' ||
    ((prev === 'Tool' || prev === 'StructuredTool') && tail === 'from_function')
  return isFactory ? tail : null
}

/**
 * 从 Tool / StructuredTool.from_function 调用参数中提取绑定的函数标识符名
 * @param args 调用实参列表
 * @param tail 工厂调用尾名
 * @param boundFuncs 输出函数名集合
 */
function extractBoundFuncNamesFromArgs(args: unknown[], tail: string, boundFuncs: Set<string>): void {
  for (const arg of args) {
    const argRec = asRecord(arg)
    if (argRec?.type !== 'VariableDeclaration') continue
    const kw = getStringField(argRec.id, 'name')
    const initName = getStringField(argRec.init, 'name')
    if ((kw === 'func' || kw === 'coroutine') && initName) {
      boundFuncs.add(initName)
    }
  }
  let posIdx = -1
  if (tail === 'Tool') posIdx = 1
  else if (tail === 'from_function') posIdx = 0
  if (posIdx >= 0 && args.length > posIdx) {
    const posNode = asRecord(args[posIdx])
    if (posNode?.type === 'Identifier' && typeof posNode.name === 'string') {
      boundFuncs.add(posNode.name)
    }
  }
}

/**
 * 收集 AST 节点的所有可遍历子节点列表（跳过 parent/loc/_meta）
 * @param rec AST 节点记录
 * @returns {unknown[]} 子节点数组
 */
function collectAstChildren(rec: Record<string, unknown>): unknown[] {
  const children: unknown[] = []
  for (const [k, v] of Object.entries(rec)) {
    if (k === 'parent' || k === 'loc' || k === '_meta') continue
    if (Array.isArray(v)) children.push(...v)
    else if (v && typeof v === 'object') children.push(v)
  }
  return children
}

/**
 * 从表达式子树中递归收集 Tool / StructuredTool.from_function 绑定的目标函数名
 * @param node AST 节点
 * @param imports 文件 LangChain 导入表
 * @param boundFuncs 输出目标函数名集合
 */
function collectProgrammaticToolTargets(node: unknown, imports: Map<string, string>, boundFuncs: Set<string>): void {
  const rec = asRecord(node)
  if (!rec) return

  if (rec.type === 'CallExpression' && Array.isArray(rec.arguments)) {
    const tail = matchToolFactoryCallTail(rec, imports)
    if (tail) extractBoundFuncNamesFromArgs(rec.arguments, tail, boundFuncs)
  }

  for (const child of collectAstChildren(rec)) {
    collectProgrammaticToolTargets(child, imports, boundFuncs)
  }
}

/**
 * 检查函数定义是否携带 LangChain @tool / @chain 装饰器并返回入口属性
 * @param funcRec FunctionDefinition 节点
 * @param imports 文件 LangChain 导入表
 * @returns {'LangChainTool' | 'LangChainChain' | null} 命中属性或 null
 */
function findLangChainDecoratorAttr(
  funcRec: Record<string, unknown>,
  imports: Map<string, string>
): 'LangChainTool' | 'LangChainChain' | null {
  const decorators = asRecord(funcRec._meta)?.decorators
  if (!Array.isArray(decorators)) return null
  for (const deco of decorators) {
    const attr = matchLangChainDecorator(deco, imports)
    if (attr) return attr
  }
  return null
}

/**
 * 处理顶层函数定义：登记到函数索引表，并在命中 LangChain 装饰器时记录入口点
 * @param rec 语句节点
 * @param filename 绝对路径
 * @param dir 项目根目录
 * @param imports 文件 LangChain 导入表
 * @param topLevelFuncs 顶层函数索引表
 * @param entryPoints 入口点列表
 * @param sources 污点源列表
 * @param seen 去重集合
 */
function processTopLevelFuncDecl(
  rec: Record<string, unknown>,
  filename: string,
  dir: string,
  imports: Map<string, string>,
  topLevelFuncs: Map<string, Record<string, unknown>>,
  entryPoints: unknown[],
  sources: unknown[],
  seen: Set<string>
): void {
  if (rec.type !== 'FunctionDefinition') return
  const fnName = getStringField(rec.id, 'name')
  if (!fnName) return
  topLevelFuncs.set(fnName, rec)
  const attr = findLangChainDecoratorAttr(rec, imports)
  if (attr) appendFuncEntryPoint(filename, dir, fnName, rec, attr, entryPoints, sources, seen)
}

/**
 * 扫描单个文件中的装饰器入口与编程式 Tool 绑定函数
 * @param filename 绝对路径
 * @param body 文件 AST body
 * @param imports 文件 LangChain 导入表
 * @param dir 项目根目录
 * @param entryPoints 入口点输出列表
 * @param sources 污点源输出列表
 * @param seen 去重集合
 */
function collectFileFunctionEntryPoints(
  filename: string,
  body: unknown[],
  imports: Map<string, string>,
  dir: string,
  entryPoints: unknown[],
  sources: unknown[],
  seen: Set<string>
): void {
  if (imports.size === 0) return

  const topLevelFuncs = new Map<string, Record<string, unknown>>()
  const programmaticToolTargets = new Set<string>()

  for (const stmt of body) {
    const rec = asRecord(stmt)
    if (!rec) continue
    processTopLevelFuncDecl(rec, filename, dir, imports, topLevelFuncs, entryPoints, sources, seen)
    collectProgrammaticToolTargets(rec, imports, programmaticToolTargets)
  }

  for (const targetName of programmaticToolTargets) {
    const fnNode = topLevelFuncs.get(targetName)
    if (fnNode) appendFuncEntryPoint(filename, dir, targetName, fnNode, 'LangChainTool', entryPoints, sources, seen)
  }
}

/**
 * LangChain 框架入口点与参数 TaintSource 统一采集器
 *
 * 支持：
 * 1. BaseTool / StructuredTool / Tool 子类的 _run / _arun / run / arun
 * 2. 来自 LangChain 导入的 @tool（含别名）与 @chain 装饰器函数
 * 3. Tool(func=...) / StructuredTool.from_function(func=..., coroutine=...) 编程式绑定函数
 * 4. Chain / Runnable 自定义子类的 _call / _acall / invoke / ainvoke
 * 5. BaseCallbackHandler / AsyncCallbackHandler 子类的回调生命周期方法
 *
 * @param filenameAstObj 文件名到 AST 的映射
 * @param dir 项目根目录
 * @returns {LangChainCollectorResult} 入口点列表与对应参数污点源列表
 */
function findLangChainEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string): LangChainCollectorResult {
  resetLangChainRegistry()
  const langChainEntryPointArray: unknown[] = []
  const langChainEntryPointSourceArray: unknown[] = []

  const { classIndex, fileImportMap } = indexProjectClassesAndImports(filenameAstObj, dir)
  const hasImportEvidence = [...fileImportMap.values()].some((m) => m.size > 0)
  const hasDependencyEvidence = hasLangChainDependency(dir)

  if (!hasImportEvidence && !hasDependencyEvidence) {
    return { langChainEntryPointArray, langChainEntryPointSourceArray }
  }

  const seen = new Set<string>()
  for (const info of classIndex.values()) {
    const kind = classifyLangChainClass(info, classIndex)
    if (kind) {
      collectClassMethodEntryPoints(info, kind, dir, langChainEntryPointArray, langChainEntryPointSourceArray, seen)
    }
  }

  for (const filename in filenameAstObj) {
    if (!Object.prototype.hasOwnProperty.call(filenameAstObj, filename)) continue
    const body = filenameAstObj[filename]?.body
    const imports = fileImportMap.get(filename)
    if (!Array.isArray(body) || !imports || imports.size === 0) continue
    collectFileFunctionEntryPoints(
      filename,
      body,
      imports,
      dir,
      langChainEntryPointArray,
      langChainEntryPointSourceArray,
      seen
    )
  }

  return { langChainEntryPointArray, langChainEntryPointSourceArray }
}

export = {
  findLangChainEntryPointAndSource,
  indexProjectClassesAndImports,
}

type UnknownRecord = Record<string, unknown>

export type LangChainClassKind = 'tool' | 'chain' | 'runnable' | 'callback'

export type LangChainObjectKind =
  | 'code_exec_tool'
  | 'code_exec_chain'
  | 'cmd_exec_tool'
  | 'sql_db'
  | 'sql_tool'
  | 'sql_chain'
  | 'ssrf_loader'
  | 'ssrf_tool'
  | 'ssrf_wrapper'
  | 'deser_loader'
  | 'deser_vectorstore'
  | 'file_loader'
  | 'file_tool'
  | 'prompt'
  | 'llm'
  | 'parser'
  | 'retriever'
  | 'passthrough'
  | 'lambda'
  | 'sequence'
  | 'parallel'
  | 'tool_factory'
  | 'tool_instance'
  | 'agent_executor'
  | 'runnable'
  | 'langserve_add_routes'

export const LANGCHAIN_PACKAGE_PREFIXES = [
  'langchain',
  'langchain_core',
  'langchain_community',
  'langchain_experimental',
  'langchain_openai',
  'langchain_anthropic',
  'langchain_google_genai',
  'langchain_google_vertexai',
  'langchain_huggingface',
  'langchain_aws',
  'langchain_mistralai',
  'langchain_cohere',
  'langchain_ollama',
  'langchain_groq',
  'langchain_deepseek',
  'langchain_fireworks',
  'langchain_together',
  'langchain_text_splitters',
  'langchain_chroma',
  'langchain_pinecone',
  'langchain_qdrant',
  'langchain_weaviate',
  'langchain_milvus',
  'langchain_postgres',
  'langchain_mongodb',
  'langchain_elasticsearch',
  'langserve',
]

export const LANGCHAIN_TOOL_BASE_NAMES = new Set(['BaseTool', 'StructuredTool', 'Tool'])
export const LANGCHAIN_CHAIN_BASE_NAMES = new Set(['Chain', 'LLMChain'])
export const LANGCHAIN_RUNNABLE_BASE_NAMES = new Set(['Runnable', 'RunnableSerializable'])
export const LANGCHAIN_CALLBACK_BASE_NAMES = new Set(['BaseCallbackHandler', 'AsyncCallbackHandler'])

export const LANGCHAIN_TOOL_LIFECYCLE_METHODS = ['_run', '_arun', 'run', 'arun']
export const LANGCHAIN_CHAIN_LIFECYCLE_METHODS = ['_call', '_acall']
export const LANGCHAIN_RUNNABLE_LIFECYCLE_METHODS = ['invoke', 'ainvoke']
export const LANGCHAIN_CALLBACK_LIFECYCLE_METHODS = [
  'on_llm_end',
  'on_llm_new_token',
  'on_chat_model_start',
  'on_tool_start',
  'on_tool_end',
  'on_agent_action',
  'on_agent_finish',
  'on_chain_start',
  'on_chain_end',
  'on_retriever_end',
]

export const LANGCHAIN_IGNORED_PARAM_NAMES = new Set([
  'self',
  'cls',
  'run_manager',
  'callbacks',
  'config',
  'run_id',
  'parent_run_id',
  'tags',
  'metadata',
  'serialized',
  'color',
])

export const LANGCHAIN_EXEC_METHODS = new Set([
  'invoke',
  'ainvoke',
  'batch',
  'abatch',
  'stream',
  'astream',
  'astream_events',
  'astream_log',
  'run',
  'arun',
  'predict',
  'apredict',
  'apply',
  'acall',
  '_run',
  '_arun',
  '_call',
  '_acall',
])

export const LANGCHAIN_MODIFIER_METHODS = new Set([
  'bind',
  'bind_tools',
  'with_config',
  'with_retry',
  'with_fallbacks',
  'with_types',
  'with_listeners',
  'with_structured_output',
  'assign',
  'pick',
  'partial',
])

export const LANGCHAIN_PROPAGATING_METHODS = new Set([
  ...LANGCHAIN_EXEC_METHODS,
  'format',
  'format_prompt',
  'format_messages',
  'format_value',
  'parse',
  'parse_result',
  'get_relevant_documents',
  'aget_relevant_documents',
  'load',
  'aload',
  'load_and_split',
  'similarity_search',
  'similarity_search_with_score',
  'as_retriever',
])

export const LANGCHAIN_CODE_EXEC_TOOLS = new Set(['PythonREPL', 'PythonREPLTool', 'PythonAstREPLTool'])

export const LANGCHAIN_CODE_EXEC_CHAINS = new Set(['PALChain', 'LLMMathChain'])

export const LANGCHAIN_CODE_EXEC_AGENT_FACTORIES = new Set([
  'create_pandas_dataframe_agent',
  'create_csv_agent',
  'create_python_agent',
  'create_spark_dataframe_agent',
  'create_xorbits_agent',
])

export const LANGCHAIN_CMD_EXEC_TOOLS = new Set(['ShellTool', 'BashProcess'])

export const LANGCHAIN_SQL_DB_CLASSES = new Set(['SQLDatabase'])

export const LANGCHAIN_SQL_TOOLS = new Set(['QuerySQLDataBaseTool', 'QuerySQLDatabaseTool'])

export const LANGCHAIN_SQL_CHAINS = new Set(['SQLDatabaseChain'])

export const LANGCHAIN_SSRF_LOADERS = new Set([
  'WebBaseLoader',
  'UnstructuredURLLoader',
  'RecursiveUrlLoader',
  'SitemapLoader',
  'SeleniumURLLoader',
  'PlaywrightURLLoader',
  'AsyncHtmlLoader',
  'AsyncChromiumLoader',
  'NewsURLLoader',
])

export const LANGCHAIN_SSRF_TOOLS = new Set([
  'RequestsGetTool',
  'RequestsPostTool',
  'RequestsPutTool',
  'RequestsPatchTool',
  'RequestsDeleteTool',
])

export const LANGCHAIN_SSRF_WRAPPERS = new Set(['RequestsWrapper', 'TextRequestsWrapper'])

export const LANGCHAIN_SSRF_WRAPPER_METHODS = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'aget',
  'apost',
  'aput',
  'apatch',
  'adelete',
])

export const LANGCHAIN_DESER_LOADERS = new Set(['load_prompt', 'load_chain', 'load_agent'])

export const LANGCHAIN_FILE_LOADERS = new Set([
  'TextLoader',
  'PyPDFLoader',
  'CSVLoader',
  'DirectoryLoader',
  'JSONLoader',
  'UnstructuredFileLoader',
  'UnstructuredMarkdownLoader',
  'BSHTMLLoader',
  'Docx2txtLoader',
])

export const LANGCHAIN_FILE_TOOLS = new Set([
  'ReadFileTool',
  'WriteFileTool',
  'DeleteFileTool',
  'CopyFileTool',
  'MoveFileTool',
  'ListDirectoryTool',
])

export const LANGCHAIN_PROMPT_CLASSES = new Set([
  'PromptTemplate',
  'ChatPromptTemplate',
  'FewShotPromptTemplate',
  'FewShotChatMessagePromptTemplate',
  'SystemMessagePromptTemplate',
  'HumanMessagePromptTemplate',
  'AIMessagePromptTemplate',
])

export const LANGCHAIN_LLM_CLASSES = new Set([
  'ChatOpenAI',
  'OpenAI',
  'AzureChatOpenAI',
  'AzureOpenAI',
  'ChatAnthropic',
  'Anthropic',
  'ChatGoogleGenerativeAI',
  'ChatVertexAI',
  'ChatOllama',
  'Ollama',
  'OllamaLLM',
  'ChatBedrock',
  'BedrockLLM',
  'ChatGroq',
  'ChatMistralAI',
  'ChatCohere',
  'ChatDeepSeek',
  'HuggingFaceEndpoint',
  'HuggingFacePipeline',
  'ChatHuggingFace',
  'FakeListLLM',
  'FakeListChatModel',
  'GenericFakeChatModel',
  'init_chat_model',
])

export const LANGCHAIN_PARSER_CLASSES = new Set([
  'StrOutputParser',
  'JsonOutputParser',
  'SimpleJsonOutputParser',
  'PydanticOutputParser',
  'XMLOutputParser',
  'CommaSeparatedListOutputParser',
  'MarkdownListOutputParser',
  'YamlOutputParser',
  'PandasDataFrameOutputParser',
  'StructuredOutputParser',
])

export const LANGCHAIN_AGENT_FACTORIES = new Set([
  'AgentExecutor',
  'initialize_agent',
  'create_openai_tools_agent',
  'create_tool_calling_agent',
  'create_react_agent',
  'create_structured_chat_agent',
  'create_json_chat_agent',
])

export const LANGCHAIN_GENERIC_CHAIN_CLASSES = new Set([
  'LLMChain',
  'SequentialChain',
  'SimpleSequentialChain',
  'RetrievalQA',
  'ConversationalRetrievalChain',
  'ConversationChain',
  'create_stuff_documents_chain',
  'create_retrieval_chain',
  'create_history_aware_retriever',
  'create_sql_query_chain',
])

export const LANGCHAIN_RESPONSE_PROPS = new Set([
  'content',
  'text',
  'page_content',
  'output',
  'additional_kwargs',
  'tool_calls',
])

const langChainFileSet = new Set<string>()
const langChainFileImports = new Map<string, Map<string, string>>()

/**
 * 将未知值安全收窄为键值对象
 * @param value 待检查值
 * @returns {UnknownRecord | undefined} 若为非空对象则返回记录，否则返回 undefined
 */
export function asRecord(value: unknown): UnknownRecord | undefined {
  return value && typeof value === 'object' ? (value as UnknownRecord) : undefined
}

/**
 * 读取对象指定字符串字段
 * @param value 目标对象
 * @param field 字段名
 * @returns {string | undefined} 字段为字符串时返回该值，否则返回 undefined
 */
export function getStringField(value: unknown, field: string): string | undefined {
  const raw = asRecord(value)?.[field]
  return typeof raw === 'string' ? raw : undefined
}

/**
 * 从 UAST 节点提取字符串字面量
 * @param node UAST 节点
 * @returns {string | undefined} 字符串字面量内容
 */
export function extractLiteralString(node: unknown): string | undefined {
  const record = asRecord(node)
  if (record?.type === 'Literal' && typeof record.value === 'string') {
    return record.value
  }
  return undefined
}

/**
 * 提取 ImportExpression 中的被导入符号名
 * @param imported imported 节点
 * @returns {string | undefined} 导入符号名
 */
export function extractImportedName(imported: unknown): string | undefined {
  const record = asRecord(imported)
  if (!record) return undefined
  if (record.type === 'Identifier' && typeof record.name === 'string') {
    return record.name
  }
  if (record.type === 'Literal' && typeof record.value === 'string') {
    return record.value
  }
  return undefined
}

/**
 * 统一规范化文件路径用于文件级集合索引
 * @param filePath 文件路径
 * @returns {string} 规范化后的路径
 */
export function normalizeFilePath(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 判断模块路径是否为 LangChain 生态运行时模块（排除测试模块）
 * @param modPath Python 模块路径
 * @returns {boolean} 是否为 LangChain 运行时模块
 */
export function isLangChainRuntimeModule(modPath: string): boolean {
  if (!modPath) return false
  if (
    modPath === 'langchain_tests' ||
    modPath.startsWith('langchain_tests.') ||
    modPath.includes('.testing') ||
    modPath.endsWith('.tests')
  ) {
    return false
  }
  return LANGCHAIN_PACKAGE_PREFIXES.some((prefix) => modPath === prefix || modPath.startsWith(`${prefix}.`))
}

/**
 * 标记文件为已确认使用 LangChain 的源文件
 * @param filePath 文件路径
 */
export function markLangChainFile(filePath: string): void {
  if (!filePath) return
  langChainFileSet.add(normalizeFilePath(filePath))
}

/**
 * 判断文件是否已被标记为 LangChain 源文件
 * @param filePath 文件路径
 * @returns {boolean} 是否已标记
 */
export function isMarkedLangChainFile(filePath: string | undefined): boolean {
  if (!filePath) return false
  const normalized = normalizeFilePath(filePath)
  if (langChainFileSet.has(normalized)) return true
  for (const registered of langChainFileSet) {
    if (normalized.endsWith(`/${registered}`) || registered.endsWith(`/${normalized}`)) {
      return true
    }
  }
  return false
}

/**
 * 解析单条导入语句是否为 LangChain 运行时导入
 * @param stmt AST 语句节点
 * @returns {[string, string] | undefined} 匹配时返回 [本地别名, 规范符号路径]
 */
function parseLangChainImportStmt(stmt: unknown): [string, string] | undefined {
  const record = asRecord(stmt)
  if (!record || record.type !== 'VariableDeclaration') return undefined
  const init = asRecord(record.init)
  if (init?.type !== 'ImportExpression') return undefined
  const localName = getStringField(record.id, 'name')
  if (!localName) return undefined

  const fromValue = extractLiteralString(init.from)
  const importedName = extractImportedName(init.imported)

  if (!fromValue && importedName && isLangChainRuntimeModule(importedName)) {
    return [localName, importedName]
  }
  if (fromValue && isLangChainRuntimeModule(fromValue)) {
    const canonical = importedName ? `${fromValue}.${importedName}` : fromValue
    return [localName, canonical]
  }
  return undefined
}

/**
 * 收集单个 AST 文件中的所有 LangChain 导入别名映射
 * @param body 文件 AST body 语句列表
 * @returns {Map<string, string>} 本地别名到规范路径的映射
 */
export function collectLangChainImportsFromBody(body: unknown[] | undefined): Map<string, string> {
  const aliases = new Map<string, string>()
  if (!Array.isArray(body)) return aliases
  for (const stmt of body) {
    const parsed = parseLangChainImportStmt(stmt)
    if (parsed) {
      aliases.set(parsed[0], parsed[1])
    }
  }
  return aliases
}

/**
 * 注册文件的 LangChain 导入映射表并标记该文件
 * @param filePath 源文件路径
 * @param imports 本地别名到规范路径的映射
 */
export function registerLangChainFileImports(filePath: string, imports: Map<string, string>): void {
  if (!filePath || imports.size === 0) return
  const normalized = normalizeFilePath(filePath)
  markLangChainFile(normalized)
  const existing = langChainFileImports.get(normalized) ?? new Map<string, string>()
  for (const [alias, canonical] of imports.entries()) {
    existing.set(alias, canonical)
  }
  langChainFileImports.set(normalized, existing)
}

/**
 * 查询指定文件中本地标识符对应的 LangChain 规范导入路径
 * @param filePath 源文件路径
 * @param localName 本地标识符名
 * @returns {string | undefined} 规范 LangChain 路径，未命中返回 undefined
 */
export function resolveLangChainImport(
  filePath: string | undefined,
  localName: string | undefined
): string | undefined {
  if (!filePath || !localName) return undefined
  const normalized = normalizeFilePath(filePath)
  const direct = langChainFileImports.get(normalized)
  if (direct?.has(localName)) return direct.get(localName)
  for (const [registeredPath, map] of langChainFileImports.entries()) {
    const matchesPath = normalized.endsWith(`/${registeredPath}`) || registeredPath.endsWith(`/${normalized}`)
    if (matchesPath && map.has(localName)) {
      return map.get(localName)
    }
  }
  return undefined
}

/**
 * 重置 LangChain 跨阶段文件与导入注册表，避免多次分析串联污染
 */
export function resetLangChainRegistry(): void {
  langChainFileSet.clear()
  langChainFileImports.clear()
}

/**
 * 从 AST 表达式递归提取点分限定名（Identifier / MemberAccess）
 * @param expr AST 表达式节点
 * @returns {string | undefined} 点分限定名
 */
export function getAstQualifiedName(expr: unknown): string | undefined {
  const rec = asRecord(expr)
  if (!rec) return undefined
  if (rec.type === 'Identifier') return getStringField(rec, 'name')
  if (rec.type === 'MemberAccess') {
    const objName = getAstQualifiedName(rec.object)
    const propName = getStringField(rec.property, 'name') ?? extractLiteralString(rec.property)
    if (objName && propName) return `${objName}.${propName}`
    return propName ?? objName
  }
  return undefined
}

/**
 * 解析调用表达式对应的规范 LangChain 路径（若非 LangChain 则返回 undefined）
 * @param filePath 当前源文件路径
 * @param expr callee 表达式节点
 * @returns {string | undefined} 规范 LangChain 路径
 */
export function resolveExprToLangChainPath(filePath: string | undefined, expr: unknown): string | undefined {
  const qname = getAstQualifiedName(expr)
  if (!qname) return undefined
  const parts = qname.split('.')
  const rootAlias = resolveLangChainImport(filePath, parts[0])
  if (!rootAlias) return undefined
  return parts.length > 1 ? `${rootAlias}.${parts.slice(1).join('.')}` : rootAlias
}

/**
 * 检查运行时符号值是否携带 LangChain 模块或对象证据
 * @param value 符号值
 * @param depth 当前递归深度
 * @returns {boolean} 是否为 LangChain 符号
 */
export function isLangChainSymbolValue(value: unknown, depth = 0): boolean {
  if (depth > 6) return false
  const rec = asRecord(value)
  if (!rec) return false
  if (typeof rec.__yasaLangChainKind === 'string') return true
  if (Array.isArray(rec.__yasaLangChainPipeline)) return true
  for (const field of ['sid', 'qid', 'logicalQid']) {
    const text = getStringField(rec, field)
    if (!text) continue
    const clean = text.replace(/^<[^>]+>\.?/, '')
    if (LANGCHAIN_PACKAGE_PREFIXES.some((prefix) => clean === prefix || clean.startsWith(`${prefix}.`))) {
      return true
    }
  }
  return (
    isLangChainSymbolValue(rec.parent, depth + 1) ||
    isLangChainSymbolValue(rec._this, depth + 1) ||
    isLangChainSymbolValue(rec.object, depth + 1)
  )
}

const DIRECT_CONSTRUCTOR_SETS: Array<[Set<string>, LangChainObjectKind]> = [
  [LANGCHAIN_CODE_EXEC_TOOLS, 'code_exec_tool'],
  [LANGCHAIN_CODE_EXEC_CHAINS, 'code_exec_chain'],
  [LANGCHAIN_CODE_EXEC_AGENT_FACTORIES, 'code_exec_chain'],
  [LANGCHAIN_CMD_EXEC_TOOLS, 'cmd_exec_tool'],
  [LANGCHAIN_SQL_DB_CLASSES, 'sql_db'],
  [LANGCHAIN_SQL_TOOLS, 'sql_tool'],
  [LANGCHAIN_SQL_CHAINS, 'sql_chain'],
  [LANGCHAIN_SSRF_LOADERS, 'ssrf_loader'],
  [LANGCHAIN_SSRF_TOOLS, 'ssrf_tool'],
  [LANGCHAIN_SSRF_WRAPPERS, 'ssrf_wrapper'],
  [LANGCHAIN_DESER_LOADERS, 'deser_loader'],
  [LANGCHAIN_FILE_LOADERS, 'file_loader'],
  [LANGCHAIN_FILE_TOOLS, 'file_tool'],
  [LANGCHAIN_PROMPT_CLASSES, 'prompt'],
  [LANGCHAIN_LLM_CLASSES, 'llm'],
  [LANGCHAIN_PARSER_CLASSES, 'parser'],
  [LANGCHAIN_AGENT_FACTORIES, 'agent_executor'],
  [LANGCHAIN_GENERIC_CHAIN_CLASSES, 'runnable'],
]

const DIRECT_CONSTRUCTOR_NAMES = new Map<string, LangChainObjectKind>([
  ['add_routes', 'langserve_add_routes'],
  ['RunnablePassthrough', 'passthrough'],
  ['RunnableLambda', 'lambda'],
  ['RunnableSequence', 'sequence'],
  ['RunnableParallel', 'parallel'],
  ['Tool', 'tool_factory'],
  ['StructuredTool', 'tool_factory'],
])

const FACTORY_METHOD_RULES: Array<(prev: string, short: string, path: string) => LangChainObjectKind | undefined> = [
  (_p, s, path) => ((s === 'loads' || s === 'load') && path.includes('.load.') ? 'deser_loader' : undefined),
  (p, s) => (p === 'FAISS' && s === 'load_local' ? 'deser_vectorstore' : undefined),
  (p) => (LANGCHAIN_PROMPT_CLASSES.has(p) ? 'prompt' : undefined),
  (p, s) => (s === 'from_function' && (p === 'Tool' || p === 'StructuredTool') ? 'tool_factory' : undefined),
  (p, s) => (s === 'from_uri' && LANGCHAIN_SQL_DB_CLASSES.has(p) ? 'sql_db' : undefined),
  (p, s) => (s === 'from_llm' && LANGCHAIN_SQL_CHAINS.has(p) ? 'sql_chain' : undefined),
  (p, s) => (s.startsWith('from_') && LANGCHAIN_CODE_EXEC_CHAINS.has(p) ? 'code_exec_chain' : undefined),
  (p, s) => (s.startsWith('from_') && LANGCHAIN_GENERIC_CHAIN_CLASSES.has(p) ? 'runnable' : undefined),
]

/**
 * 根据类名与静态工厂方法名匹配 LangChain 工厂构造器类别
 * @param prevName 倒数第二段符号名（类名）
 * @param shortName 末段符号名（方法名）
 * @param canonicalPath 完整规范路径
 * @returns {LangChainObjectKind | undefined} 命中的对象类别
 */
function classifyLangChainFactoryMethod(
  prevName: string,
  shortName: string,
  canonicalPath: string
): LangChainObjectKind | undefined {
  for (const matcher of FACTORY_METHOD_RULES) {
    const matched = matcher(prevName, shortName, canonicalPath)
    if (matched) return matched
  }
  return undefined
}

/**
 * 根据规范符号路径末段短名分类 LangChain 构造器或工厂函数
 * @param canonicalPath 规范 LangChain 路径
 * @returns {LangChainObjectKind | undefined} 对象类别
 */
export function classifyLangChainConstructor(canonicalPath: string | undefined): LangChainObjectKind | undefined {
  if (!canonicalPath) return undefined
  const parts = canonicalPath.split('.')
  const shortName = parts[parts.length - 1]
  const prevName = parts.length >= 2 ? parts[parts.length - 2] : ''

  const directHit = DIRECT_CONSTRUCTOR_NAMES.get(shortName)
  if (directHit) return directHit
  for (const [nameSet, kind] of DIRECT_CONSTRUCTOR_SETS) {
    if (nameSet.has(shortName)) return kind
  }
  return classifyLangChainFactoryMethod(prevName, shortName, canonicalPath)
}

/**
 * 从 CallExpression AST 参数列表中提取指定关键字参数的字面量值
 * @param node CallExpression 节点
 * @param kwName 关键字参数名
 * @returns {unknown} 关键字参数字面量值或 undefined
 */
export function extractKeywordLiteralFromAst(node: unknown, kwName: string): unknown {
  const args = asRecord(node)?.arguments
  if (!Array.isArray(args)) return undefined
  for (const arg of args) {
    const rec = asRecord(arg)
    if (rec?.type !== 'VariableDeclaration' || getStringField(rec.id, 'name') !== kwName) {
      continue
    }
    const initRec = asRecord(rec.init)
    if (initRec?.type === 'Literal') {
      return initRec.value
    }
  }
  return undefined
}

/**
 * 从 CallExpression AST 或 callInfo 中提取布尔关键字参数值
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param kwName 关键字参数名
 * @returns {boolean | undefined} 布尔值或 undefined
 */
export function extractBooleanKeywordArg(node: unknown, callInfo: unknown, kwName: string): boolean | undefined {
  const astVal = extractKeywordLiteralFromAst(node, kwName)
  if (typeof astVal === 'boolean') return astVal

  const callArgs = asRecord(asRecord(callInfo)?.callArgs)?.args
  if (!Array.isArray(callArgs)) return undefined
  for (const arg of callArgs) {
    const argRec = asRecord(arg)
    if (argRec?.kind !== 'keyword' || argRec.name !== kwName) continue
    const valRec = asRecord(argRec.value)
    if (typeof valRec?.value === 'boolean') return valRec.value
    const astNode = asRecord(asRecord(valRec?.ast)?.node)
    if (astNode?.type === 'Literal' && typeof astNode.value === 'boolean') return astNode.value
  }
  return undefined
}

/**
 * 从 CallExpression AST 或 callInfo 中提取字符串关键字参数值
 * @param node CallExpression 节点
 * @param callInfo 调用参数信息
 * @param kwName 关键字参数名
 * @returns {string | undefined} 字符串值或 undefined
 */
export function extractStringKeywordArg(node: unknown, callInfo: unknown, kwName: string): string | undefined {
  const astVal = extractKeywordLiteralFromAst(node, kwName)
  if (typeof astVal === 'string') return astVal

  const callArgs = asRecord(asRecord(callInfo)?.callArgs)?.args
  if (!Array.isArray(callArgs)) return undefined
  for (const arg of callArgs) {
    const argRec = asRecord(arg)
    if (argRec?.kind !== 'keyword' || argRec.name !== kwName) continue
    const valRec = asRecord(argRec.value)
    if (typeof valRec?.value === 'string') return valRec.value
    const astNode = asRecord(asRecord(valRec?.ast)?.node)
    if (astNode?.type === 'Literal' && typeof astNode.value === 'string') return astNode.value
  }
  return undefined
}

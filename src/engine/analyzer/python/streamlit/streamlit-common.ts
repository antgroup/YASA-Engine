type UnknownRecord = Record<string, unknown>

export const STREAMLIT_INPUT_WIDGETS = new Set([
  'text_input',
  'text_area',
  'chat_input',
  'file_uploader',
  'camera_input',
  'audio_input',
  'selectbox',
  'multiselect',
  'radio',
  'select_slider',
  'pills',
  'segmented_control',
  'color_picker',
  'number_input',
  'slider',
  'date_input',
  'time_input',
  'data_editor',
  'checkbox',
  'toggle',
  'feedback',
])

export const STREAMLIT_CALLBACK_WIDGETS = new Set([
  ...STREAMLIT_INPUT_WIDGETS,
  'button',
  'form_submit_button',
  'download_button',
])

export const STREAMLIT_CONTAINER_METHODS = new Set([
  'columns',
  'tabs',
  'container',
  'expander',
  'form',
  'popover',
  'empty',
  'status',
  'chat_message',
])

export const STREAMLIT_MULTI_CONTAINER_METHODS = new Set(['columns', 'tabs'])

export const STREAMLIT_DECORATOR_ENTRYPOINTS = new Map<string, string>([
  ['fragment', 'StreamlitFragment'],
  ['experimental_fragment', 'StreamlitFragment'],
  ['dialog', 'StreamlitDialog'],
  ['experimental_dialog', 'StreamlitDialog'],
])

export const STREAMLIT_UNSAFE_HTML_SINKS = new Set(['markdown', 'write', 'caption'])

export const STREAMLIT_RAW_HTML_SINKS = new Set(['html'])

export const STREAMLIT_IFRAME_SINKS = new Set(['iframe'])

export const STREAMLIT_QUERY_METHODS = new Set(['get', 'get_all', 'to_dict'])

export const STREAMLIT_HTTP_CONTEXT_PROPS = new Set(['headers', 'cookies', 'url', 'ip_address'])

export const STREAMLIT_HTTP_SOURCE_CALLS = new Set(['experimental_get_query_params', '_get_websocket_headers'])

export const STREAMLIT_SIGNATURE_APIS = new Set([
  'text_input',
  'text_area',
  'chat_input',
  'file_uploader',
  'form_submit_button',
  'set_page_config',
  'session_state',
  'query_params',
  'sidebar',
  'columns',
  'tabs',
  'fragment',
  'dialog',
  'Page',
  'navigation',
])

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
 * 判断模块路径是否为 Streamlit 运行时模块（排除 streamlit.testing 测试框架）
 * @param modPath Python 模块路径
 * @returns {boolean} 是否为 Streamlit 运行时模块
 */
function isStreamlitRuntimeModule(modPath: string): boolean {
  if (modPath === 'streamlit.testing' || modPath.startsWith('streamlit.testing.')) {
    return false
  }
  return modPath === 'streamlit' || modPath.startsWith('streamlit.')
}

/**
 * 解析单条导入声明是否为 Streamlit 运行时导入
 * @param stmt AST 语句节点
 * @returns {[string, string] | undefined} 匹配时返回 [本地别名, 规范模块路径]
 */
function parseStreamlitImportStmt(stmt: unknown): [string, string] | undefined {
  const record = asRecord(stmt)
  if (!record || record.type !== 'VariableDeclaration') return undefined
  const init = asRecord(record.init)
  if (init?.type !== 'ImportExpression') return undefined
  const localName = getStringField(record.id, 'name')
  if (!localName) return undefined

  const fromValue = extractLiteralString(init.from)
  const importedName = extractImportedName(init.imported)
  if (!importedName) return undefined

  if (!fromValue && isStreamlitRuntimeModule(importedName)) {
    return [localName, importedName]
  }
  if (fromValue && isStreamlitRuntimeModule(fromValue)) {
    return [localName, `${fromValue}.${importedName}`]
  }
  return undefined
}

/**
 * 分析 AST body 中的 streamlit 运行时导入，返回 Map<localName, canonicalName>
 * @param body CompileUnit.body 语句列表
 * @returns {Map<string, string>} 本地别名到规范名称的映射
 */
export function analyzeStreamlitImports(body: unknown[]): Map<string, string> {
  const map = new Map<string, string>()
  if (!Array.isArray(body)) return map

  for (const obj of body) {
    const entry = parseStreamlitImportStmt(obj)
    if (entry) {
      map.set(entry[0], entry[1])
    }
  }

  return map
}

/**
 * 判断文件顶层语句是否包含 Streamlit 运行时导入
 * @param body CompileUnit.body 语句列表
 * @returns {boolean} 是否导入了 Streamlit
 */
export function hasStreamlitImport(body: unknown[]): boolean {
  return analyzeStreamlitImports(body).size > 0
}

/**
 * 匹配符号 sid / qid 是否属于目标模块路径
 * @param raw 符号 sid 或 qid 字符串
 * @param modPath 模块路径（如 streamlit）
 * @returns {boolean} 是否匹配目标模块
 */
function matchesModuleIdentity(raw: string | undefined, modPath: string): boolean {
  if (!raw) return false
  return raw === modPath || raw.startsWith(`${modPath}.`) || raw.endsWith(`.${modPath}`) || raw.includes(`.${modPath}.`)
}

/**
 * 检查符号值链路是否指向 streamlit 模块或 streamlit 容器实例
 * @param value 符号值对象
 * @param depth 递归深度
 * @returns {boolean} 是否属于 Streamlit 模块或容器
 */
export function isStreamlitModuleValue(value: unknown, depth = 0): boolean {
  if (depth > 8) return false
  const record = asRecord(value)
  if (!record) return false
  if (record.__yasaStreamlitContainer === true) return true
  const sid = getStringField(record, 'sid')
  const qid = getStringField(record, 'qid')
  if (matchesModuleIdentity(sid, 'streamlit') || matchesModuleIdentity(qid, 'streamlit')) {
    return true
  }
  return (
    isStreamlitModuleValue(record.parent, depth + 1) ||
    isStreamlitModuleValue(record.object, depth + 1) ||
    isStreamlitModuleValue(record._this, depth + 1)
  )
}

/**
 * 检查符号值链路是否指向 streamlit.components.v1 模块
 * @param value 符号值对象
 * @param depth 递归深度
 * @returns {boolean} 是否属于 streamlit.components.v1
 */
export function isStreamlitComponentsValue(value: unknown, depth = 0): boolean {
  if (depth > 8) return false
  const record = asRecord(value)
  if (!record) return false
  const sid = getStringField(record, 'sid')
  const qid = getStringField(record, 'qid')
  if (matchesModuleIdentity(sid, 'streamlit.components.v1') || matchesModuleIdentity(qid, 'streamlit.components.v1')) {
    return true
  }
  return (
    isStreamlitComponentsValue(record.parent, depth + 1) ||
    isStreamlitComponentsValue(record.object, depth + 1) ||
    isStreamlitComponentsValue(record._this, depth + 1)
  )
}

// ---------------------------------------------------------------------------
// 按文件维护的 Streamlit widget key 与布局容器变量注册表
// ---------------------------------------------------------------------------
const globalWidgetKeys = new Set<string>()
const fileWidgetKeys = new Map<string, Set<string>>()
const streamlitFiles = new Set<string>()
const fileContainerVars = new Map<string, Set<string>>()

/**
 * 归一化文件路径分隔符
 * @param filePath 原始文件路径
 * @returns {string} 统一使用正斜杠的路径
 */
function normalizeFileKey(filePath: string): string {
  return filePath.replace(/\\/g, '/')
}

/**
 * 标记文件为 Streamlit 应用脚本
 * @param filePath 文件绝对路径
 */
export function markStreamlitFile(filePath: string | undefined): void {
  if (!filePath) return
  streamlitFiles.add(normalizeFileKey(filePath))
}

/**
 * 判断文件是否已标记为 Streamlit 应用脚本
 * @param filePath 文件路径
 * @returns {boolean} 是否已标记
 */
export function isMarkedStreamlitFile(filePath: string | undefined): boolean {
  if (!filePath) return false
  return streamlitFiles.has(normalizeFileKey(filePath))
}

/**
 * 注册输入组件声明的 key 字面量，供 session_state 精准污点判定使用
 * @param filePath 文件路径
 * @param key 组件 key 名称
 */
export function registerStreamlitWidgetKey(filePath: string | undefined, key: string): void {
  if (!key) return
  globalWidgetKeys.add(key)
  if (filePath) {
    const norm = normalizeFileKey(filePath)
    let set = fileWidgetKeys.get(norm)
    if (!set) {
      set = new Set<string>()
      fileWidgetKeys.set(norm, set)
    }
    set.add(key)
  }
}

/**
 * 查询某键名是否已登记为 Streamlit 用户输入组件 key
 * @param filePath 文件路径
 * @param key 键名
 * @returns {boolean} 是否为用户输入组件 key
 */
export function hasStreamlitWidgetKey(filePath: string | undefined, key: string): boolean {
  if (!key) return false
  if (filePath) {
    const norm = normalizeFileKey(filePath)
    const set = fileWidgetKeys.get(norm)
    if (set?.has(key)) return true
  }
  return globalWidgetKeys.has(key)
}

/**
 * 获取已登记的输入组件 key 列表
 * @param filePath 可选文件路径，省略时返回全局列表
 * @returns {string[]} 已登记 key 列表
 */
export function getRegisteredWidgetKeys(filePath?: string): string[] {
  if (filePath) {
    const set = fileWidgetKeys.get(normalizeFileKey(filePath))
    return set ? [...set] : []
  }
  return [...globalWidgetKeys]
}

/**
 * 登记文件内的 Streamlit 布局容器变量名（如 col1、tab1）
 * @param filePath 文件路径
 * @param varName 容器变量名
 */
export function registerStreamlitContainerVar(filePath: string | undefined, varName: string): void {
  if (!filePath || !varName) return
  const norm = normalizeFileKey(filePath)
  let set = fileContainerVars.get(norm)
  if (!set) {
    set = new Set<string>()
    fileContainerVars.set(norm, set)
  }
  set.add(varName)
}

/**
 * 判断变量是否为已登记的 Streamlit 布局容器变量
 * @param filePath 文件路径
 * @param varName 变量名
 * @returns {boolean} 是否为布局容器变量
 */
export function isStreamlitContainerVar(filePath: string | undefined, varName: string | undefined): boolean {
  if (!filePath || !varName) return false
  const set = fileContainerVars.get(normalizeFileKey(filePath))
  return Boolean(set?.has(varName))
}

/**
 * 清空全部 Streamlit 静态注册状态（供测试隔离使用）
 */
export function resetStreamlitRegistry(): void {
  globalWidgetKeys.clear()
  fileWidgetKeys.clear()
  streamlitFiles.clear()
  fileContainerVars.clear()
}

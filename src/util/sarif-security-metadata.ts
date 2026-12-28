export interface SarifSecurityMetadata {
  category: string
  ruleId: string
  shortDescription: string
  fullDescription: string
  cweIds: string[]
  owaspCategories: string[]
  securitySeverity: string
  defaultLevel: 'error' | 'warning' | 'note'
  precision: 'very-high' | 'high' | 'medium' | 'low'
  helpUri?: string
  tags: string[]
}

export interface SarifReportingDescriptor {
  id: string
  name?: string
  shortDescription: { text: string }
  fullDescription?: { text: string }
  defaultConfiguration?: { level: 'error' | 'warning' | 'note' }
  helpUri?: string
  properties: {
    tags: string[]
    'security-severity': string
    precision?: string
    cwe?: string[]
    owasp?: string[]
    [key: string]: unknown
  }
}

export interface SarifRuleInferenceInput {
  ruleId?: string
  sinkAttribute?: string | string[]
  sinkRule?: string
  message?: string
}

interface SecurityRuleProfile {
  category: string
  defaultRuleId: string
  shortDescription: string
  fullDescription: string
  cweIds: string[]
  owaspCategories: string[]
  securitySeverity: string
  defaultLevel: 'error' | 'warning' | 'note'
  precision: 'very-high' | 'high' | 'medium' | 'low'
  attributePatterns: RegExp[]
  sinkPatterns: RegExp[]
}

interface IndexedRuleEntry {
  index: number
  rule: SarifReportingDescriptor
  hasExplicitSeverity: boolean
  hasExplicitLevel: boolean
}

const SECURITY_SEVERITY_KEY = 'security-severity'
const OWASP_A03_INJECTION = 'A03:2021-Injection'
const OWASP_A01_BROKEN_ACCESS = 'A01:2021-Broken-Access-Control'

const SECURITY_RULE_PROFILES: SecurityRuleProfile[] = [
  {
    category: 'sql-injection',
    defaultRuleId: 'yasa/sql-injection',
    shortDescription: 'SQL Injection',
    fullDescription:
      'Untrusted user input flows into a SQL query execution sink without proper parameterization or sanitization.',
    cweIds: ['CWE-89'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '9.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bsql(?:i|[\s_-]?injection)\b/i, /sqlinjection/i],
    sinkPatterns: [
      /\b(?:Statement|PreparedStatement|Session|cursor|conn|db|sqlx|gorm|pdo)\.execute\b/i,
      /\bexecute(?:Query|Update)\b/i,
      /\b(?:sql\.DB|gorm\.DB|sqlx\.DB|Session)\b.*\b(?:Query|Exec|Raw)\b/i,
      /\b(?:mysql_query|mysqli_query|pg_query)\b/i,
    ],
  },
  {
    category: 'command-injection',
    defaultRuleId: 'yasa/command-injection',
    shortDescription: 'OS Command Injection',
    fullDescription:
      'Untrusted user input reaches an operating system command execution sink, allowing arbitrary command execution.',
    cweIds: ['CWE-78'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '9.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [
      /\bcmdi\b/i,
      /\bcommand[\s_-]?injection\b/i,
      /commandinjection/i,
      /\bcommand[\s_-]?exec\b/i,
      /commandexec/i,
      /\bnodejs[\s_-]?exec\b/i,
    ],
    sinkPatterns: [
      /\bexec\.Command(?:Context)?\b/i,
      /\bRuntime\.getRuntime\(\)\.exec\b/i,
      /\bProcessBuilder\b/i,
      /\b(?:child_process|os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output)|shell_exec|passthru|proc_open)\b/i,
    ],
  },
  {
    category: 'code-injection',
    defaultRuleId: 'yasa/code-injection',
    shortDescription: 'Code Injection',
    fullDescription: 'Untrusted user input is evaluated dynamically as executable code or script expression.',
    cweIds: ['CWE-94'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '9.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bcode[\s_-]?(?:injection|exec)\b/i, /codeinjection/i, /codeexec/i, /vm2[\s_-]?run/i],
    sinkPatterns: [
      /\bScriptEngine\.eval\b/i,
      /\bGroovyClassLoader\.parseClass\b/i,
      /\bvm2\b/i,
      /\b(?:eval|execfile|create_function)\b/i,
    ],
  },
  {
    category: 'deserialization',
    defaultRuleId: 'yasa/unsafe-deserialization',
    shortDescription: 'Unsafe Deserialization of Untrusted Data',
    fullDescription:
      'Untrusted data is deserialized by an unsafe deserializer, potentially leading to remote code execution.',
    cweIds: ['CWE-502'],
    owaspCategories: ['A08:2021-Software-and-Data-Integrity-Failures'],
    securitySeverity: '9.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/deserializ/i, /unserialize/i],
    sinkPatterns: [
      /\b(?:node-serialize\.unserialize|pickle\.loads?|yaml\.unsafe_load|yaml\.load|ObjectInputStream|readObject|unserialize)\b/i,
    ],
  },
  {
    category: 'ssti',
    defaultRuleId: 'yasa/template-injection',
    shortDescription: 'Server-Side Template Injection (SSTI)',
    fullDescription:
      'Untrusted user input is interpolated directly into a server-side template definition, enabling template injection.',
    cweIds: ['CWE-1336'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '9.0',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bssti\b/i, /template[\s_-]?injection/i, /templateinjection/i],
    sinkPatterns: [/\b(?:render_template_string|Template\.Parse|jinja2\.Template|ejs\.render|pug\.render)\b/i],
  },
  {
    category: 'xxe',
    defaultRuleId: 'yasa/xxe',
    shortDescription: 'XML External Entity (XXE) Injection',
    fullDescription:
      'Untrusted XML input is parsed with external entity resolution enabled, allowing file disclosure or SSRF.',
    cweIds: ['CWE-611'],
    owaspCategories: ['A05:2021-Security-Misconfiguration'],
    securitySeverity: '8.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bxxe\b/i, /xml[\s_-]?external[\s_-]?entity/i],
    sinkPatterns: [
      /\b(?:simplexml_load_string|DOMDocument\.loadXML|DocumentBuilder\.parse|lxml\.etree\.fromstring)\b/i,
    ],
  },
  {
    category: 'ldap-injection',
    defaultRuleId: 'yasa/ldap-injection',
    shortDescription: 'LDAP Injection',
    fullDescription:
      'Untrusted user input is concatenated into an LDAP query filter or distinguished name without escaping.',
    cweIds: ['CWE-90'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '8.8',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bldapi\b/i, /ldap[\s_-]?injection/i, /ldapinjection/i],
    sinkPatterns: [/\b(?:ldap_search|ldap_list|ldap_read|DirContext\.search)\b/i],
  },
  {
    category: 'ssrf',
    defaultRuleId: 'yasa/ssrf',
    shortDescription: 'Server-Side Request Forgery (SSRF)',
    fullDescription: 'Untrusted user input controls the target URL or host of an outbound server-side network request.',
    cweIds: ['CWE-918'],
    owaspCategories: ['A10:2021-Server-Side-Request-Forgery'],
    securitySeverity: '8.6',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bssrf\b/i, /server[\s_-]?side[\s_-]?request[\s_-]?forgery/i],
    sinkPatterns: [
      /\bhttp\.(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)\b/i,
      /\b(?:requests\.(?:get|post|put|delete|request)|httpx\.|urllib\.request\.urlopen|curl_exec|axios\.(?:get|post|request))\b/i,
    ],
  },
  {
    category: 'path-traversal',
    defaultRuleId: 'yasa/path-traversal',
    shortDescription: 'Path Traversal / Arbitrary File Access',
    fullDescription: 'Untrusted user input is used in a filesystem path operation without validating path containment.',
    cweIds: ['CWE-22'],
    owaspCategories: [OWASP_A01_BROKEN_ACCESS],
    securitySeverity: '8.6',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [
      /path[\s_-]?traversal/i,
      /pathtraversal/i,
      /zip[\s_-]?slip/i,
      /file[\s_-]?operator/i,
      /arbitrary[\s_-]?file/i,
    ],
    sinkPatterns: [
      /\b(?:os\.Open(?:File)?|os\.ReadFile|os\.WriteFile|ioutil\.ReadFile|fs\.readFile(?:Sync)?|file_get_contents|file_put_contents)\b/i,
    ],
  },
  {
    category: 'prototype-pollution',
    defaultRuleId: 'yasa/prototype-pollution',
    shortDescription: 'Prototype Pollution',
    fullDescription: 'Untrusted user input controls object property keys merged into JavaScript prototypes.',
    cweIds: ['CWE-1321'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '8.1',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/prototype[\s_-]?pollution/i, /prototypepollution/i],
    sinkPatterns: [/\b(?:lodash\.merge|_.merge|deepmerge|Object\.assign)\b/i],
  },
  {
    category: 'xss',
    defaultRuleId: 'yasa/xss',
    shortDescription: 'Cross-Site Scripting (XSS)',
    fullDescription:
      'Untrusted user input is written to an HTTP response or DOM context without proper output encoding.',
    cweIds: ['CWE-79'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '7.5',
    defaultLevel: 'error',
    precision: 'high',
    attributePatterns: [/\bxss\b/i, /cross[\s_-]?site[\s_-]?scripting/i, /response[\s_-]?write/i],
    sinkPatterns: [/\b(?:innerHTML|document\.write|outerHTML)\b/i],
  },
  {
    category: 'broken-access-control',
    defaultRuleId: 'yasa/broken-access-control',
    shortDescription: 'Broken Access Control / IDOR',
    fullDescription:
      'Untrusted user-supplied identifier reaches an authorization-sensitive resource lookup without ownership checks.',
    cweIds: ['CWE-639'],
    owaspCategories: [OWASP_A01_BROKEN_ACCESS],
    securitySeverity: '7.5',
    defaultLevel: 'error',
    precision: 'medium',
    attributePatterns: [/level[\s_-]?authority/i, /\bidor\b/i, /broken[\s_-]?access[\s_-]?control/i],
    sinkPatterns: [],
  },
  {
    category: 'header-injection',
    defaultRuleId: 'yasa/header-injection',
    shortDescription: 'HTTP Header / CRLF Injection',
    fullDescription:
      'Untrusted user input flows into HTTP response headers, enabling CRLF injection or response splitting.',
    cweIds: ['CWE-113'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '6.5',
    defaultLevel: 'warning',
    precision: 'high',
    attributePatterns: [/header[\s_-]?injection/i, /headerinjection/i, /\bcrlf\b/i],
    sinkPatterns: [],
  },
  {
    category: 'info-leak',
    defaultRuleId: 'yasa/information-exposure',
    shortDescription: 'Information Exposure / Sensitive Data Leak',
    fullDescription: 'Potentially sensitive data flows to an external output sink without redaction.',
    cweIds: ['CWE-200'],
    owaspCategories: [OWASP_A01_BROKEN_ACCESS],
    securitySeverity: '6.5',
    defaultLevel: 'warning',
    precision: 'medium',
    attributePatterns: [/info[\s_-]?leak/i, /infoleak/i, /information[\s_-]?exposure/i],
    sinkPatterns: [],
  },
  {
    category: 'open-redirect',
    defaultRuleId: 'yasa/open-redirect',
    shortDescription: 'URL Redirection to Untrusted Site (Open Redirect)',
    fullDescription: 'Untrusted user input controls the target URL of an HTTP redirect response.',
    cweIds: ['CWE-601'],
    owaspCategories: [OWASP_A01_BROKEN_ACCESS],
    securitySeverity: '6.1',
    defaultLevel: 'warning',
    precision: 'high',
    attributePatterns: [/open[\s_-]?redirect/i, /openredirect/i, /url[\s_-]?redirect/i],
    sinkPatterns: [/\b(?:http\.Redirect|res\.redirect|sendRedirect)\b/i],
  },
  {
    category: 'csv-injection',
    defaultRuleId: 'yasa/csv-injection',
    shortDescription: 'CSV / Spreadsheet Formula Injection',
    fullDescription: 'Untrusted user input is written to CSV output without neutralizing leading formula characters.',
    cweIds: ['CWE-1236'],
    owaspCategories: [OWASP_A03_INJECTION],
    securitySeverity: '6.1',
    defaultLevel: 'warning',
    precision: 'medium',
    attributePatterns: [/csv[\s_-]?injection/i, /csvinjection/i, /formula[\s_-]?injection/i],
    sinkPatterns: [],
  },
  {
    category: 'log-injection',
    defaultRuleId: 'yasa/log-injection',
    shortDescription: 'Log Injection / Improper Output Neutralization for Logs',
    fullDescription: 'Untrusted user input is written directly to application logs without newline neutralization.',
    cweIds: ['CWE-117'],
    owaspCategories: ['A09:2021-Security-Logging-and-Monitoring-Failures'],
    securitySeverity: '5.3',
    defaultLevel: 'warning',
    precision: 'medium',
    attributePatterns: [/log[\s_-]?injection/i, /loginjection/i],
    sinkPatterns: [],
  },
]

const SARIF_210_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json'

/**
 * 将 CWE ID 格式化为 GitHub Code Scanning 标签 `external/cwe/cwe-NNN`
 * @param cweId CWE 编号（如 CWE-89）
 * @returns {string} 标准 CWE 标签
 */
function formatCweTag(cweId: string): string {
  const num = cweId.replace(/^cwe-/i, '')
  return `external/cwe/cwe-${num}`
}

/**
 * 将 OWASP 分类格式化为小写标签
 * @param owasp OWASP 分类名称
 * @returns {string} OWASP 标签
 */
function formatOwaspTag(owasp: string): string {
  return `owasp/${owasp.toLowerCase()}`
}

/**
 * 构造 MITRE CWE 官方说明文档链接
 * @param cweId CWE 编号
 * @returns {string} helpUri 链接
 */
function cweHelpUri(cweId: string): string {
  const num = cweId.replace(/^cwe-/i, '')
  return `https://cwe.mitre.org/data/definitions/${num}.html`
}

/**
 * 将任意规则属性名规范化为 kebab-case 规则 slug
 * @param raw 原始属性文本
 * @returns {string} 规范化后的 slug
 */
function normalizeRuleSlug(raw: string): string {
  const slug = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase()
    .replace(/[^a-z0-9/_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-/]+|[-/]+$/g, '')
  return slug || 'taint-flow'
}

/**
 * 校验 SARIF `security-severity` 是否为合法的 `"0"`–`"10"` 数值字符串（支持 `"9.85"`、`"9"`、`"10"` 等）
 * @param value 待校验值
 * @returns {boolean} 是否合法
 */
function isValidSecuritySeverity(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const trimmed = value.trim()
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return false
  const numeric = Number(trimmed)
  return Number.isFinite(numeric) && numeric >= 0 && numeric <= 10
}

/**
 * 计算规则的最终 ruleId
 * @param profile 命中的漏洞画像
 * @param explicitRuleId 显式传入的 ruleId
 * @param primaryAttribute 主 sinkAttribute
 * @returns {string} 规范化 ruleId
 */
function resolveProfileRuleId(
  profile: SecurityRuleProfile,
  explicitRuleId?: string,
  primaryAttribute?: string
): string {
  if (explicitRuleId && explicitRuleId.trim() !== '') {
    return explicitRuleId.trim()
  }
  if (primaryAttribute) {
    return `yasa/${normalizeRuleSlug(primaryAttribute)}`
  }
  return profile.defaultRuleId
}

/**
 * 基于命中的安全漏洞画像构建标准元数据对象
 * @param profile 安全规则画像
 * @param explicitRuleId 显式 ruleId
 * @param primaryAttribute 主 sinkAttribute
 * @returns {SarifSecurityMetadata} 标准安全元数据
 */
function buildMetadataFromProfile(
  profile: SecurityRuleProfile,
  explicitRuleId?: string,
  primaryAttribute?: string
): SarifSecurityMetadata {
  const tags = ['security', ...profile.cweIds.map(formatCweTag), ...profile.owaspCategories.map(formatOwaspTag)]
  const ruleId = resolveProfileRuleId(profile, explicitRuleId, primaryAttribute)

  return {
    category: profile.category,
    ruleId,
    shortDescription: primaryAttribute ? `${profile.shortDescription} (${primaryAttribute})` : profile.shortDescription,
    fullDescription: profile.fullDescription,
    cweIds: [...profile.cweIds],
    owaspCategories: [...profile.owaspCategories],
    securitySeverity: profile.securitySeverity,
    defaultLevel: profile.defaultLevel,
    precision: profile.precision,
    helpUri: profile.cweIds[0] ? cweHelpUri(profile.cweIds[0]) : undefined,
    tags,
  }
}

/**
 * 将驼峰/蛇形标识符拆词并拼接为用于属性匹配的语料串
 * @param parts 候选片段
 * @returns {string} 规范化语料串
 */
function normalizeMatchCorpus(parts: Array<string | undefined>): string {
  return parts
    .filter((v): v is string => typeof v === 'string' && v.trim() !== '')
    .map((v) => v.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2'))
    .join(' ')
}

/**
 * 规范化 sinkAttribute 字段为非空字符串数组
 * @param sinkAttribute 原始 sinkAttribute
 * @returns {string[]} 字符串数组
 */
function normalizeSinkAttributes(sinkAttribute: string | string[] | undefined): string[] {
  if (Array.isArray(sinkAttribute)) {
    return sinkAttribute.filter((a): a is string => typeof a === 'string' && a.trim() !== '').map((a) => a.trim())
  }
  if (typeof sinkAttribute === 'string' && sinkAttribute.trim() !== '') {
    return [sinkAttribute.trim()]
  }
  return []
}

/**
 * 按仅属性模式匹配漏洞画像
 * @param corpus 属性或消息文本语料
 * @returns {SecurityRuleProfile | null} 命中的画像
 */
function matchProfileByAttribute(corpus: string): SecurityRuleProfile | null {
  if (!corpus) return null
  for (const profile of SECURITY_RULE_PROFILES) {
    if (profile.attributePatterns.some((re) => re.test(corpus))) {
      return profile
    }
  }
  return null
}

/**
 * 仅对结构化 sinkRule 匹配漏洞画像（绝不将 sinkPatterns 用于自由文本 message）
 * @param sinkRule sink 规则签名
 * @returns {SecurityRuleProfile | null} 命中的画像
 */
function matchProfileBySinkRule(sinkRule: string): SecurityRuleProfile | null {
  if (!sinkRule) return null
  for (const profile of SECURITY_RULE_PROFILES) {
    if (
      profile.attributePatterns.some((re) => re.test(sinkRule)) ||
      profile.sinkPatterns.some((re) => re.test(sinkRule))
    ) {
      return profile
    }
  }
  return null
}

/**
 * 根据 YASA 规则名、sinkAttribute、sinkRule 或告警消息推断标准 SARIF 2.1.0 安全元数据
 * （CWE / OWASP Top 10 / GitHub Code Scanning security-severity）。
 * 注意：sinkPatterns 严格仅对 sinkRule 匹配，绝不用于自由文本 message，避免 "execute"/"eval" 误判 CWE-89/CWE-94。
 * @param input 规则推断输入
 * @returns {SarifSecurityMetadata} 推断出的安全元数据
 */
export function inferSarifSecurityMetadata(input: SarifRuleInferenceInput): SarifSecurityMetadata {
  const explicitRuleId =
    typeof input.ruleId === 'string' && input.ruleId.trim() !== '' ? input.ruleId.trim() : undefined
  const attributes = normalizeSinkAttributes(input.sinkAttribute)
  const primaryAttribute = attributes[0]

  // 第一阶段：优先匹配明确的 ruleId / sinkAttribute（最权威，零误分类）
  const attrProfile = matchProfileByAttribute(normalizeMatchCorpus([explicitRuleId, ...attributes]))
  if (attrProfile) {
    return buildMetadataFromProfile(attrProfile, explicitRuleId, primaryAttribute)
  }

  // 第二阶段：严格仅对结构化 sinkRule 匹配 sinkPatterns / attributePatterns
  const sinkRuleText = typeof input.sinkRule === 'string' ? input.sinkRule.trim() : ''
  const sinkProfile = matchProfileBySinkRule(sinkRuleText)
  if (sinkProfile) {
    return buildMetadataFromProfile(sinkProfile, explicitRuleId, primaryAttribute)
  }

  // 第三阶段：对自由文本 message 仅匹配明确漏洞类别名称（attributePatterns），绝不匹配 sinkPatterns
  const messageProfile = matchProfileByAttribute(normalizeMatchCorpus([input.message]))
  if (messageProfile) {
    return buildMetadataFromProfile(messageProfile, explicitRuleId, primaryAttribute)
  }

  // 第四阶段：未知规则安全回退（不臆造 CWE，保留 security 基础标签与中性严重度）
  const fallbackId =
    explicitRuleId ?? (primaryAttribute ? `yasa/${normalizeRuleSlug(primaryAttribute)}` : 'yasa/taint-flow')

  return {
    category: 'taint-flow',
    ruleId: fallbackId,
    shortDescription: primaryAttribute ? `Taint Flow (${primaryAttribute})` : 'Security Taint Flow',
    fullDescription: 'Untrusted data flows from a taint source to a sensitive sink.',
    cweIds: [],
    owaspCategories: [],
    securitySeverity: '5.0',
    defaultLevel: 'warning',
    precision: 'medium',
    tags: ['security'],
  }
}

/**
 * 合并字符串数组并保序去重
 * @param base 基础数组
 * @param additions 追加数组
 * @returns {string[]} 去重后的字符串数组
 */
function mergeUniqueStrings(base: unknown, additions: string[]): string[] {
  const existing = Array.isArray(base) ? base.filter((t): t is string => typeof t === 'string') : []
  return Array.from(new Set([...existing, ...additions]))
}

/**
 * 合并规则描述符的 properties 字段（保留合法的已有显式属性并补齐缺失 CWE / OWASP / tags）
 * @param existingProps 已有 properties 对象
 * @param metadata 推断出的安全元数据
 * @param allowSeverityUpgrade 当原规则未显式提供合法 security-severity 时是否允许以新推断值升级
 * @returns {SarifReportingDescriptor['properties']} 合并后的 properties
 */
function buildMergedRuleProperties(
  existingProps: Record<string, any>,
  metadata: SarifSecurityMetadata,
  allowSeverityUpgrade: boolean
): SarifReportingDescriptor['properties'] {
  const existingSeverity = existingProps[SECURITY_SEVERITY_KEY]
  const securitySeverity =
    !allowSeverityUpgrade && isValidSecuritySeverity(existingSeverity)
      ? existingSeverity.trim()
      : metadata.securitySeverity

  const properties: SarifReportingDescriptor['properties'] = {
    ...existingProps,
    tags: mergeUniqueStrings(existingProps.tags, metadata.tags),
    [SECURITY_SEVERITY_KEY]: securitySeverity,
    precision: typeof existingProps.precision === 'string' ? existingProps.precision : metadata.precision,
  }

  const hasExistingCwe = Array.isArray(existingProps.cwe) && existingProps.cwe.length > 0
  if (metadata.cweIds.length > 0 && !hasExistingCwe) {
    properties.cwe = [...metadata.cweIds]
  }
  const hasExistingOwasp = Array.isArray(existingProps.owasp) && existingProps.owasp.length > 0
  if (metadata.owaspCategories.length > 0 && !hasExistingOwasp) {
    properties.owasp = [...metadata.owaspCategories]
  }
  return properties
}

/**
 * 构建或无损合并 SARIF 2.1.0 `tool.driver.rules[]` 规则描述符。
 * 已有显式字段（shortDescription / helpUri / security-severity / tags）优先保留，仅在缺失时富化。
 * @param ruleId 规范化规则 ID
 * @param metadata 推断出的安全元数据
 * @param existingRule 可选已有规则描述符
 * @returns {SarifReportingDescriptor} 富化后的规则描述符
 */
export function buildSarifRuleDescriptor(
  ruleId: string,
  metadata: SarifSecurityMetadata,
  existingRule?: Record<string, any>
): SarifReportingDescriptor {
  const existingProps =
    existingRule?.properties && typeof existingRule.properties === 'object' ? existingRule.properties : {}
  const properties = buildMergedRuleProperties(existingProps, metadata, false)

  const descriptor: SarifReportingDescriptor = {
    ...(existingRule || {}),
    id: ruleId,
    shortDescription:
      typeof existingRule?.shortDescription?.text === 'string'
        ? existingRule.shortDescription
        : { text: metadata.shortDescription },
    fullDescription:
      typeof existingRule?.fullDescription?.text === 'string'
        ? existingRule.fullDescription
        : { text: metadata.fullDescription },
    defaultConfiguration:
      typeof existingRule?.defaultConfiguration?.level === 'string'
        ? existingRule.defaultConfiguration
        : { level: metadata.defaultLevel },
    properties,
  }

  if (typeof existingRule?.helpUri === 'string' && existingRule.helpUri.trim() !== '') {
    descriptor.helpUri = existingRule.helpUri
  } else if (metadata.helpUri) {
    descriptor.helpUri = metadata.helpUri
  }

  return descriptor
}

/**
 * 选择重复规则合并后的有效 security-severity（优先保留显式声明的合法值）
 * @param priorSeverity 先前规则的严重度
 * @param priorExplicit 先前规则是否显式声明
 * @param incomingSeverity 新规则的严重度
 * @param incomingExplicit 新规则是否显式声明
 * @returns {string} 合并后的 security-severity
 */
function pickMergedSeverity(
  priorSeverity: unknown,
  priorExplicit: boolean,
  incomingSeverity: unknown,
  incomingExplicit: boolean
): string {
  if (priorExplicit && isValidSecuritySeverity(priorSeverity)) return priorSeverity.trim()
  if (incomingExplicit && isValidSecuritySeverity(incomingSeverity)) return incomingSeverity.trim()
  if (isValidSecuritySeverity(priorSeverity)) return priorSeverity.trim()
  if (isValidSecuritySeverity(incomingSeverity)) return incomingSeverity.trim()
  return '5.0'
}

/**
 * 合并非空字符串数组字段（当目标缺失时从新规则补齐）
 * @param targetArr 目标数组
 * @param incomingArr 来源数组
 * @returns {string[] | undefined} 合并结果
 */
function pickNonEmptyStringArray(targetArr: unknown, incomingArr: unknown): string[] | undefined {
  if (Array.isArray(targetArr) && targetArr.length > 0) return targetArr as string[]
  if (Array.isArray(incomingArr) && incomingArr.length > 0) return [...(incomingArr as string[])]
  return undefined
}

/**
 * 无损合并同 ID 的重复规则描述符（保留先出现规则的显式字段，补齐后出现规则的缺失字段）
 * @param prior 已有目标规则条目
 * @param incoming 同 ID 的新增/重复规则
 * @param incomingHasExplicitSeverity 新规则是否显式提供合法 security-severity
 * @returns {SarifReportingDescriptor} 合并后的规则
 */
function mergeDuplicateRuleDescriptors(
  prior: IndexedRuleEntry,
  incoming: Record<string, any>,
  incomingHasExplicitSeverity: boolean
): SarifReportingDescriptor {
  const target = prior.rule
  const targetProps = target.properties || { tags: [], [SECURITY_SEVERITY_KEY]: '5.0' }
  const incomingProps = incoming.properties && typeof incoming.properties === 'object' ? incoming.properties : {}
  const incomingTags = Array.isArray(incomingProps.tags)
    ? incomingProps.tags.filter((t: unknown): t is string => typeof t === 'string')
    : []

  const mergedProps: SarifReportingDescriptor['properties'] = {
    ...incomingProps,
    ...targetProps,
    tags: mergeUniqueStrings(targetProps.tags, incomingTags),
    [SECURITY_SEVERITY_KEY]: pickMergedSeverity(
      targetProps[SECURITY_SEVERITY_KEY],
      prior.hasExplicitSeverity,
      incomingProps[SECURITY_SEVERITY_KEY],
      incomingHasExplicitSeverity
    ),
  }

  const cwe = pickNonEmptyStringArray(mergedProps.cwe, incomingProps.cwe)
  if (cwe) mergedProps.cwe = cwe
  const owasp = pickNonEmptyStringArray(mergedProps.owasp, incomingProps.owasp)
  if (owasp) mergedProps.owasp = owasp

  const merged: SarifReportingDescriptor = {
    ...incoming,
    ...target,
    id: target.id,
    properties: mergedProps,
  }
  if (!merged.helpUri && typeof incoming.helpUri === 'string' && incoming.helpUri.trim() !== '') {
    merged.helpUri = incoming.helpUri
  }
  return merged
}

/**
 * 收集并按 `id.trim()` 去重合并 run.tool.driver.rules 中的已有规则
 * @param existingRules 原始 rules 数组
 * @returns {object} 去重后的规则数组与按 ID 索引映射
 */
function indexAndDeduplicateExistingRules(existingRules: Record<string, any>[]): {
  rulesById: Map<string, IndexedRuleEntry>
  finalRules: SarifReportingDescriptor[]
} {
  const rulesById = new Map<string, IndexedRuleEntry>()
  const finalRules: SarifReportingDescriptor[] = []

  for (const existing of existingRules) {
    if (!existing || typeof existing.id !== 'string') continue
    const normalizedId = existing.id.trim()
    if (!normalizedId) continue

    const inferred = inferSarifSecurityMetadata({
      ruleId: normalizedId,
      message: existing.shortDescription?.text,
    })
    const merged = buildSarifRuleDescriptor(normalizedId, inferred, { ...existing, id: normalizedId })
    const hasExplicitSeverity = isValidSecuritySeverity(existing.properties?.[SECURITY_SEVERITY_KEY])
    const hasExplicitLevel = typeof existing.defaultConfiguration?.level === 'string'

    const prior = rulesById.get(normalizedId)
    if (prior) {
      prior.rule = mergeDuplicateRuleDescriptors(prior, merged, hasExplicitSeverity)
      prior.hasExplicitSeverity = prior.hasExplicitSeverity || hasExplicitSeverity
      prior.hasExplicitLevel = prior.hasExplicitLevel || hasExplicitLevel
      finalRules[prior.index] = prior.rule
    } else {
      const entry: IndexedRuleEntry = {
        index: finalRules.length,
        rule: merged,
        hasExplicitSeverity,
        hasExplicitLevel,
      }
      rulesById.set(normalizedId, entry)
      finalRules.push(merged)
    }
  }

  return { rulesById, finalRules }
}

/**
 * 当已有规则缺少 CWE 而关联 result 推断出明确 CWE 时，执行无损回填补全
 * @param entry 已索引规则条目
 * @param metadata 从 result 推断出的安全元数据
 */
function backfillRuleMetadataIfMissing(entry: IndexedRuleEntry, metadata: SarifSecurityMetadata): void {
  const existingCwe = entry.rule.properties?.cwe
  const hasCwe = Array.isArray(existingCwe) && existingCwe.length > 0
  if (hasCwe || metadata.cweIds.length === 0) return

  const allowSeverityUpgrade = !entry.hasExplicitSeverity
  const nextProps = buildMergedRuleProperties(entry.rule.properties, metadata, allowSeverityUpgrade)
  entry.rule.properties = nextProps

  if (!entry.rule.helpUri && metadata.helpUri) {
    entry.rule.helpUri = metadata.helpUri
  }
  if (!entry.hasExplicitLevel) {
    entry.rule.defaultConfiguration = { level: metadata.defaultLevel }
  }
}

/**
 * 富化单个 SARIF run 中的规则目录与全部 results 的 ruleId / ruleIndex
 * @param run SARIF run 对象
 */
function enrichSingleSarifRun(run: Record<string, any>): void {
  if (!run.tool || typeof run.tool !== 'object') run.tool = {}
  if (!run.tool.driver || typeof run.tool.driver !== 'object') {
    run.tool.driver = { name: 'yasa' }
  }

  const existingRules: Record<string, any>[] = Array.isArray(run.tool.driver.rules) ? [...run.tool.driver.rules] : []
  const { rulesById, finalRules } = indexAndDeduplicateExistingRules(existingRules)

  const results = Array.isArray(run.results) ? run.results : []
  for (const result of results) {
    if (!result || typeof result !== 'object') continue

    const rawRuleId = typeof result.ruleId === 'string' ? result.ruleId.trim() : ''
    const metadata = inferSarifSecurityMetadata({
      ruleId: rawRuleId || undefined,
      sinkAttribute: result.sinkInfo?.sinkAttribute,
      sinkRule: result.sinkInfo?.sinkRule,
      message: result.message?.text,
    })

    const effectiveRuleId = rawRuleId || metadata.ruleId
    // 始终规范化 result.ruleId，确保与 rules[result.ruleIndex].id 严格一致（修复空白字符串 ruleId）
    result.ruleId = effectiveRuleId

    let ruleEntry = rulesById.get(effectiveRuleId)
    if (!ruleEntry) {
      const descriptor = buildSarifRuleDescriptor(effectiveRuleId, metadata)
      ruleEntry = {
        index: finalRules.length,
        rule: descriptor,
        hasExplicitSeverity: false,
        hasExplicitLevel: false,
      }
      rulesById.set(effectiveRuleId, ruleEntry)
      finalRules.push(descriptor)
    } else {
      backfillRuleMetadataIfMissing(ruleEntry, metadata)
      finalRules[ruleEntry.index] = ruleEntry.rule
    }

    result.ruleIndex = ruleEntry.index
  }

  run.tool.driver.rules = finalRules
}

/**
 * 对 SARIF 2.1.0 报告对象执行安全元数据自动富化（完全向后兼容）：
 * - 保留所有已有 `result.ruleId`、`tool.driver.rules[]` 与自定义扩展属性
 * - 对 `existingRules` 按 `id.trim()` 去重并无损补全缺失 CWE 元数据
 * - 始终规范化 `result.ruleId` 与 `result.ruleIndex`，严格满足 SARIF 2.1.0 规范一致性
 * @param sarifReport SARIF 报告对象
 * @returns {T} 富化后的 SARIF 报告对象
 */
export function enrichSarifSecurityMetadata<T extends Record<string, any>>(sarifReport: T): T {
  if (!sarifReport || typeof sarifReport !== 'object') return sarifReport

  if (!sarifReport.$schema) {
    ;(sarifReport as Record<string, any>).$schema = SARIF_210_SCHEMA_URI
  }

  if (!Array.isArray(sarifReport.runs)) return sarifReport

  for (const run of sarifReport.runs) {
    if (run && typeof run === 'object') {
      enrichSingleSarifRun(run)
    }
  }

  return sarifReport
}

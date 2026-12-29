const fs = require('fs')
const path = require('path')

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_java_mybatis_input'
const ATTRIBUTE = 'JavaMyBatisSqlInjection'
const SUPPORTED_STATEMENTS = ['select', 'insert', 'update', 'delete']

/**
 * Java MyBatis `${}` SQL 注入 checker。
 *
 * MyBatis 的 `#{}` 会生成 JDBC PreparedStatement 参数占位符，而 `${}` 是纯字符串拼接。
 * 当 mapper XML 或 `@Select/@Update/@Insert/@Delete` 注解中的 SQL 语句出现 `${}` 时，
 * 用户可控字段会被直接拼进 SQL，造成 SQL 注入。该检查器独立于 Java 污点分析运行，
 * 只扫描 mapper 文件中的危险写法，避免把普通 `#{}` 参数绑定误报为漏洞。
 */
class MyBatisSqlInjectionChecker extends Checker {
  hasScanned: boolean

  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
    this.hasScanned = false
  }

  triggerAtStartOfAnalyze(): void {
    if (this.hasScanned) return
    this.hasScanned = true
    const root = Config.maindir
    if (!root) return
    const files = this.collectFiles(root)
    for (const file of files) {
      if (file.endsWith('.xml')) this.scanMapperXml(file)
      else if (file.endsWith('.java')) this.scanMapperAnnotations(file)
    }
  }

  collectFiles(dir: string): string[] {
    const result: string[] = []
    const walk = (current: string): void => {
      let entries: any[] = []
      try {
        entries = fs.readdirSync(current, { withFileTypes: true })
      } catch {
        return
      }
      for (const entry of entries) {
        if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'target') continue
        const fullPath = path.join(current, entry.name)
        if (entry.isDirectory()) walk(fullPath)
        else if (entry.isFile()) result.push(fullPath)
      }
    }
    walk(dir)
    return result
  }

  lineNumberAt(content: string, index: number): number {
    return content.slice(0, index).split('\n').length
  }

  lineTextAt(content: string, line: number): string {
    return content.split('\n')[line - 1]?.trim() ?? ''
  }

  scanMapperXml(file: string): void {
    let content = ''
    try {
      content = fs.readFileSync(file, 'utf8')
    } catch {
      return
    }
    if (!/<mapper\b/i.test(content)) return
    const statementRe = new RegExp(
      `<(${SUPPORTED_STATEMENTS.join('|')})\\b[^>]*\\bid\\s*=\\s*["']([^"']+)["'][^>]*>([\\s\\S]*?)<\\/\\1>`,
      'gi'
    )
    let match: RegExpExecArray | null
    while ((match = statementRe.exec(content)) !== null) {
      const [full, tag, id, body] = match
      const dangerousRe = /\$\{[^}]*\}/g
      let dangerous: RegExpExecArray | null
      while ((dangerous = dangerousRe.exec(body)) !== null) {
        const absoluteIndex = match.index + full.indexOf(body) + dangerous.index
        const line = this.lineNumberAt(content, absoluteIndex)
        this.recordFinding(file, line, this.lineTextAt(content, line), `${tag} ${id}`, dangerous[0])
      }
    }
  }

  scanMapperAnnotations(file: string): void {
    let content = ''
    try {
      content = fs.readFileSync(file, 'utf8')
    } catch {
      return
    }
    const annotationRe = /@(Select|Update|Insert|Delete)\s*\(/g
    let match: RegExpExecArray | null
    while ((match = annotationRe.exec(content)) !== null) {
      const start = match.index
      let depth = 0
      let end = start
      for (let i = start; i < content.length; i++) {
        const ch = content[i]
        if (ch === '(') depth++
        else if (ch === ')') {
          depth--
          if (depth === 0) {
            end = i + 1
            break
          }
        }
      }
      const annotationText = content.slice(start, end)
      if (!/\$\{[^}]*\}/.test(annotationText)) continue
      const line = this.lineNumberAt(content, start)
      this.recordFinding(
        file,
        line,
        this.lineTextAt(content, line),
        match[1].toLowerCase(),
        annotationText.match(/\$\{[^}]*\}/)?.[0] ?? '${}'
      )
    }
  }

  recordFinding(file: string, line: number, snippet: string, statement: string, expression: string): void {
    const loc = {
      sourcefile: file,
      start: { line, column: 1 },
      end: { line, column: snippet.length + 1 },
    }
    const node = {
      type: 'MyBatisSql',
      loc,
      _prettyPrint: snippet,
      _meta: { nodehash: `${CHECKER_ID}:${file}:${line}` },
    }
    const finding = {
      type: 'java_mybatis_sql_injection',
      issue: ATTRIBUTE,
      desc: `MyBatis ${statement} uses ${expression} string substitution instead of #{} parameter binding, which can lead to SQL injection`,
      sourcefile: file,
      node,
      trace: [],
      sinkRule: `mybatis_${expression}`,
      sinkAttribute: [ATTRIBUTE],
      sinkInfo: {
        sinkRule: `mybatis_${expression}`,
        sinkAttribute: [ATTRIBUTE],
      },
      entrypoint: {
        filePath: file,
        functionName: statement,
        attribute: 'MyBatisMapper',
        type: 'xml',
      },
      issuecause: `${ATTRIBUTE}:${file}:${line}`,
    }
    if (TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }
}

module.exports = MyBatisSqlInjectionChecker

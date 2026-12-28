import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

import {
  buildSarifRuleDescriptor,
  enrichSarifSecurityMetadata,
  inferSarifSecurityMetadata,
} from '../../src/util/sarif-security-metadata'

const { prepareResult, prepareLocation, prepareTrace, prepareSarifFormat } = require('../../src/engine/analyzer/common/sarif')
const { execute } = require('../../src/interface/starter')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

const GITHUB_SEVERITY_RE = /^(?:[0-9]\.[0-9]|10\.0)$/
const GITHUB_CWE_TAG_RE = /^external\/cwe\/cwe-\d+$/

describe('SARIF 2.1.0 安全规则元数据（CWE / OWASP / security-severity）富化', function () {
  this.timeout(90000)

  describe('1. 常见漏洞类别元数据推断（覆盖 Go / Java / JS / Python / PHP）', () => {
    const cases: Array<{
      name: string
      input: { ruleId?: string; sinkAttribute?: string; sinkRule?: string; message?: string }
      expectedCwe: string
      expectedOwasp: string
      minSeverity: number
    }> = [
      {
        name: 'SQL Injection -> CWE-89',
        input: { sinkAttribute: 'GoSqlInjection', sinkRule: 'Query' },
        expectedCwe: 'CWE-89',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 9.0,
      },
      {
        name: 'OS Command Injection -> CWE-78',
        input: { sinkAttribute: 'JavaCommandExec', sinkRule: 'Runtime.getRuntime().exec' },
        expectedCwe: 'CWE-78',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 9.0,
      },
      {
        name: 'Path Traversal / ZipSlip -> CWE-22',
        input: { sinkAttribute: 'PythonPathTraversal', sinkRule: 'open' },
        expectedCwe: 'CWE-22',
        expectedOwasp: 'A01:2021-Broken-Access-Control',
        minSeverity: 8.0,
      },
      {
        name: 'ZipSlip alias -> CWE-22',
        input: { sinkAttribute: 'ZipSlip', sinkRule: 'zip.Extract' },
        expectedCwe: 'CWE-22',
        expectedOwasp: 'A01:2021-Broken-Access-Control',
        minSeverity: 8.0,
      },
      {
        name: 'SSRF -> CWE-918',
        input: { sinkAttribute: 'GoSSRF', sinkRule: 'http.Get' },
        expectedCwe: 'CWE-918',
        expectedOwasp: 'A10:2021-Server-Side-Request-Forgery',
        minSeverity: 8.0,
      },
      {
        name: 'XSS -> CWE-79',
        input: { sinkAttribute: 'NodejsXSS', sinkRule: 'res.send' },
        expectedCwe: 'CWE-79',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 7.0,
      },
      {
        name: 'XXE -> CWE-611',
        input: { sinkAttribute: 'PhpXXE', sinkRule: 'simplexml_load_string' },
        expectedCwe: 'CWE-611',
        expectedOwasp: 'A05:2021-Security-Misconfiguration',
        minSeverity: 8.0,
      },
      {
        name: 'Deserialization -> CWE-502',
        input: { sinkAttribute: 'PythonDeserialization', sinkRule: 'pickle.loads' },
        expectedCwe: 'CWE-502',
        expectedOwasp: 'A08:2021-Software-and-Data-Integrity-Failures',
        minSeverity: 9.0,
      },
      {
        name: 'SSTI / Template Injection -> CWE-1336',
        input: { sinkAttribute: 'GoTemplateInjection', sinkRule: 'template.New' },
        expectedCwe: 'CWE-1336',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 8.5,
      },
      {
        name: 'Open Redirect -> CWE-601',
        input: { sinkAttribute: 'OpenRedirect', sinkRule: 'http.Redirect' },
        expectedCwe: 'CWE-601',
        expectedOwasp: 'A01:2021-Broken-Access-Control',
        minSeverity: 6.0,
      },
      {
        name: 'Code Injection -> CWE-94',
        input: { sinkAttribute: 'PhpCodeInjection', sinkRule: 'eval' },
        expectedCwe: 'CWE-94',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 9.0,
      },
      {
        name: 'Prototype Pollution -> CWE-1321',
        input: { sinkAttribute: 'PrototypePollution', sinkRule: 'lodash.merge' },
        expectedCwe: 'CWE-1321',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 8.0,
      },
      {
        name: 'LDAP Injection -> CWE-90',
        input: { sinkAttribute: 'PhpLDAPInjection', sinkRule: 'ldap_search' },
        expectedCwe: 'CWE-90',
        expectedOwasp: 'A03:2021-Injection',
        minSeverity: 8.0,
      },
    ]

    for (const tc of cases) {
      it(`应准确映射 ${tc.name}`, () => {
        const meta = inferSarifSecurityMetadata(tc.input)
        assert.ok(meta.cweIds.includes(tc.expectedCwe), `expected ${tc.expectedCwe}, got ${JSON.stringify(meta.cweIds)}`)
        assert.ok(
          meta.owaspCategories.includes(tc.expectedOwasp),
          `expected ${tc.expectedOwasp}, got ${JSON.stringify(meta.owaspCategories)}`
        )
        assert.match(meta.securitySeverity, GITHUB_SEVERITY_RE)
        assert.ok(parseFloat(meta.securitySeverity) >= tc.minSeverity)
        assert.ok(meta.tags.includes('security'))
        assert.ok(
          meta.tags.includes(`external/cwe/${tc.expectedCwe.toLowerCase()}`),
          `expected GitHub CWE tag in ${JSON.stringify(meta.tags)}`
        )
        assert.ok(meta.helpUri?.startsWith('https://cwe.mitre.org/data/definitions/'))
      })
    }

    it('当 sinkAttribute 为占位值时应通过 sinkRule 准确回退推断 CWE', () => {
      const meta = inferSarifSecurityMetadata({
        sinkAttribute: 'abcde',
        sinkRule: 'Runtime.getRuntime().exec',
      })
      assert.deepStrictEqual(meta.cweIds, ['CWE-78'])
      assert.strictEqual(meta.securitySeverity, '9.8')
    })

    it('未知规则应安全回退：保留 security 标签与有效 security-severity，不臆造 CWE', () => {
      const meta = inferSarifSecurityMetadata({
        sinkAttribute: 'CustomInternalPolicyCheck',
        sinkRule: 'myOrg.customAudit',
      })
      assert.deepStrictEqual(meta.cweIds, [])
      assert.deepStrictEqual(meta.owaspCategories, [])
      assert.match(meta.securitySeverity, GITHUB_SEVERITY_RE)
      assert.strictEqual(meta.securitySeverity, '5.0')
      assert.deepStrictEqual(meta.tags, ['security'])
      assert.strictEqual(meta.helpUri, undefined)
    })

    it('自由文本 message 中的 execute/eval 词汇绝不应误判为 CWE-89 或 CWE-94，仅带 SQL 上下文的 sinkRule 才匹配 SQLi', () => {
      const executeMsg = inferSarifSecurityMetadata({
        sinkAttribute: 'CustomPolicy',
        message: 'Untrusted data can execute custom workflow',
      })
      assert.deepStrictEqual(executeMsg.cweIds, [], `expected no CWE for generic execute message, got ${executeMsg.cweIds}`)

      const evalMsg = inferSarifSecurityMetadata({
        sinkAttribute: 'CustomPolicy',
        message: 'Untrusted input can eval business rule expression',
      })
      assert.deepStrictEqual(evalMsg.cweIds, [], `expected no CWE for generic eval message, got ${evalMsg.cweIds}`)

      const nonSqlExecuteSink = inferSarifSecurityMetadata({
        sinkAttribute: 'CustomPolicy',
        sinkRule: 'workflowEngine.execute',
      })
      assert.deepStrictEqual(nonSqlExecuteSink.cweIds, [])

      const sqlContextSink = inferSarifSecurityMetadata({
        sinkAttribute: 'GenericSink',
        sinkRule: 'PreparedStatement.execute',
      })
      assert.deepStrictEqual(sqlContextSink.cweIds, ['CWE-89'])

      const cursorSink = inferSarifSecurityMetadata({
        sinkAttribute: 'GenericSink',
        sinkRule: 'cursor.execute',
      })
      assert.deepStrictEqual(cursorSink.cweIds, ['CWE-89'])
    })
  })

  describe('2. SARIF 2.1.0 向后兼容、去重与显式字段优先保留', () => {
    it('prepareSarifFormat 应自动生成去重后的 tool.driver.rules[] 并关联 ruleId / ruleIndex', () => {
      const loc = prepareLocation(10, 1, 10, 20, 'main.go', 'db.Query(q)', 'hash-1')
      const trace = prepareTrace([loc])
      const r1 = prepareResult(
        'SQL injection in listUsers',
        'error',
        1,
        { functionName: 'listUsers' },
        { sinkRule: 'Query', sinkAttribute: ['GoSqlInjection'] },
        trace,
        loc,
        [],
        []
      )
      const r2 = prepareResult(
        'SQL injection in getUser',
        'error',
        1,
        { functionName: 'getUser' },
        { sinkRule: 'Query', sinkAttribute: ['GoSqlInjection'] },
        trace,
        loc,
        [],
        []
      )
      const r3 = prepareResult(
        'SSRF in proxy',
        'error',
        1,
        { functionName: 'proxy' },
        { sinkRule: 'http.Get', sinkAttribute: ['GoSSRF'] },
        trace,
        loc,
        [],
        []
      )

      const sarif = prepareSarifFormat([r1, r2, r3], [])
      assert.strictEqual(sarif.version, '2.1.0')
      assert.strictEqual(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json')

      const run = sarif.runs[0]
      assert.strictEqual(run.tool.driver.rules.length, 2, 'two findings with same rule should share one rule descriptor')
      assert.strictEqual(run.results[0].ruleId, 'yasa/go-sql-injection')
      assert.strictEqual(run.results[1].ruleId, 'yasa/go-sql-injection')
      assert.strictEqual(run.results[0].ruleIndex, 0)
      assert.strictEqual(run.results[1].ruleIndex, 0)
      assert.strictEqual(run.results[2].ruleId, 'yasa/go-ssrf')
      assert.strictEqual(run.results[2].ruleIndex, 1)

      const sqliRule = run.tool.driver.rules[0]
      assert.ok(sqliRule.properties.tags.includes('external/cwe/cwe-89'))
      assert.strictEqual(sqliRule.properties['security-severity'], '9.8')
    })

    it('已有显式 ruleId、security-severity、shortDescription 与自定义 tags 必须优先保留（无损合并）', () => {
      const existingSarif = {
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'yasa',
                version: '0.1',
                rules: [
                  {
                    id: 'custom/sql-rule',
                    shortDescription: { text: 'Custom Org SQLi Rule' },
                    properties: {
                      tags: ['org/critical'],
                      'security-severity': '9.1',
                    },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: 'custom/sql-rule',
                message: { text: 'SQL injection detected' },
                sinkInfo: { sinkRule: 'Query', sinkAttribute: ['GoSqlInjection'] },
              },
            ],
          },
        ],
      }

      const enriched = enrichSarifSecurityMetadata(existingSarif)
      const rule = enriched.runs[0].tool.driver.rules[0]
      assert.strictEqual(rule.id, 'custom/sql-rule')
      assert.strictEqual(rule.shortDescription.text, 'Custom Org SQLi Rule')
      assert.strictEqual(rule.properties['security-severity'], '9.1')
      assert.ok(rule.properties.tags.includes('org/critical'))
      assert.ok(rule.properties.tags.includes('external/cwe/cwe-89'))
      assert.strictEqual(enriched.runs[0].results[0].ruleId, 'custom/sql-rule')
      assert.strictEqual(enriched.runs[0].results[0].ruleIndex, 0)

      // buildSarifRuleDescriptor 直接合并校验
      const meta = inferSarifSecurityMetadata({ sinkAttribute: 'GoSSRF' })
      const merged = buildSarifRuleDescriptor('custom/ssrf', meta, {
        helpUri: 'https://internal.example.com/rules/ssrf',
        properties: { tags: ['team-sec'], 'security-severity': '8.2' },
      })
      assert.strictEqual(merged.helpUri, 'https://internal.example.com/rules/ssrf')
      assert.strictEqual(merged.properties['security-severity'], '8.2')
      assert.ok(merged.properties.tags.includes('team-sec'))
      assert.ok(merged.properties.tags.includes('external/cwe/cwe-918'))
    })

    it('空白 result.ruleId 应规范化并与 rules[ruleIndex].id 一致；重复 existingRules 应去重合并并无损补全缺失 CWE', () => {
      const report = {
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'yasa',
                rules: [
                  {
                    id: '  org/custom-db-check  ',
                    shortDescription: { text: 'Org DB Check' },
                    properties: { tags: ['team/data'] },
                  },
                  {
                    id: 'org/custom-db-check',
                    properties: { tags: ['team/security'], 'security-severity': '9.85' },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: '   ',
                message: { text: 'Untrusted input reaches SSRF sink' },
                sinkInfo: { sinkRule: 'http.Get', sinkAttribute: ['GoSSRF'] },
              },
              {
                ruleId: ' org/custom-db-check ',
                message: { text: 'Taint reaches query' },
                sinkInfo: { sinkRule: 'db.Query', sinkAttribute: ['GoSqlInjection'] },
              },
            ],
          },
        ],
      }

      const enriched = enrichSarifSecurityMetadata(report)
      const run = enriched.runs[0]

      // 重复 existingRules 应按 id.trim() 去重合并（共 2 条规则：org/custom-db-check + yasa/go-ssrf）
      assert.strictEqual(run.tool.driver.rules.length, 2)

      // 空白 ruleId 被规范化且与 rules[ruleIndex].id 严格一致
      const r0 = run.results[0]
      assert.strictEqual(r0.ruleId, 'yasa/go-ssrf')
      assert.strictEqual(run.tool.driver.rules[r0.ruleIndex].id, r0.ruleId)

      // 已存在的 org/custom-db-check 保留自定义描述与两份重复规则的 tags，并无损补全 CWE-89
      const r1 = run.results[1]
      assert.strictEqual(r1.ruleId, 'org/custom-db-check')
      const mergedRule = run.tool.driver.rules[r1.ruleIndex]
      assert.strictEqual(mergedRule.id, 'org/custom-db-check')
      assert.strictEqual(mergedRule.shortDescription.text, 'Org DB Check')
      assert.ok(mergedRule.properties.tags.includes('team/data'))
      assert.ok(mergedRule.properties.tags.includes('team/security'))
      assert.ok(mergedRule.properties.tags.includes('external/cwe/cwe-89'))
      assert.deepStrictEqual(mergedRule.properties.cwe, ['CWE-89'])
      assert.strictEqual(mergedRule.properties['security-severity'], '9.85')
    })

    it('合法的 security-severity 数值字符串（"9.85"、"9"、"10"、"0"）不应被覆写，越界或非法值才回退', () => {
      const meta = inferSarifSecurityMetadata({ sinkAttribute: 'GoSqlInjection' })

      for (const validSev of ['9.85', '9', '10', '0', '7.25']) {
        const desc = buildSarifRuleDescriptor('custom/sev', meta, {
          properties: { 'security-severity': validSev },
        })
        assert.strictEqual(desc.properties['security-severity'], validSev, `expected "${validSev}" preserved`)
      }

      for (const invalidSev of ['10.1', '-1', 'high', '', '99']) {
        const desc = buildSarifRuleDescriptor('custom/sev', meta, {
          properties: { 'security-severity': invalidSev },
        })
        assert.strictEqual(desc.properties['security-severity'], '9.8', `expected invalid "${invalidSev}" replaced`)
      }
    })
  })

  describe('3. 真实 uast4go 端到端扫描产出 report.sarif 验证', () => {
    it('真实 Go 扫描生成的 report.sarif 应包含完整 SARIF 2.1.0 tool.driver.rules CWE 与 security-severity 元数据', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sarif-e2e-'))
      const srcDir = path.join(tmpDir, 'src')
      const reportDir = path.join(tmpDir, 'report')
      fs.mkdirSync(srcDir, { recursive: true })
      fs.mkdirSync(reportDir, { recursive: true })

      const goCode = `package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func handle(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db, _ := sql.Open("mysql", "dsn")
	db.Query("SELECT * FROM users WHERE name = '" + q + "'")
	exec.Command("sh", "-c", q)
	http.Get("http://internal/" + q)
}

func main() {
	http.HandleFunc("/search", handle)
}
`
      const ruleConfig = [
        {
          checkerIds: ['taint_flow_go_input', 'taint_flow_go_http_input'],
          sources: {},
          sinks: {
            FuncCallTaintSink: [
              { fsig: 'Query', calleeType: '*sql.DB', args: [0], attribute: 'GoSqlInjection' },
              { fsig: 'exec.Command', calleeType: '', args: ['*'], attribute: 'GoCommandInjection' },
              { fsig: 'http.Get', calleeType: '', args: [0], attribute: 'GoSSRF' },
            ],
          },
        },
      ]

      const goFile = path.join(srcDir, 'main.go')
      const ruleFile = path.join(tmpDir, 'rule_config.json')
      fs.writeFileSync(goFile, goCode, 'utf8')
      fs.writeFileSync(path.join(srcDir, 'go.mod'), 'module sarifdemo\n\ngo 1.22\n', 'utf8')
      fs.writeFileSync(ruleFile, JSON.stringify(ruleConfig, null, 2), 'utf8')

      try {
        BasicRuleHandler.setPreprocessReady(false)
        await execute(null, [
          srcDir,
          '--ruleConfigFile',
          ruleFile,
          '--analyzer',
          'GoAnalyzer',
          '--checkerIds',
          'taint_flow_go_http_input,taint_flow_go_input',
          '--report',
          reportDir,
          '--uastSDKPath',
          path.join(__dirname, '../../deps'),
        ])

        const sarifPath = path.join(reportDir, 'report.sarif')
        assert.ok(fs.existsSync(sarifPath), `expected report.sarif at ${sarifPath}`)

        const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
        assert.strictEqual(sarif.version, '2.1.0')
        assert.strictEqual(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json')
        assert.ok(Array.isArray(sarif.runs) && sarif.runs.length === 1)

        const run = sarif.runs[0]
        assert.ok(Array.isArray(run.results) && run.results.length >= 3, `expected >=3 results, got ${run.results?.length}`)
        assert.ok(Array.isArray(run.tool?.driver?.rules) && run.tool.driver.rules.length >= 3)

        const rulesById = new Map<string, any>(run.tool.driver.rules.map((r: any) => [r.id, r]))
        const allTags = new Set<string>(
          run.tool.driver.rules.flatMap((r: any) => (Array.isArray(r.properties?.tags) ? r.properties.tags : []))
        )
        assert.ok(allTags.has('external/cwe/cwe-89'), 'expected CWE-89 in generated SARIF rules')
        assert.ok(allTags.has('external/cwe/cwe-78'), 'expected CWE-78 in generated SARIF rules')
        assert.ok(allTags.has('external/cwe/cwe-918'), 'expected CWE-918 in generated SARIF rules')

        for (const rule of run.tool.driver.rules) {
          assert.match(rule.properties['security-severity'], GITHUB_SEVERITY_RE)
          assert.ok(rule.properties.tags.includes('security'))
          assert.ok(rule.properties.tags.some((t: string) => GITHUB_CWE_TAG_RE.test(t)))
        }

        for (const result of run.results) {
          assert.strictEqual(typeof result.ruleId, 'string')
          assert.strictEqual(typeof result.ruleIndex, 'number')
          const linkedRule = run.tool.driver.rules[result.ruleIndex]
          assert.ok(linkedRule, `result.ruleIndex ${result.ruleIndex} out of bounds`)
          assert.strictEqual(linkedRule.id, result.ruleId)
          assert.ok(rulesById.has(result.ruleId))
          assert.ok(Array.isArray(result.codeFlows) && result.codeFlows.length > 0, 'existing codeFlows must remain intact')
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})

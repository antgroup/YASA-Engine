import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'

const { prepareArgs } = require('../src/checker/common/rules-basic-handler')
const { matchSinkAtFuncCallWithCalleeType } = require('../src/checker/taint/common-kit/sink-util')
const SanitizerChecker = require('../src/checker/sanitizer/sanitizer-checker')
const { PrimitiveValue } = require('../src/engine/analyzer/common/value/primitive')

interface SinkRule {
  args?: string[]
  attribute?: string
  calleeType?: string
  fsig?: string
  [key: string]: unknown
}

interface SqlSinkMethods {
  calleeType: string
  contextMethods: string[]
  plainMethods: string[]
}

interface GoSqlFinding {
  sinkRule?: string
  sinkAttribute?: string[]
}

const RULE_CONFIG_PATH = path.join(__dirname, '../resource/example-rule-config/rule_config_go.json')
const UAST4GO_PATH = path.join(__dirname, '../deps/uast4go/uast4go')
// uast4go 只发布 Linux/macOS 二进制；Windows 上只跑不依赖解析器的用例。
const GO_ANALYZER_AVAILABLE =
  (process.platform === 'linux' || process.platform === 'darwin') && fs.existsSync(UAST4GO_PATH)

const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_PATH, 'utf8')) as Array<{
  sinks: { FuncCallTaintSink: SinkRule[] }
}>
const sinkRules = ruleConfig[0].sinks.FuncCallTaintSink

const SQL_SINK_METHODS: SqlSinkMethods[] = [
  {
    calleeType: '*sql.DB',
    contextMethods: ['QueryContext', 'QueryRowContext', 'ExecContext', 'PrepareContext'],
    plainMethods: ['Query', 'QueryRow', 'Exec', 'Prepare'],
  },
  {
    calleeType: '*sql.Tx',
    contextMethods: ['QueryContext', 'QueryRowContext', 'ExecContext', 'PrepareContext'],
    plainMethods: ['Query', 'QueryRow', 'Exec', 'Prepare'],
  },
  {
    calleeType: '*sql.Conn',
    contextMethods: ['QueryContext', 'QueryRowContext', 'ExecContext', 'PrepareContext'],
    plainMethods: [],
  },
]

function findSqlRule(calleeType: string, method: string): SinkRule | undefined {
  return sinkRules.find(
    (rule) => rule.attribute === 'GoSqlInjection' && rule.calleeType === calleeType && rule.fsig === method
  )
}

function identifier(name: string): Record<string, unknown> {
  return { type: 'Identifier', name }
}

function memberAccess(object: Record<string, unknown>, propertyName: string): Record<string, unknown> {
  return { type: 'MemberAccess', object, property: identifier(propertyName) }
}

function callExpression(callee: Record<string, unknown>): Record<string, unknown> {
  return { type: 'CallExpression', callee, arguments: [] }
}

function stringValue(sid: string, value: string): any {
  return new PrimitiveValue('<test>', sid, value, 'string')
}

function taintedStringValue(sid: string, value: string): any {
  const result = stringValue(sid, value)
  result.taint.addTag('GO_INPUT')
  return result
}

interface ArgumentSpec {
  value: any
  kind?: 'positional' | 'spread'
}

function detectGoSqlSink(calleeType: string, method: string, argumentSpecs: ArgumentSpec[]) {
  const node = callExpression(memberAccess(identifier('db'), method))
  const receiver = { rtype: { definiteType: identifier(calleeType), vagueType: identifier('db') } }
  const fclos = { object: receiver, property: identifier(method), rtype: {} }
  const callInfo = {
    callArgs: {
      receiver,
      args: argumentSpecs.map((spec, index) => ({
        index,
        value: spec.value,
        kind: spec.kind ?? 'positional',
      })),
    },
  }

  const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, sinkRules, null, callInfo) as SinkRule[]
  const rule = matchedRules.find(
    (candidate) =>
      candidate.attribute === 'GoSqlInjection' && candidate.calleeType === calleeType && candidate.fsig === method
  )
  assert.ok(rule, `expected a GoSqlInjection sink rule for ${calleeType}.${method}`)

  const selectedArgs = prepareArgs(callInfo, fclos, rule) as unknown[]
  const matchedTaint = SanitizerChecker.findTagAndMatchedSanitizer(
    node,
    fclos,
    selectedArgs,
    null,
    'GO_INPUT',
    true,
    []
  ) as unknown[]
  return { matchedTaint: Array.isArray(matchedTaint) && matchedTaint.length > 0, selectedArgs }
}

function acceptsVariadicArgs(method: string): boolean {
  return method !== 'Prepare' && method !== 'PrepareContext'
}

function parameterizedArguments(method: string): ArgumentSpec[] {
  const sqlText = 'SELECT * FROM jobs WHERE id = ?'
  if (method.endsWith('Context')) {
    const args: ArgumentSpec[] = [
      { value: taintedStringValue('ctx', 'ctx') },
      { value: stringValue('query', sqlText) },
    ]
    if (acceptsVariadicArgs(method)) {
      args.push({ value: taintedStringValue('boundId', 'placeholder-id') })
    }
    return args
  }
  const args: ArgumentSpec[] = [{ value: stringValue('query', sqlText) }]
  if (acceptsVariadicArgs(method)) {
    args.push({ value: taintedStringValue('boundId', 'placeholder-id') })
  }
  return args
}

function taintedSqlArguments(method: string): ArgumentSpec[] {
  const sqlText = 'SELECT * FROM jobs WHERE id = placeholder'
  if (method.endsWith('Context')) {
    const args: ArgumentSpec[] = [
      { value: stringValue('ctx', 'ctx') },
      { value: taintedStringValue('query', sqlText) },
    ]
    if (acceptsVariadicArgs(method)) {
      args.push({ value: stringValue('boundId', 'placeholder-id') })
    }
    return args
  }
  const args: ArgumentSpec[] = [{ value: taintedStringValue('query', sqlText) }]
  if (acceptsVariadicArgs(method)) {
    args.push({ value: stringValue('boundId', 'placeholder-id') })
  }
  return args
}

describe('Go database/sql sink argument selectors', () => {
  describe('rule config', () => {
    for (const { calleeType, contextMethods, plainMethods } of SQL_SINK_METHODS) {
      it(`selects only the SQL text argument for ${calleeType} methods`, () => {
        for (const method of contextMethods) {
          const rule = findSqlRule(calleeType, method)
          assert.ok(rule, `missing ${calleeType}.${method} sink rule`)
          assert.deepEqual(rule.args, ['1'], `${calleeType}.${method} should check SQL text at argument 1`)
        }
        for (const method of plainMethods) {
          const rule = findSqlRule(calleeType, method)
          assert.ok(rule, `missing ${calleeType}.${method} sink rule`)
          assert.deepEqual(rule.args, ['0'], `${calleeType}.${method} should check SQL text at argument 0`)
        }

        const configuredMethods = sinkRules
          .filter((rule) => rule.attribute === 'GoSqlInjection' && rule.calleeType === calleeType)
          .map((rule) => rule.fsig)
        for (const method of [...contextMethods, ...plainMethods]) {
          assert.equal(
            configuredMethods.filter((configuredMethod) => configuredMethod === method).length,
            1,
            `expected exactly one ${calleeType}.${method} sink rule`
          )
        }
      })
    }
  })

  describe('argument selection', () => {
    for (const { calleeType, contextMethods, plainMethods } of SQL_SINK_METHODS) {
      it(`${calleeType} ignores tainted bound arguments for parameterized context methods`, () => {
        for (const method of contextMethods) {
          const { matchedTaint } = detectGoSqlSink(calleeType, method, parameterizedArguments(method))
          assert.equal(matchedTaint, false, `${calleeType}.${method} should ignore tainted bound arguments`)
        }
      })

      if (plainMethods.length > 0) {
        it(`${calleeType} ignores tainted bound arguments for parameterized methods without context`, () => {
          for (const method of plainMethods) {
            const { matchedTaint } = detectGoSqlSink(calleeType, method, parameterizedArguments(method))
            assert.equal(matchedTaint, false, `${calleeType}.${method} should ignore tainted bound arguments`)
          }
        })
      }

      it(`${calleeType} still reports tainted SQL text in context methods`, () => {
        for (const method of contextMethods) {
          const { matchedTaint } = detectGoSqlSink(calleeType, method, taintedSqlArguments(method))
          assert.equal(matchedTaint, true, `${calleeType}.${method} should report tainted SQL text`)
        }
      })

      if (plainMethods.length > 0) {
        it(`${calleeType} still reports tainted SQL text in methods without context`, () => {
          for (const method of plainMethods) {
            const { matchedTaint } = detectGoSqlSink(calleeType, method, taintedSqlArguments(method))
            assert.equal(matchedTaint, true, `${calleeType}.${method} should report tainted SQL text`)
          }
        })
      }
    }

    it('ignores tainted variadic bound arguments in parameterized queries', () => {
      const queryContextArgs: ArgumentSpec[] = [
        { value: stringValue('ctx', 'ctx') },
        { value: stringValue('query', 'SELECT * FROM jobs WHERE id = ?') },
        { value: taintedStringValue('variadicArgs', 'placeholder-id') },
      ]
      const queryContext = detectGoSqlSink('*sql.DB', 'QueryContext', queryContextArgs)
      assert.equal(queryContext.matchedTaint, false, 'QueryContext(ctx, q, args...) should ignore tainted variadic args')

      const queryArgs: ArgumentSpec[] = [
        { value: stringValue('query', 'SELECT * FROM jobs WHERE id = ?') },
        { value: taintedStringValue('variadicArgs', 'placeholder-id') },
      ]
      const query = detectGoSqlSink('*sql.DB', 'Query', queryArgs)
      assert.equal(query.matchedTaint, false, 'Query(q, args...) should ignore tainted variadic args')
    })
  })
})

const describeGoAnalyzer = GO_ANALYZER_AVAILABLE ? describe : describe.skip

async function analyzeGoSqlFindings(code: string): Promise<string[]> {
  const config = require('../src/config')
  const Analyzer = require('../src/engine/analyzer/golang/common/go-analyzer')
  const file = path.join(os.tmpdir(), `yasa-go-sql-sink-args-${process.pid}-${Date.now()}.go`)

  config.ruleConfigFile = RULE_CONFIG_PATH
  config.checkerIds = ['taint_flow_go_input']
  config.uastSDKPath = path.join(__dirname, '../deps')
  config.language = 'golang'
  config.maindirPrefix = os.tmpdir()

  const analyzer = new Analyzer({
    language: 'golang',
    examineIssues: true,
    checkers: { taint_flow_go_input: true },
    ...config,
    mode: { intra: true },
    sanity: true,
  })

  fs.writeFileSync(file, code)
  try {
    const findings = (await analyzer.analyzeSingleFile(code, file)) as Record<string, unknown[]>
    const allFindings = Object.values(findings).flatMap((items) =>
      Array.isArray(items) ? (items as GoSqlFinding[]) : []
    )
    return allFindings
      .filter((finding) => Array.isArray(finding.sinkAttribute) && finding.sinkAttribute.includes('GoSqlInjection'))
      .map((finding) => String(finding.sinkRule || ''))
  } finally {
    try {
      fs.unlinkSync(file)
    } catch {
      // 忽略清理失败
    }
  }
}

const GO_IMPORT_HEADER = `package main

import (
	"database/sql"
	"fmt"
	"github.com/gin-gonic/gin"
)
`

function assertReportsAll(actualSinkRules: string[], expectedSinkRules: string[]): void {
  const uniqueSinkRules = new Set(actualSinkRules)
  for (const expected of expectedSinkRules) {
    assert.ok(uniqueSinkRules.has(expected), `expected a GoSqlInjection finding for ${expected}, got ${[...uniqueSinkRules].join(', ')}`)
  }
}

describeGoAnalyzer('Go database/sql sink argument integration', function () {
  this.timeout(180000)

  it('does not report parameterized *sql.DB queries with tainted bound parameters', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	db, _ := sql.Open("mysql", "dsn")
	id := c.Query("id")
	q := "SELECT * FROM jobs"
	args := []interface{}{id}
	if id != "" {
		q += " WHERE id = ?"
		args = append(args, id)
	}
	_, _ = db.QueryContext(nil, q, args...)
	_ = db.QueryRowContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_, _ = db.ExecContext(nil, "DELETE FROM jobs WHERE id = ?", id)
	_, _ = db.PrepareContext(nil, "SELECT * FROM jobs WHERE id = ?")
	_, _ = db.Query("SELECT * FROM jobs WHERE id = ?", id)
	_ = db.QueryRow("SELECT * FROM jobs WHERE id = ?", id)
	_, _ = db.Exec("DELETE FROM jobs WHERE id = ?", id)
	_, _ = db.Prepare("SELECT * FROM jobs WHERE id = ?")
}
`
    assert.deepEqual(await analyzeGoSqlFindings(code), [])
  })

  it('still reports *sql.DB queries built by concatenation or fmt.Sprintf', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	db, _ := sql.Open("mysql", "dsn")
	id := c.Query("id")
	name := c.Query("name")
	_, _ = db.QueryContext(nil, "SELECT * FROM jobs WHERE id = "+id)
	_, _ = db.QueryContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_ = db.QueryRowContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_, _ = db.ExecContext(nil, "DELETE FROM jobs WHERE id = "+id)
	_, _ = db.PrepareContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE id = '%s'", id))
	_, _ = db.Query("SELECT * FROM jobs WHERE id = "+id)
	_ = db.QueryRow("SELECT * FROM jobs WHERE id = "+id)
	_, _ = db.Exec("DELETE FROM jobs WHERE id = "+id)
	_, _ = db.Prepare("SELECT * FROM jobs WHERE id = " + id)
}
`
    const sinkRules = await analyzeGoSqlFindings(code)
    assertReportsAll(sinkRules, [
      'QueryContext',
      'QueryRowContext',
      'ExecContext',
      'PrepareContext',
      'Query',
      'QueryRow',
      'Exec',
      'Prepare',
    ])
  })

  it('does not report parameterized *sql.Tx queries with tainted bound parameters', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	var tx *sql.Tx
	id := c.Query("id")
	_, _ = tx.QueryContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_ = tx.QueryRowContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_, _ = tx.ExecContext(nil, "DELETE FROM jobs WHERE id = ?", id)
	_, _ = tx.PrepareContext(nil, "SELECT * FROM jobs WHERE id = ?")
	_, _ = tx.Query("SELECT * FROM jobs WHERE id = ?", id)
	_ = tx.QueryRow("SELECT * FROM jobs WHERE id = ?", id)
	_, _ = tx.Exec("DELETE FROM jobs WHERE id = ?", id)
	_, _ = tx.Prepare("SELECT * FROM jobs WHERE id = ?")
}
`
    assert.deepEqual(await analyzeGoSqlFindings(code), [])
  })

  it('still reports *sql.Tx queries built by concatenation or fmt.Sprintf', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	var tx *sql.Tx
	id := c.Query("id")
	name := c.Query("name")
	_, _ = tx.QueryContext(nil, "SELECT * FROM jobs WHERE id = "+id)
	_ = tx.QueryRowContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_, _ = tx.ExecContext(nil, "DELETE FROM jobs WHERE id = "+id)
	_, _ = tx.PrepareContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE id = '%s'", id))
	_, _ = tx.Query("SELECT * FROM jobs WHERE id = "+id)
	_ = tx.QueryRow("SELECT * FROM jobs WHERE id = "+id)
	_, _ = tx.Exec("DELETE FROM jobs WHERE id = "+id)
	_, _ = tx.Prepare("SELECT * FROM jobs WHERE id = " + id)
}
`
    const sinkRules = await analyzeGoSqlFindings(code)
    assertReportsAll(sinkRules, [
      'QueryContext',
      'QueryRowContext',
      'ExecContext',
      'PrepareContext',
      'Query',
      'QueryRow',
      'Exec',
      'Prepare',
    ])
  })

  it('does not report parameterized *sql.Conn queries with tainted bound parameters', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	var conn *sql.Conn
	id := c.Query("id")
	_, _ = conn.QueryContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_ = conn.QueryRowContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_, _ = conn.ExecContext(nil, "DELETE FROM jobs WHERE id = ?", id)
	_, _ = conn.PrepareContext(nil, "SELECT * FROM jobs WHERE id = ?")
}
`
    assert.deepEqual(await analyzeGoSqlFindings(code), [])
  })

  it('still reports *sql.Conn queries built by concatenation or fmt.Sprintf', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	var conn *sql.Conn
	id := c.Query("id")
	name := c.Query("name")
	_, _ = conn.QueryContext(nil, "SELECT * FROM jobs WHERE id = "+id)
	_ = conn.QueryRowContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_, _ = conn.ExecContext(nil, "DELETE FROM jobs WHERE id = "+id)
	_, _ = conn.PrepareContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE id = '%s'", id))
}
`
    const sinkRules = await analyzeGoSqlFindings(code)
    assertReportsAll(sinkRules, ['QueryContext', 'QueryRowContext', 'ExecContext', 'PrepareContext'])
  })
})

const REAL_SINKS_RULE_CONFIG_PATH = path.join(
  __dirname,
  '../resource/example-rule-config/rule_config_go_for_real_sinks.json'
)

interface RuleConfigEntry {
  checkerIds?: string[]
  sinks?: { FuncCallTaintSink?: SinkRule[] }
}

const realSinksRuleConfig = JSON.parse(fs.readFileSync(REAL_SINKS_RULE_CONFIG_PATH, 'utf8')) as RuleConfigEntry[]
const realSinksRuleEntries = realSinksRuleConfig.filter(
  (entry) =>
    Array.isArray(entry.checkerIds) &&
    entry.checkerIds.some((checkerId) => checkerId === 'taint_flow_go_input' || checkerId === 'taint_flow_gin_input')
)
const realSinksSinkRules = realSinksRuleEntries.flatMap((entry) => entry.sinks?.FuncCallTaintSink ?? [])

function findSqlRuleIn(rules: SinkRule[], calleeType: string, method: string): SinkRule | undefined {
  return rules.find(
    (rule) => rule.attribute === 'GoSqlInjection' && rule.calleeType === calleeType && rule.fsig === method
  )
}

function detectGoSqlSinkWithRules(
  rules: SinkRule[],
  calleeType: string,
  method: string,
  argumentSpecs: ArgumentSpec[]
) {
  const node = callExpression(memberAccess(identifier('db'), method))
  const receiver = { rtype: { definiteType: identifier(calleeType), vagueType: identifier('db') } }
  const fclos = { object: receiver, property: identifier(method), rtype: {} }
  const callInfo = {
    callArgs: {
      receiver,
      args: argumentSpecs.map((spec, index) => ({
        index,
        value: spec.value,
        kind: spec.kind ?? 'positional',
      })),
    },
  }

  const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, null, callInfo) as SinkRule[]
  const rule = matchedRules.find(
    (candidate) =>
      candidate.attribute === 'GoSqlInjection' && candidate.calleeType === calleeType && candidate.fsig === method
  )
  assert.ok(rule, `expected a GoSqlInjection sink rule for ${calleeType}.${method}`)

  const selectedArgs = prepareArgs(callInfo, fclos, rule) as unknown[]
  const matchedTaint = SanitizerChecker.findTagAndMatchedSanitizer(
    node,
    fclos,
    selectedArgs,
    null,
    'GO_INPUT',
    true,
    []
  ) as unknown[]
  return { matchedTaint: Array.isArray(matchedTaint) && matchedTaint.length > 0, selectedArgs }
}

describe('Go database/sql sink argument selectors (go_for_real_sinks example)', () => {
  describe('rule config', () => {
    it('loads taint_flow_go_input / taint_flow_gin_input entries', () => {
      assert.ok(realSinksRuleEntries.length > 0, 'expected at least one Go taint rule config entry')
      assert.ok(realSinksSinkRules.length > 0, 'expected GoSqlInjection sink rules in the entry')
    })

    it('selects only the SQL text argument for *sql.DB methods', () => {
      for (const method of ['QueryContext', 'QueryRowContext', 'ExecContext', 'PrepareContext']) {
        const rule = findSqlRuleIn(realSinksSinkRules, '*sql.DB', method)
        assert.ok(rule, `missing *sql.DB.${method} sink rule`)
        assert.deepEqual(rule.args, ['1'], `*sql.DB.${method} should check SQL text at argument 1`)
      }
      for (const method of ['Query', 'QueryRow', 'Exec', 'Prepare']) {
        const rule = findSqlRuleIn(realSinksSinkRules, '*sql.DB', method)
        assert.ok(rule, `missing *sql.DB.${method} sink rule`)
        assert.deepEqual(rule.args, ['0'], `*sql.DB.${method} should check SQL text at argument 0`)
      }
    })

    it('does not define contradictory args for the same calleeType/fsig pair', () => {
      const argsBySignature = new Map<string, Set<string>>()
      for (const rule of realSinksSinkRules) {
        if (rule.attribute !== 'GoSqlInjection') continue
        const key = `${rule.calleeType}.${rule.fsig}`
        const argsKey = JSON.stringify(rule.args ?? null)
        if (!argsBySignature.has(key)) argsBySignature.set(key, new Set())
        argsBySignature.get(key)!.add(argsKey)
      }
      const contradictions = [...argsBySignature.entries()]
        .filter(([, argsSet]) => argsSet.size > 1)
        .map(([key, argsSet]) => `${key}: ${[...argsSet].join(' vs ')}`)
      assert.deepEqual(contradictions, [], `contradictory GoSqlInjection args: ${contradictions.join('; ')}`)
    })
  })

  describe('argument selection', () => {
    for (const method of ['ExecContext', 'PrepareContext']) {
      it(`*sql.DB.${method} ignores tainted ctx and reports tainted SQL text`, () => {
        const taintedCtxArgs: ArgumentSpec[] = [
          { value: taintedStringValue('ctx', 'ctx') },
          { value: stringValue('query', 'SELECT 1') },
        ]
        const taintedCtx = detectGoSqlSinkWithRules(realSinksSinkRules, '*sql.DB', method, taintedCtxArgs)
        assert.equal(taintedCtx.matchedTaint, false, `*sql.DB.${method} should not report a tainted ctx argument`)

        const taintedSqlArgs: ArgumentSpec[] = [
          { value: stringValue('ctx', 'ctx') },
          { value: taintedStringValue('query', 'SELECT 1') },
        ]
        const taintedSql = detectGoSqlSinkWithRules(realSinksSinkRules, '*sql.DB', method, taintedSqlArgs)
        assert.equal(taintedSql.matchedTaint, true, `*sql.DB.${method} should report tainted SQL text`)
      })
    }
  })
})

async function analyzeGoSqlFindingsWithRuleConfig(code: string, ruleConfigPath: string): Promise<string[]> {
  const config = require('../src/config')
  const Analyzer = require('../src/engine/analyzer/golang/common/go-analyzer')
  const file = path.join(os.tmpdir(), `yasa-go-sql-sink-args-real-${process.pid}-${Date.now()}.go`)

  config.ruleConfigFile = ruleConfigPath
  config.checkerIds = ['taint_flow_go_input']
  config.uastSDKPath = path.join(__dirname, '../deps')
  config.language = 'golang'
  config.maindirPrefix = os.tmpdir()

  const analyzer = new Analyzer({
    language: 'golang',
    examineIssues: true,
    checkers: { taint_flow_go_input: true },
    ...config,
    mode: { intra: true },
    sanity: true,
  })

  fs.writeFileSync(file, code)
  try {
    const findings = (await analyzer.analyzeSingleFile(code, file)) as Record<string, unknown[]>
    const allFindings = Object.values(findings).flatMap((items) =>
      Array.isArray(items) ? (items as GoSqlFinding[]) : []
    )
    return allFindings
      .filter((finding) => Array.isArray(finding.sinkAttribute) && finding.sinkAttribute.includes('GoSqlInjection'))
      .map((finding) => String(finding.sinkRule || ''))
  } finally {
    try {
      fs.unlinkSync(file)
    } catch {
      // 忽略清理失败
    }
  }
}

describeGoAnalyzer('Go database/sql sink argument integration (go_for_real_sinks example)', function () {
  this.timeout(180000)

  it('does not report parameterized *sql.DB queries with tainted bound parameters', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	db, _ := sql.Open("mysql", "dsn")
	id := c.Query("id")
	q := "SELECT * FROM jobs"
	args := []interface{}{id}
	if id != "" {
		q += " WHERE id = ?"
		args = append(args, id)
	}
	_, _ = db.QueryContext(nil, q, args...)
	_ = db.QueryRowContext(nil, "SELECT * FROM jobs WHERE id = ?", id)
	_, _ = db.ExecContext(nil, "DELETE FROM jobs WHERE id = ?", id)
	_, _ = db.PrepareContext(nil, "SELECT * FROM jobs WHERE id = ?")
	_, _ = db.Query("SELECT * FROM jobs WHERE id = ?", id)
	_ = db.QueryRow("SELECT * FROM jobs WHERE id = ?", id)
	_, _ = db.Exec("DELETE FROM jobs WHERE id = ?", id)
	_, _ = db.Prepare("SELECT * FROM jobs WHERE id = ?")
}
`
    assert.deepEqual(await analyzeGoSqlFindingsWithRuleConfig(code, REAL_SINKS_RULE_CONFIG_PATH), [])
  })

  it('still reports *sql.DB queries built by concatenation or fmt.Sprintf', async () => {
    const code = `${GO_IMPORT_HEADER}
func main() {
	var c *gin.Context
	db, _ := sql.Open("mysql", "dsn")
	id := c.Query("id")
	name := c.Query("name")
	_, _ = db.QueryContext(nil, "SELECT * FROM jobs WHERE id = "+id)
	_, _ = db.QueryContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_ = db.QueryRowContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE name = '%s'", name))
	_, _ = db.ExecContext(nil, "DELETE FROM jobs WHERE id = "+id)
	_, _ = db.PrepareContext(nil, fmt.Sprintf("SELECT * FROM jobs WHERE id = '%s'", id))
	_, _ = db.Query("SELECT * FROM jobs WHERE id = "+id)
	_ = db.QueryRow("SELECT * FROM jobs WHERE id = "+id)
	_, _ = db.Exec("DELETE FROM jobs WHERE id = "+id)
	_, _ = db.Prepare("SELECT * FROM jobs WHERE id = " + id)
}
`
    const sinkRules = await analyzeGoSqlFindingsWithRuleConfig(code, REAL_SINKS_RULE_CONFIG_PATH)
    assertReportsAll(sinkRules, [
      'QueryContext',
      'QueryRowContext',
      'ExecContext',
      'PrepareContext',
      'Query',
      'QueryRow',
      'Exec',
      'Prepare',
    ])
  })
})

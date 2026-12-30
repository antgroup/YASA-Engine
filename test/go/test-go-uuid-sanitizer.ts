/**
 * Go uuid.Parse sanitizer 规则与 Go checker sanitizerIds 抑制行为测试
 *
 * 覆盖：
 * - rule_config_go.json 新增 GO_SANITIZER_UUID_PARSE / GO_SANITIZER_UUID_PARSE_GOOGLE 的 schema 与 sink 引用完整性
 * - FILTER_BY_FUNCTIONCALL 多返回值（uuid.Parse）标签传播后，真实 Go checker（go-default / gin-default / gin-inner）
 *   按 sink 的 sanitizerIds 抑制 finding
 * - 未清洗输入、同函数内未清洗使用仍正常报出（sanitizer 标签不能沿 trace 回写到原始输入）
 * - 仅加载 sanitizers 但 sink 未配置 sanitizerIds 时不抑制
 */
import { describe, it, afterEach, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'
const _ = require('lodash')
const config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')

const FINDING_KEY = 'taintflow'
const GO_RULE_CONFIG = path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json')
const UAST_SDK_PATH = path.join(__dirname, '../../deps')

const UUID_SANITIZER_IDS = ['GO_SANITIZER_UUID_PARSE', 'GO_SANITIZER_UUID_PARSE_GOOGLE']
const TARGET_SINKS: Array<{ attribute: string; calleeType: string; fsig: string }> = [
  { attribute: 'GoLogInjection', calleeType: 'log', fsig: 'Printf' },
  { attribute: 'GoPathTraversal', calleeType: 'os', fsig: 'OpenFile' },
  { attribute: 'GoPathTraversal', calleeType: 'os', fsig: 'Create' },
  { attribute: 'GoPathTraversal', calleeType: 'os', fsig: 'Remove' },
  { attribute: 'GoPathTraversal', calleeType: 'os', fsig: 'RemoveAll' },
  { attribute: 'GoPathTraversal', calleeType: 'os', fsig: 'Rename' },
  { attribute: 'GoPathTraversal', calleeType: 'http', fsig: 'ServeFile' },
]

const GIN_FIXTURE = `package main

import (
	"log"
	"os"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func logHandler(c *gin.Context) {
	id := c.Query("id")
	parsed, err := uuid.Parse(id)
	if err != nil {
		return
	}
	log.Printf("view=%s", parsed)
	log.Printf("raw=%s", id)
}

func removeHandler(c *gin.Context) {
	id := c.Query("id")
	parsed, err := uuid.Parse(id)
	if err != nil {
		return
	}
	os.Remove("/tmp/" + parsed.String())
	os.Remove("/tmp/" + id)
}

func mixedHandler(c *gin.Context) {
	id := c.Query("id")
	parsed, err := uuid.Parse(id)
	if err != nil {
		return
	}
	log.Printf("mixed=%s raw=%s", parsed, id)
}

func main() {
	r := gin.Default()
	r.GET("/view", logHandler)
	r.GET("/remove", removeHandler)
	r.GET("/mixed", mixedHandler)
	r.Run()
}
`

function lineOf(code: string, snippet: string): number {
  const index = code.split('\n').findIndex((line) => line.includes(snippet))
  assert.ok(index >= 0, `fixture should contain: ${snippet}`)
  return index + 1
}

// 与 GIN_FIXTURE 对应的 sink 行号（1-based），从模板动态计算
const SANITIZED_SINK_LINES = [
  lineOf(GIN_FIXTURE, 'log.Printf("view=%s", parsed)'),
  lineOf(GIN_FIXTURE, 'os.Remove("/tmp/" + parsed.String())'),
]
// mixedHandler 的同一调用同时传入已清洗与未清洗参数，未清洗参数仍应报出
const RAW_SINK_LINES = [
  lineOf(GIN_FIXTURE, 'log.Printf("raw=%s", id)'),
  lineOf(GIN_FIXTURE, 'os.Remove("/tmp/" + id)'),
  lineOf(GIN_FIXTURE, 'log.Printf("mixed=%s raw=%s", parsed, id)'),
].sort((a, b) => a - b)

interface AnalyzerOptions {
  language: string
  examineIssues: boolean
  checkers: Record<string, boolean>
  mode: { intra: boolean }
  sanity: boolean
}

function snapshotConfig(): Record<string, any> {
  return _.cloneDeep(config)
}

function restoreConfig(snapshot: Record<string, any>): void {
  for (const key of Object.keys(config)) {
    if (!(key in snapshot)) delete config[key]
  }
  for (const [key, value] of Object.entries(snapshot)) {
    config[key] = _.cloneDeep(value)
  }
}

function readGoRules(): any[] {
  return JSON.parse(fs.readFileSync(GO_RULE_CONFIG, 'utf8'))
}

function writeOldRuleWithoutSanitizers(tmpDir: string): string {
  const rules = readGoRules()
  const rule = rules[0]
  delete rule.sanitizers
  for (const sink of rule.sinks?.FuncCallTaintSink || []) {
    delete sink.sanitizerIds
  }
  const ruleFile = path.join(tmpDir, 'rule_without_sanitizers.json')
  fs.writeFileSync(ruleFile, JSON.stringify(rules, null, 2))
  return ruleFile
}

function writeInnerGinRule(tmpDir: string): string {
  const rules = readGoRules()
  rules[0].entrypoints = [
    { attribute: 'HTTP', filePath: '/ginapp.go', functionName: 'logHandler', funcReceiverType: '' },
    { attribute: 'HTTP', filePath: '/ginapp.go', functionName: 'removeHandler', funcReceiverType: '' },
    { attribute: 'HTTP', filePath: '/ginapp.go', functionName: 'mixedHandler', funcReceiverType: '' },
  ]
  const ruleFile = path.join(tmpDir, 'rule_inner_gin.json')
  fs.writeFileSync(ruleFile, JSON.stringify(rules, null, 2))
  return ruleFile
}

function findingSinkLines(findings: Record<string, any> | undefined): number[] {
  const list = findings?.[FINDING_KEY] || []
  return list
    .map((finding: any) => finding?.node?.loc?.start?.line)
    .filter((line: any): line is number => typeof line === 'number')
    .sort((a: number, b: number) => a - b)
}

async function analyzeGoFixture(
  tmpDir: string,
  codeFileName: string,
  code: string,
  ruleFile: string,
  checkerId: string
): Promise<number[]> {
  const codeFile = path.join(tmpDir, codeFileName).replace(/\\/g, '/')
  fs.writeFileSync(codeFile, code)
  config.ruleConfigFile = ruleFile
  config.checkerIds = [checkerId, 'sanitizer']
  config.uastSDKPath = UAST_SDK_PATH
  config.language = 'golang'
  config.maindirPrefix = tmpDir.replace(/\\/g, '/')
  SanitizerChecker.sanitizerMap = undefined
  SanitizerChecker.matchSanitizerResultMap = new Map()

  const analyzer = new Analyzer({
    language: 'golang',
    examineIssues: true,
    checkers: { [checkerId]: true, sanitizer: true },
    ...config,
    mode: { intra: true },
    sanity: true,
  } as AnalyzerOptions)
  const findings = await analyzer.analyzeSingleFile(code, codeFile)
  return findingSinkLines(findings)
}

describe('Go uuid.Parse sanitizer rules and sink sanitizerIds suppression', function () {
  this.timeout(60000)

  let tmpDir: string
  let originalConfig: Record<string, any>
  let originalSanitizerMap: any
  let originalMatchCache: any

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-uuid-sanitizer-'))
    originalConfig = snapshotConfig()
    originalSanitizerMap = SanitizerChecker.sanitizerMap
    originalMatchCache = SanitizerChecker.matchSanitizerResultMap
  })

  afterEach(() => {
    restoreConfig(originalConfig)
    SanitizerChecker.sanitizerMap = originalSanitizerMap
    SanitizerChecker.matchSanitizerResultMap = originalMatchCache
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('rule_config_go.json declares UUID Parse sanitizers and binds them to the Go log/path sinks', () => {
    const rules = readGoRules()
    assert.ok(Array.isArray(rules) && rules.length === 1, 'rule_config_go.json should contain one rule entry')
    const rule = rules[0]
    assert.ok(Array.isArray(rule.sanitizers), 'rule entry should define a sanitizers array')

    const expectedSanitizers = [
      { id: 'GO_SANITIZER_UUID_PARSE', calleeType: 'uuid' },
      { id: 'GO_SANITIZER_UUID_PARSE_GOOGLE', calleeType: 'github.com/google/uuid' },
    ]
    const sanitizerById = new Map<string, any>(rule.sanitizers.map((item: any) => [item.id, item]))
    const allIds = rule.sanitizers.map((item: any) => item.id)
    assert.strictEqual(new Set(allIds).size, allIds.length, 'sanitizer ids should be unique')

    for (const expected of expectedSanitizers) {
      const sanitizer = sanitizerById.get(expected.id)
      assert.ok(sanitizer, `missing sanitizer ${expected.id}`)
      assert.strictEqual(sanitizer.sanitizerType, 'FunctionCallSanitizer')
      assert.strictEqual(sanitizer.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
      assert.strictEqual(sanitizer.calleeType, expected.calleeType)
      assert.strictEqual(sanitizer.fsig, 'Parse')
      assert.deepStrictEqual(sanitizer.args, ['0'])
    }

    const definedIds = new Set<string>(allIds)
    for (const sink of rule.sinks?.FuncCallTaintSink || []) {
      for (const sanitizerId of sink.sanitizerIds || []) {
        assert.ok(definedIds.has(sanitizerId), `sink ${sink.fsig} references unknown sanitizerId ${sanitizerId}`)
      }
    }

    for (const target of TARGET_SINKS) {
      const sink = (rule.sinks?.FuncCallTaintSink || []).find(
        (item: any) =>
          item.attribute === target.attribute && item.calleeType === target.calleeType && item.fsig === target.fsig
      )
      assert.ok(sink, `missing sink ${target.attribute} ${target.calleeType}.${target.fsig}`)
      for (const sanitizerId of UUID_SANITIZER_IDS) {
        assert.ok(
          Array.isArray(sink.sanitizerIds) && sink.sanitizerIds.includes(sanitizerId),
          `${target.calleeType}.${target.fsig} should reference ${sanitizerId}`
        )
      }
    }
  })

  it('go-default checker suppresses uuid.Parse-sanitized flows and keeps raw flows reported', async () => {
    const lines = await analyzeGoFixture(tmpDir, 'ginapp.go', GIN_FIXTURE, GO_RULE_CONFIG, 'taint_flow_go_input')
    assert.deepStrictEqual(lines, RAW_SINK_LINES)
  })

  it('go-default checker keeps all findings when sinks do not configure sanitizerIds', async () => {
    const ruleFile = writeOldRuleWithoutSanitizers(tmpDir)
    const lines = await analyzeGoFixture(tmpDir, 'ginapp.go', GIN_FIXTURE, ruleFile, 'taint_flow_go_input')
    assert.deepStrictEqual(
      lines,
      [...new Set([...SANITIZED_SINK_LINES, ...RAW_SINK_LINES])].sort((a, b) => a - b)
    )
  })

  it('go-default checker matches the alias import "uuid" via GO_SANITIZER_UUID_PARSE', async () => {
    const uuidImportCode = GIN_FIXTURE.replace('"github.com/google/uuid"', '"uuid"')
    const lines = await analyzeGoFixture(tmpDir, 'ginapp.go', uuidImportCode, GO_RULE_CONFIG, 'taint_flow_go_input')
    assert.deepStrictEqual(lines, RAW_SINK_LINES)
  })

  it('gin-default checker suppresses uuid.Parse-sanitized flows and keeps raw flows reported', async () => {
    const lines = await analyzeGoFixture(tmpDir, 'ginapp.go', GIN_FIXTURE, GO_RULE_CONFIG, 'taint_flow_gin_input')
    assert.deepStrictEqual(lines, RAW_SINK_LINES)
  })

  it('gin-inner checker suppresses uuid.Parse-sanitized flows and keeps raw flows reported', async () => {
    const ruleFile = writeInnerGinRule(tmpDir)
    const lines = await analyzeGoFixture(
      tmpDir,
      'ginapp.go',
      GIN_FIXTURE,
      ruleFile,
      'taint_flow_gin_input_inner'
    )
    assert.deepStrictEqual(lines, RAW_SINK_LINES)
  })
})

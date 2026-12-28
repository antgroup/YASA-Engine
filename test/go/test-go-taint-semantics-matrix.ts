/**
 * Standalone Go taint-engine semantic matrix tests.
 *
 * Exercises real `uast4go` parsing + real `GoAnalyzer` + real taint checkers
 * across core Go language semantics: cross-file package calls, nested struct
 * field sensitivity, pointer-receiver mutation, slices, maps, closures,
 * higher-order callbacks, interface dispatch, type assertions, branches,
 * multi-value returns, method chaining, and cross-entrypoint taint isolation
 * across net/http and Gin checkers.
 */
import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

const _ = require('lodash')
const config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4GO_BIN = path.join(REPO_ROOT, 'deps/uast4go/uast4go')
const TEST_RULE_CONFIG = path.join(__dirname, 'rule_config.json')
const GO_DEFAULT_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_go.json')

interface FindingLike {
  node?: { loc?: { start?: { line?: number } } }
  sinkRule?: string
  entrypoint?: { functionName?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

const tempDirs: string[] = []

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

function snapshotConfig(): Record<string, any> {
  return _.cloneDeep(config)
}

function restoreConfig(snapshot: Record<string, any>): void {
  for (const key of Object.keys(config)) {
    if (!(key in snapshot)) {
      delete config[key]
    }
  }
  for (const [key, value] of Object.entries(snapshot)) {
    config[key] = _.cloneDeep(value)
  }
}

function analyzeSingleGoCase(code: string, filename = 'case.go'): FindingLike[] {
  const dir = makeTempDir('yasa-go-sem-')
  const filePath = path.join(dir, filename)
  fs.writeFileSync(filePath, code, 'utf8')

  const origConfig = snapshotConfig()
  const origPreprocessReady = BasicRuleHandler.getPreprocessReady()
  const origRules = _.cloneDeep(BasicRuleHandler.getRules())
  const origSanitizerMap = SanitizerChecker.sanitizerMap
  const origMatchCache = SanitizerChecker.matchSanitizerResultMap

  try {
    config.ruleConfigFile = TEST_RULE_CONFIG
    config.checkerIds = ['taint_flow_test']
    config.uastSDKPath = path.join(REPO_ROOT, 'deps')
    config.language = 'golang'
    config.maindirPrefix = dir
    SanitizerChecker.sanitizerMap = undefined
    SanitizerChecker.matchSanitizerResultMap = new Map()

    const analyzer = new GoAnalyzer({
      language: 'golang',
      examineIssues: true,
      checkers: { taint_flow_test: true },
      ...config,
      mode: { intra: true },
      sanity: true,
    })
    analyzer.analyzeSingleFile(code, filePath)
    const allFindings = analyzer.getCheckerManager().resultManager.getFindings()
    return (allFindings?.taintflow || []) as FindingLike[]
  } finally {
    restoreConfig(origConfig)
    BasicRuleHandler.setPreprocessReady(origPreprocessReady)
    if (origConfig.ruleConfigFile && origConfig.ruleConfigFile !== '') {
      BasicRuleHandler.initRules()
    } else {
      const currentRules = BasicRuleHandler.getRules()
      currentRules.splice(0, currentRules.length, ...origRules)
    }
    SanitizerChecker.sanitizerMap = origSanitizerMap
    SanitizerChecker.matchSanitizerResultMap = origMatchCache
  }
}

function hitLinesFromInProcessFindings(findings: FindingLike[]): Set<number> {
  const lines = new Set<number>()
  for (const f of findings) {
    const ln = f.node?.loc?.start?.line
    if (typeof ln === 'number') lines.add(ln)
  }
  return lines
}

function lineContaining(code: string, marker: string): number {
  const idx = code.split('\n').findIndex((l) => l.includes(marker))
  assert.ok(idx >= 0, `marker not found in test fixture: ${marker}`)
  return idx + 1
}

function runProjectGoScan(
  projectDir: string,
  ruleFile: string,
  checkerIds: string,
  entryPointMode?: string
): FindingLike[] {
  const reportDir = path.join(projectDir, 'report')
  const args = [
    'src/main.ts',
    '--sourcePath', projectDir,
    '--language', 'golang',
    '--checkerIds', checkerIds,
    '--ruleConfigFile', ruleFile,
    '--uastSDKPath', path.join(REPO_ROOT, 'deps'),
    '--maindirPrefix', projectDir,
    '--report', reportDir,
  ]
  if (entryPointMode) {
    args.push('--entryPointMode', entryPointMode)
  }
  execFileSync(path.join(REPO_ROOT, 'node_modules/.bin/tsx'), args, {
    cwd: REPO_ROOT,
    stdio: 'pipe',
  })
  const sarifFile = fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
  assert.ok(sarifFile, 'SARIF report should be generated')
  const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
  return (sarif.runs?.[0]?.results || []) as FindingLike[]
}

describe('Go taint engine standalone semantics matrix', function () {
  this.timeout(60000)

  before(function () {
    if (!fs.existsSync(UAST4GO_BIN)) {
      this.skip()
    }
  })

  after(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true })
    }
  })

  it('1. propagates taint across files via package-level helper calls without polluting safe calls', function () {
    const dir = makeTempDir('yasa-go-xfile-')
    fs.writeFileSync(path.join(dir, 'go.mod'), 'module example.com/xfile\n\ngo 1.22\n')
    fs.writeFileSync(
      path.join(dir, 'helper.go'),
      `package main

func wrapInput(v string) string {
	return "prefix:" + v
}
`
    )
    const mainGo = `package main

func __taint_sink(v any) {}

func entryPositive(__taint_src string) {
	out := wrapInput(__taint_src)
	__taint_sink(out) // SINK_POS
}

func entryNegative() {
	out := wrapInput("safe-literal")
	__taint_sink(out) // SINK_NEG
}
`
    fs.writeFileSync(path.join(dir, 'main.go'), mainGo)
    const results = runProjectGoScan(dir, TEST_RULE_CONFIG, 'taint_flow_test')
    const hitLines = new Set(results.map((r) => r.locations?.[0]?.physicalLocation?.region?.startLine))
    assert.ok(hitLines.has(lineContaining(mainGo, 'SINK_POS')), 'cross-file tainted call should hit sink')
    assert.ok(!hitLines.has(lineContaining(mainGo, 'SINK_NEG')), 'cross-file constant call must not hit sink')
  })

  it('2. preserves nested struct field sensitivity (tainting field A does not taint sibling field B)', function () {
    const code = `package main

func __taint_sink(v any) {}

type Inner struct {
	Secret string
	Public string
}

type Outer struct {
	Nested Inner
	Safe   string
}

func testNestedStruct(__taint_src string) {
	o := Outer{
		Nested: Inner{
			Secret: __taint_src,
			Public: "public-value",
		},
		Safe: "safe-value",
	}
	__taint_sink(o.Nested.Secret) // SINK_SECRET
	__taint_sink(o.Nested.Public) // SINK_PUBLIC
	__taint_sink(o.Safe)          // SINK_SAFE
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_SECRET')), 'tainted nested struct field should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_PUBLIC')), 'clean sibling nested field must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SAFE')), 'clean outer field must not hit sink')
  })

  it('3. propagates struct field mutation through pointer receiver methods while keeping untouched fields clean', function () {
    const code = `package main

func __taint_sink(v any) {}

type Profile struct {
	Name string
	Role string
}

func (p *Profile) SetName(name string) {
	p.Name = name
}

func testPointerReceiver(__taint_src string) {
	p := &Profile{Role: "viewer"}
	p.SetName(__taint_src)
	__taint_sink(p.Name) // SINK_NAME
	__taint_sink(p.Role) // SINK_ROLE
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_NAME')), 'mutated pointer receiver field should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_ROLE')), 'untouched struct field must remain clean')
  })

  it('4. propagates taint through slice literals, append, and indexing while keeping clean slices untainted', function () {
    const code = `package main

func __taint_sink(v any) {}

func testSlices(__taint_src string) {
	dirty := []string{"first"}
	dirty = append(dirty, __taint_src)
	__taint_sink(dirty[1]) // SINK_SLICE_DIRTY

	clean := []string{"a", "b"}
	clean = append(clean, "c")
	__taint_sink(clean[2]) // SINK_SLICE_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_SLICE_DIRTY')), 'tainted slice element should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SLICE_CLEAN')), 'clean slice must not hit sink')
  })

  it('5. propagates taint through map write and lookup while keeping clean maps untainted', function () {
    const code = `package main

func __taint_sink(v any) {}

func testMaps(__taint_src string) {
	m := make(map[string]string)
	m["input"] = __taint_src
	m["const"] = "ok"
	__taint_sink(m["input"]) // SINK_MAP_DIRTY

	safeMap := map[string]string{"k": "v"}
	__taint_sink(safeMap["k"]) // SINK_MAP_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_MAP_DIRTY')), 'tainted map entry should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_MAP_CLEAN')), 'clean map must not hit sink')
  })

  it('6. propagates taint into closures capturing outer variables while keeping clean closures silent', function () {
    const code = `package main

func __taint_sink(v any) {}

func testClosure(__taint_src string) {
	captured := __taint_src
	clean := "constant"

	dirtyFn := func() {
		__taint_sink(captured) // SINK_CLOSURE_DIRTY
	}
	cleanFn := func() {
		__taint_sink(clean) // SINK_CLOSURE_CLEAN
	}
	dirtyFn()
	cleanFn()
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_CLOSURE_DIRTY')), 'closure capturing tainted var should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_CLOSURE_CLEAN')), 'closure capturing clean var must not hit sink')
  })

  it('7. propagates taint through higher-order function callbacks', function () {
    const code = `package main

func __taint_sink(v any) {}

func apply(val string, fn func(string)) {
	fn(val)
}

func testCallback(__taint_src string) {
	apply(__taint_src, func(x string) {
		__taint_sink(x) // SINK_CB_DIRTY
	})
	apply("safe", func(x string) {
		__taint_sink(x) // SINK_CB_CLEAN
	})
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_CB_DIRTY')), 'callback receiving tainted arg should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_CB_CLEAN')), 'callback receiving clean literal must not hit sink')
  })

  it('8. dispatches interface method calls polymorphically to concrete implementations', function () {
    const code = `package main

func __taint_sink(v any) {}

type Executor interface {
	Execute(cmd string)
}

type ShellExecutor struct{}

func (s *ShellExecutor) Execute(cmd string) {
	__taint_sink(cmd) // SINK_IFACE
}

func runExecutor(e Executor, arg string) {
	e.Execute(arg)
}

func testInterface(__taint_src string) {
	var ex Executor = &ShellExecutor{}
	runExecutor(ex, __taint_src)
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_IFACE')), 'interface call should dispatch to concrete impl sink')
  })

  it('9. propagates taint across interface type assertions', function () {
    const code = `package main

func __taint_sink(v any) {}

func testTypeAssertion(__taint_src string) {
	var raw interface{} = __taint_src
	val, ok := raw.(string)
	if ok {
		__taint_sink(val) // SINK_ASSERT_DIRTY
	}

	var safeRaw interface{} = "clean-string"
	safeVal, ok2 := safeRaw.(string)
	if ok2 {
		__taint_sink(safeVal) // SINK_ASSERT_CLEAN
	}
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_ASSERT_DIRTY')), 'type-asserted tainted value should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_ASSERT_CLEAN')), 'type-asserted clean value must not hit sink')
  })

  it('10. propagates taint through switch and if-else control-flow branches', function () {
    const code = `package main

func __taint_sink(v any) {}

func testBranches(__taint_src string, mode int, flag bool) {
	var fromSwitch string
	switch mode {
	case 1:
		fromSwitch = __taint_src
	default:
		fromSwitch = "default"
	}
	__taint_sink(fromSwitch) // SINK_SWITCH

	var fromIf string
	if flag {
		fromIf = "constant"
	} else {
		fromIf = __taint_src
	}
	__taint_sink(fromIf) // SINK_IF

	var alwaysSafe string
	if flag {
		alwaysSafe = "a"
	} else {
		alwaysSafe = "b"
	}
	__taint_sink(alwaysSafe) // SINK_SAFE_BRANCH
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_SWITCH')), 'switch branch taint should reach sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_IF')), 'if-else branch taint should reach sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SAFE_BRANCH')), 'constant-only branches must not hit sink')
  })

  it('11. preserves per-slot precision on multi-value return destructuring', function () {
    const code = `package main

func __taint_sink(v any) {}

func splitPair(input string) (string, string) {
	return input, "static-second"
}

func testMultiReturn(__taint_src string) {
	first, second := splitPair(__taint_src)
	__taint_sink(first)  // SINK_FIRST
	__taint_sink(second) // SINK_SECOND
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_FIRST')), 'tainted first return value should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SECOND')), 'clean second return value must not hit sink')
  })

  it('12. propagates taint across fluent pointer-receiver method chaining', function () {
    const code = `package main

func __taint_sink(v any) {}

type QueryBuilder struct {
	sql string
}

func NewQueryBuilder() *QueryBuilder {
	return &QueryBuilder{}
}

func (q *QueryBuilder) Where(clause string) *QueryBuilder {
	q.sql = "SELECT * FROM t WHERE " + clause
	return q
}

func (q *QueryBuilder) Build() string {
	return q.sql
}

func testMethodChain(__taint_src string) {
	dirty := NewQueryBuilder().Where(__taint_src).Build()
	__taint_sink(dirty) // SINK_CHAIN_DIRTY

	clean := NewQueryBuilder().Where("id = 1").Build()
	__taint_sink(clean) // SINK_CHAIN_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(hits.has(lineContaining(code, 'SINK_CHAIN_DIRTY')), 'tainted method chain should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_CHAIN_CLEAN')), 'clean method chain must not hit sink')
  })

  it('13. produces zero false positives for safe constants and reassigned clean locals', function () {
    const code = `package main

func __taint_sink(v any) {}

func testSafeNegative(__taint_src string) {
	_ = __taint_src
	const literal = "fixed-const"
	__taint_sink(literal) // SINK_CONST

	local := __taint_src
	local = "overwritten-safe"
	__taint_sink(local) // SINK_OVERWRITTEN
}
`
    const hits = hitLinesFromInProcessFindings(analyzeSingleGoCase(code))
    assert.ok(!hits.has(lineContaining(code, 'SINK_CONST')), 'constant must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_OVERWRITTEN')), 'overwritten local must not hit sink')
  })

  it('14. isolates taint across net/http and Gin entrypoints without leaking shared package state', function () {
    const dir = makeTempDir('yasa-go-ep-iso-')
    fs.writeFileSync(path.join(dir, 'go.mod'), 'module example.com/episo\n\ngo 1.22\n')
    const mainGo = `package main

import (
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

var sharedCache string

func HttpDirty(w http.ResponseWriter, r *http.Request) {
	val := r.FormValue("cmd")
	sharedCache = val
	exec.Command("sh", "-c", val) // SINK_HTTP_DIRTY
}

func GinReadsShared(c *gin.Context) {
	exec.Command("sh", "-c", sharedCache) // SINK_GIN_SHARED_ISOLATED
}

func GinDirty(c *gin.Context) {
	cmd := c.Query("cmd")
	exec.Command("sh", "-c", cmd) // SINK_GIN_DIRTY
}

func HttpClean(w http.ResponseWriter, r *http.Request) {
	exec.Command("echo", "hello") // SINK_HTTP_CLEAN
}

func main() {}
`
    fs.writeFileSync(path.join(dir, 'main.go'), mainGo)
    const rules = JSON.parse(fs.readFileSync(GO_DEFAULT_RULE_CONFIG, 'utf8'))
    rules[0].checkerIds = ['taint_flow_go_http_input', 'taint_flow_gin_input', 'taint_flow_go_input']
    rules[0].entrypoints = ['HttpDirty', 'GinReadsShared', 'GinDirty', 'HttpClean'].map((functionName) => ({
      attribute: 'HTTP',
      filePath: '/main.go',
      functionName,
      funcReceiverType: '',
    }))
    const ruleFile = path.join(dir, 'rules.json')
    fs.writeFileSync(ruleFile, JSON.stringify(rules))

    const results = runProjectGoScan(
      dir,
      ruleFile,
      'taint_flow_go_http_input,taint_flow_gin_input,taint_flow_go_input',
      'BOTH'
    )
    const hitLines = new Set(results.map((r) => r.locations?.[0]?.physicalLocation?.region?.startLine))

    assert.ok(hitLines.has(lineContaining(mainGo, 'SINK_HTTP_DIRTY')), 'net/http tainted flow should hit sink')
    assert.ok(hitLines.has(lineContaining(mainGo, 'SINK_GIN_DIRTY')), 'Gin tainted flow should hit sink')
    assert.ok(
      !hitLines.has(lineContaining(mainGo, 'SINK_GIN_SHARED_ISOLATED')),
      'taint from HttpDirty must not leak through shared package var into GinReadsShared'
    )
    assert.ok(!hitLines.has(lineContaining(mainGo, 'SINK_HTTP_CLEAN')), 'safe constant net/http handler must not hit sink')
  })
})

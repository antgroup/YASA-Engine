/**
 * Standalone JavaScript taint-engine semantic matrix tests.
 *
 * Exercises real `@ant-yasa/uast-parser-java-js` parsing + real `JsAnalyzer` +
 * real taint checkers across core JS/ES6 semantics: object field sensitivity,
 * nested objects, array elements and spread, object/array destructuring,
 * cross-module CommonJS `require`/`module.exports`, ES6 classes and `this`
 * fields, arrow callbacks, closures, ternary/if-else branches, template
 * literals, object spread, and negative constant/overwrite cases.
 */
import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, describe, it } from 'mocha'

const _ = require('lodash')
const config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')

const REPO_ROOT = path.resolve(__dirname, '../..')
const TEST_RULE_CONFIG = path.join(__dirname, 'rule_config.json')

interface FindingLike {
  node?: { loc?: { start?: { line?: number } } }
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

async function analyzeSingleJsCase(code: string, filename = 'case.js'): Promise<FindingLike[]> {
  const origConfig = snapshotConfig()
  const origPreprocessReady = BasicRuleHandler.getPreprocessReady()
  const origRules = _.cloneDeep(BasicRuleHandler.getRules())
  const origSanitizerMap = SanitizerChecker.sanitizerMap
  const origMatchCache = SanitizerChecker.matchSanitizerResultMap

  try {
    config.ruleConfigFile = TEST_RULE_CONFIG
    config.checkerIds = ['taint_flow_test']
    config.language = 'javascript'
    SanitizerChecker.sanitizerMap = undefined
    SanitizerChecker.matchSanitizerResultMap = new Map()

    const analyzer = new JsAnalyzer({
      ...config,
      language: 'javascript',
      checkers: { taint_flow_test: true },
      mode: { intra: true },
      sanity: true,
      ruleConfigFile: TEST_RULE_CONFIG,
    })
    await analyzer.analyzeSingleFile(code, filename)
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

function runProjectJsScan(projectDir: string, ruleFile: string, checkerIds: string): FindingLike[] {
  const reportDir = path.join(projectDir, 'report')
  execFileSync(
    path.join(REPO_ROOT, 'node_modules/.bin/tsx'),
    [
      'src/main.ts',
      '--sourcePath', projectDir,
      '--language', 'javascript',
      '--checkerIds', checkerIds,
      '--ruleConfigFile', ruleFile,
      '--maindirPrefix', projectDir,
      '--report', reportDir,
    ],
    {
      cwd: REPO_ROOT,
      stdio: 'pipe',
    }
  )
  const sarifFile = fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
  assert.ok(sarifFile, 'SARIF report should be generated')
  const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
  return (sarif.runs?.[0]?.results || []) as FindingLike[]
}

describe('JavaScript taint engine standalone semantics matrix', function () {
  this.timeout(60000)

  after(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true })
    }
  })

  it('1. preserves object property field sensitivity (obj.a tainted does not taint obj.b)', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const obj = { a: __taint_src, b: 'clean-literal' }
  __taint_sink(obj.a) // SINK_A
  __taint_sink(obj.b) // SINK_B
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/field_sens.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_A')), 'tainted property obj.a should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_B')), 'clean sibling property obj.b must not hit sink')
  })

  it('2. preserves nested object property sensitivity across multiple levels', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const cfg = {
    nested: {
      token: __taint_src,
      role: 'guest',
    },
    version: '1.0',
  }
  __taint_sink(cfg.nested.token) // SINK_TOKEN
  __taint_sink(cfg.nested.role)  // SINK_ROLE
  __taint_sink(cfg.version)      // SINK_VERSION
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/nested_obj.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_TOKEN')), 'nested tainted property should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_ROLE')), 'clean nested sibling property must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_VERSION')), 'clean outer property must not hit sink')
  })

  it('3. propagates taint through array indexing and spread operator while keeping clean arrays untainted', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const arr = [__taint_src, 'safe']
  __taint_sink(arr[0]) // SINK_ARR_DIRECT

  const copied = [...arr]
  __taint_sink(copied[0]) // SINK_ARR_SPREAD

  const cleanArr = ['x', 'y']
  const cleanCopy = [...cleanArr]
  __taint_sink(cleanCopy[0]) // SINK_ARR_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/array_spread.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_ARR_DIRECT')), 'direct array element should hit sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_ARR_SPREAD')), 'spread array copy should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_ARR_CLEAN')), 'clean spread array must not hit sink')
  })

  it('4. preserves field/element precision across ES6 object and array destructuring', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const rec = { payload: __taint_src, label: 'safe-label' }
  const { payload, label } = rec
  __taint_sink(payload) // SINK_OBJ_DESTRUCT_DIRTY
  __taint_sink(label)   // SINK_OBJ_DESTRUCT_CLEAN

  const pair = [__taint_src, 'safe-second']
  const [first, second] = pair
  __taint_sink(first)  // SINK_ARR_DESTRUCT_DIRTY
  __taint_sink(second) // SINK_ARR_DESTRUCT_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/destructuring.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_OBJ_DESTRUCT_DIRTY')), 'destructured tainted prop should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_OBJ_DESTRUCT_CLEAN')), 'destructured clean prop must not hit sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_ARR_DESTRUCT_DIRTY')), 'destructured tainted element should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_ARR_DESTRUCT_CLEAN')), 'destructured clean element must not hit sink')
  })

  it('5. tracks interprocedural taint across CommonJS require / module.exports modules', () => {
    const dir = makeTempDir('yasa-js-xmod-')
    fs.mkdirSync(path.join(dir, 'lib'), { recursive: true })
    fs.writeFileSync(
      path.join(dir, 'lib/transform.js'),
      `function decorate(input) {
  return 'wrapped:' + input
}

module.exports = { decorate }
`
    )
    const indexJs = `const { decorate } = require('./lib/transform')

function __taint_sink(v) {}

function entryDirty(__taint_src) {
  const out = decorate(__taint_src)
  __taint_sink(out) // SINK_XMOD_DIRTY
}

function entryClean() {
  const out = decorate('static-input')
  __taint_sink(out) // SINK_XMOD_CLEAN
}

entryDirty('seed')
entryClean()
`
    fs.writeFileSync(path.join(dir, 'index.js'), indexJs)
    const results = runProjectJsScan(dir, TEST_RULE_CONFIG, 'taint_flow_test')
    const hitLines = new Set(results.map((r) => r.locations?.[0]?.physicalLocation?.region?.startLine))
    assert.ok(hitLines.has(lineContaining(indexJs, 'SINK_XMOD_DIRTY')), 'cross-module tainted call should hit sink')
    assert.ok(!hitLines.has(lineContaining(indexJs, 'SINK_XMOD_CLEAN')), 'cross-module constant call must not hit sink')
  })

  it('6. tracks ES6 class instance methods and this-field taint sensitivity', async () => {
    const code = `
function __taint_sink(v) {}

class Holder {
  constructor(input) {
    this.data = input
    this.tag = 'fixed'
  }
  getData() {
    return this.data
  }
  getTag() {
    return this.tag
  }
}

function entry(__taint_src) {
  const h = new Holder(__taint_src)
  __taint_sink(h.getData()) // SINK_CLASS_DIRTY
  __taint_sink(h.getTag())  // SINK_CLASS_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/class_this.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_CLASS_DIRTY')), 'class this.data getter should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_CLASS_CLEAN')), 'clean class this.tag getter must not hit sink')
  })

  it('7. propagates taint through Array.prototype.forEach arrow callbacks without polluting clean arrays', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const dirtyItems = [__taint_src]
  dirtyItems.forEach((x) => {
    __taint_sink(x) // SINK_FOREACH_DIRTY
  })

  const cleanItems = ['clean-a', 'clean-b']
  cleanItems.forEach((x) => {
    __taint_sink(x) // SINK_FOREACH_CLEAN
  })
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/foreach_arrow.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_FOREACH_DIRTY')), 'forEach arrow callback on tainted array should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_FOREACH_CLEAN')), 'forEach arrow callback on clean array must not hit sink')
  })

  it('8. propagates taint into closures capturing outer tainted variables', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const captured = __taint_src
  const safeLocal = 'safe-captured'

  const runDirty = () => {
    __taint_sink(captured) // SINK_CLOSURE_DIRTY
  }
  const runClean = () => {
    __taint_sink(safeLocal) // SINK_CLOSURE_CLEAN
  }
  runDirty()
  runClean()
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/closure.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_CLOSURE_DIRTY')), 'closure capturing tainted var should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_CLOSURE_CLEAN')), 'closure capturing clean var must not hit sink')
  })

  it('9. propagates taint across ternary expressions and if-else branches', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src, cond) {
  const viaTernary = cond ? __taint_src : 'fallback'
  __taint_sink(viaTernary) // SINK_TERNARY

  let viaBranch = 'init'
  if (cond) {
    viaBranch = 'still-safe'
  } else {
    viaBranch = __taint_src
  }
  __taint_sink(viaBranch) // SINK_IF_ELSE

  const safeTernary = cond ? 'left' : 'right'
  __taint_sink(safeTernary) // SINK_SAFE_TERNARY
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/branches.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_TERNARY')), 'ternary taint should hit sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_IF_ELSE')), 'if-else taint should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SAFE_TERNARY')), 'constant-only ternary must not hit sink')
  })

  it('10. propagates taint through template literal interpolation and string concatenation', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const tpl = \`SELECT * FROM users WHERE name = '\${__taint_src}'\`
  __taint_sink(tpl) // SINK_TPL_DIRTY

  const concat = 'cmd --arg=' + __taint_src
  __taint_sink(concat) // SINK_CONCAT_DIRTY

  const name = 'alice'
  const safeTpl = \`hello \${name}\`
  __taint_sink(safeTpl) // SINK_TPL_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/template_str.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_TPL_DIRTY')), 'template literal with tainted expr should hit sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_CONCAT_DIRTY')), 'string concatenation with tainted var should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_TPL_CLEAN')), 'template literal with safe var must not hit sink')
  })

  it('11. propagates object spread properties while keeping untouched spread fields clean', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src) {
  const base = { safe: 'ok', dirty: __taint_src }
  const merged = { ...base, extra: 'const' }
  __taint_sink(merged.dirty) // SINK_SPREAD_DIRTY
  __taint_sink(merged.safe)  // SINK_SPREAD_SAFE
  __taint_sink(merged.extra) // SINK_SPREAD_EXTRA
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/obj_spread.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_SPREAD_DIRTY')), 'spread tainted property should hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SPREAD_SAFE')), 'spread clean property must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_SPREAD_EXTRA')), 'spread constant property must not hit sink')
  })

  it('12. produces zero false positives for constants, untainted params, and overwritten variables', async () => {
    const code = `
function __taint_sink(v) {}

function entry(__taint_src, cleanParam) {
  const literal = 'hardcoded'
  __taint_sink(literal)    // SINK_CONST
  __taint_sink(cleanParam) // SINK_UNT_PARAM

  let val = __taint_src
  val = 'reset-to-safe'
  __taint_sink(val) // SINK_OVERWRITE
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/safe_negatives.js'))
    assert.ok(!hits.has(lineContaining(code, 'SINK_CONST')), 'constant literal must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_UNT_PARAM')), 'untainted parameter must not hit sink')
    assert.ok(!hits.has(lineContaining(code, 'SINK_OVERWRITE')), 'reassigned clean variable must not hit sink')
  })

  it('13. propagates taint through higher-order function factories and returning callbacks', async () => {
    const code = `
function __taint_sink(v) {}

function makeRunner(prefix) {
  return (x) => {
    __taint_sink(prefix + x) // SINK_FACTORY_RUN
  }
}

function transformWith(val, fn) {
  return fn(val)
}

function entry(__taint_src) {
  const run = makeRunner('cmd:')
  run(__taint_src)

  const transformed = transformWith(__taint_src, function (v) {
    return 'wrapped:' + v
  })
  __taint_sink(transformed) // SINK_HOF_RETURN_DIRTY

  const safeTransformed = transformWith('literal', function (v) {
    return 'wrapped:' + v
  })
  __taint_sink(safeTransformed) // SINK_HOF_RETURN_CLEAN
}
`
    const hits = hitLinesFromInProcessFindings(await analyzeSingleJsCase(code, '/hof_factory.js'))
    assert.ok(hits.has(lineContaining(code, 'SINK_FACTORY_RUN')), 'arrow function returned by HOF factory should hit sink')
    assert.ok(hits.has(lineContaining(code, 'SINK_HOF_RETURN_DIRTY')), 'HOF callback return value should carry taint')
    assert.ok(!hits.has(lineContaining(code, 'SINK_HOF_RETURN_CLEAN')), 'HOF callback with literal input must not hit sink')
  })
})

import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const PythonXpathTaintChecker = require('../../src/checker/taint/python/python-xpath-taint-checker')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/xpath')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface XpathFindingLike {
  ruleId?: string
  cwe?: string
  desc?: string
  line?: number
  sourcefile?: string
  entrypoint?: {
    functionName?: string
  }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
}

interface SarifFlowLocationLike {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }
}

interface SarifResultLike {
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  entrypoint?: {
    functionName?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocationLike[]
    }>
  }>
}

interface ScanResult {
  findings: XpathFindingLike[]
  registeredIds: string[]
  sarifResults: SarifResultLike[]
  sarifExists: boolean
  executedEntryPoints: string[]
  firstRoundByEp: Record<string, number>
}

interface AnalyzerHarness {
  analyzeProject: (dir: string) => Promise<unknown>
  checkerManager: {
    getResultManager: () => {
      getFindings: () => Record<string, XpathFindingLike[]>
    }
    registered_checkers: Record<string, unknown>
    checkAtFunctionCallBefore: (...args: unknown[]) => unknown
    checkAtSymbolInterpretOfEntryPointBefore: (...args: unknown[]) => unknown
    checkAtSymbolInterpretOfEntryPointAfter: (...args: unknown[]) => unknown
  }
}

interface ExpectedSarifSpec {
  uriSuffix: string
  line: number
  sinkRule: string
  entrypointName: string
  sourceLine?: number
  descIncludes?: string
}

function summarize(findings: XpathFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      ruleId: f.ruleId,
      line: f.line,
      ep: f.entrypoint?.functionName,
      desc: f.desc,
    }))
  )
}

function assertFirstRoundOnly(
  firstRoundByEp: Record<string, number>,
  expectedHttp: Record<string, number>
): void {
  const actualHttpKeys = Object.keys(firstRoundByEp)
    .filter((k) => k.startsWith('HTTP:'))
    .sort()
  const expectedHttpKeys = Object.keys(expectedHttp).sort()
  assert.deepStrictEqual(
    actualHttpKeys,
    expectedHttpKeys,
    `HTTP entrypoint key set mismatch: ${JSON.stringify(firstRoundByEp)}`
  )
  for (const [epKey, count] of Object.entries(expectedHttp)) {
    assert.strictEqual(firstRoundByEp[epKey], count, `First-round mismatch for ${epKey}: ${JSON.stringify(firstRoundByEp)}`)
  }
  for (const [epKey, count] of Object.entries(firstRoundByEp)) {
    if (!epKey.startsWith('HTTP:')) {
      assert.strictEqual(count, 0, `Unexpected post-HTTP findings for ${epKey}: ${JSON.stringify(firstRoundByEp)}`)
    }
  }
}

function getFlowEntries(result: SarifResultLike): Array<{ uri: string; line: number }> {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => ({
    uri: String(loc.location?.physicalLocation?.artifactLocation?.uri ?? ''),
    line: loc.location?.physicalLocation?.region?.startLine ?? -1,
  }))
}

function assertSarifResults(sarifResults: SarifResultLike[], expected: ExpectedSarifSpec[]): void {
  assert.strictEqual(
    sarifResults.length,
    expected.length,
    `SARIF count mismatch: got ${sarifResults.length}, expected ${expected.length}`
  )
  const sortFn = (a: { line: number; rule: string }, b: { line: number; rule: string }) =>
    a.line !== b.line ? a.line - b.line : a.rule.localeCompare(b.rule)

  const sortedActual = [...sarifResults].sort((a, b) =>
    sortFn(
      { line: a.locations?.[0]?.physicalLocation?.region?.startLine ?? -1, rule: String(a.sinkInfo?.sinkRule ?? '') },
      { line: b.locations?.[0]?.physicalLocation?.region?.startLine ?? -1, rule: String(b.sinkInfo?.sinkRule ?? '') }
    )
  )
  const sortedExpected = [...expected].sort((a, b) =>
    sortFn({ line: a.line, rule: a.sinkRule }, { line: b.line, rule: b.sinkRule })
  )

  for (let i = 0; i < sortedExpected.length; i++) {
    const actual = sortedActual[i]
    const spec = sortedExpected[i]
    const physLoc = actual.locations?.[0]?.physicalLocation
    assert.strictEqual(
      physLoc?.artifactLocation?.uri?.endsWith(spec.uriSuffix),
      true,
      `Expected URI ending with ${spec.uriSuffix}, got ${physLoc?.artifactLocation?.uri}`
    )
    assert.strictEqual(physLoc?.region?.startLine, spec.line, `Line mismatch for ${spec.sinkRule}`)
    assert.strictEqual(actual.sinkInfo?.sinkRule, spec.sinkRule)
    assert.deepStrictEqual(actual.sinkInfo?.sinkAttribute, ['CWE-643'])
    assert.strictEqual(actual.entrypoint?.functionName, spec.entrypointName, `Entrypoint mismatch at line ${spec.line}`)
    if (spec.descIncludes !== undefined) {
      assert.ok(
        actual.message?.text?.includes(spec.descIncludes),
        `Expected message at line ${spec.line} to include ${spec.descIncludes}, got ${actual.message?.text}`
      )
    }
    const flow = getFlowEntries(actual)
    assert.ok(flow.length >= 2, `Expected >=2 codeFlow locations at line ${spec.line}, got ${flow.length}`)
    assert.strictEqual(
      flow[0].uri.endsWith(spec.uriSuffix),
      true,
      `Expected codeFlow start URI ending with ${spec.uriSuffix}, got ${flow[0].uri}`
    )
    assert.strictEqual(
      flow[flow.length - 1].uri.endsWith(spec.uriSuffix),
      true,
      `Expected codeFlow end URI ending with ${spec.uriSuffix}, got ${flow[flow.length - 1].uri}`
    )
    assert.strictEqual(
      flow[flow.length - 1].line,
      spec.line,
      `Expected codeFlow to end at sink line ${spec.line}, got ${JSON.stringify(flow)}`
    )
    if (spec.sourceLine !== undefined) {
      assert.strictEqual(
        flow[0].line,
        spec.sourceLine,
        `Expected codeFlow to start at source line ${spec.sourceLine}, got ${JSON.stringify(flow)}`
      )
    }
  }
}

function copyDirSingleFile(fixtureName: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xpath-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xpath-tmp-'))
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  return tmpDir
}

async function scanDirectory(
  sourceDir: string,
  options: { cleanupSourceDir?: boolean; expectSarifFile?: boolean; label?: string } = {}
): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xpath-report-'))
  const previousMainDir = Config.maindir
  const previousMainDirPrefix = Config.maindirPrefix
  const previousReportDir = Config.reportDir
  const previousLanguage = Config.language
  const previousAnalyzer = Config.analyzer
  const previousRuleConfigFile = Config.ruleConfigFile
  try {
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    Config.reportDir = reportDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    Config.ruleConfigFile = ''

    const analyzer = new PythonAnalyzer({
      checkerIds: [],
      checkerPackIds: ['taint-flow-python-xpath'],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: '',
    }) as unknown as AnalyzerHarness

    const seenEntryPoints = new Set<string>()
    const firstRoundSeen = new Set<string>()
    const firstRoundByEp: Record<string, number> = {}
    const epExecCounts: Record<string, number> = {}
    let curEpKey = ''
    let beforeCount = 0
    const currentEntryPointMod = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
      getCurrentEntryPoint: () => { functionName?: string; attribute?: string } | undefined
    }
    const origCallBefore = analyzer.checkerManager.checkAtFunctionCallBefore.bind(analyzer.checkerManager)
    const origEpBefore = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore.bind(analyzer.checkerManager)
    const origEpAfter = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter.bind(analyzer.checkerManager)
    analyzer.checkerManager.checkAtFunctionCallBefore = (...args: unknown[]) => {
      const epName = currentEntryPointMod.getCurrentEntryPoint()?.functionName
      if (epName) seenEntryPoints.add(epName)
      return origCallBefore(...args)
    }
    analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore = (...args: unknown[]) => {
      const ep = currentEntryPointMod.getCurrentEntryPoint()
      curEpKey = `${ep?.attribute ?? 'none'}:${ep?.functionName ?? '<module>'}`
      epExecCounts[curEpKey] = (epExecCounts[curEpKey] ?? 0) + 1
      beforeCount = (analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? [])
        .length
      return origEpBefore(...args)
    }
    analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter = (...args: unknown[]) => {
      const res = origEpAfter(...args)
      const afterCount = (
        analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? []
      ).length
      if (!firstRoundSeen.has(curEpKey)) {
        firstRoundSeen.add(curEpKey)
        firstRoundByEp[curEpKey] = afterCount - beforeCount
      }
      return res
    }

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const findings = resultManager.getFindings()[TaintOutputStrategy.outputStrategyId] ?? []
    console.log(
      `[ep-summary] ${options.label ?? path.basename(sourceDir)} ${JSON.stringify(firstRoundByEp)} [exec-counts] ${JSON.stringify(epExecCounts)}`
    )

    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    const sarifExists = fs.existsSync(sarifPath)
    if (options.expectSarifFile || findings.length > 0) {
      assert.strictEqual(sarifExists, true, `Expected SARIF report file at ${sarifPath}`)
    }
    let sarifResults: SarifResultLike[] = []
    if (sarifExists) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      assert.ok(Array.isArray(parsed.runs), 'SARIF output must contain a runs array')
      sarifResults = parsed.runs.flatMap((run) => run.results ?? [])
    }

    return {
      findings,
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      sarifResults,
      sarifExists,
      executedEntryPoints: [...seenEntryPoints],
      firstRoundByEp,
    }
  } finally {
    Config.maindir = previousMainDir
    Config.maindirPrefix = previousMainDirPrefix
    Config.reportDir = previousReportDir
    Config.language = previousLanguage
    Config.analyzer = previousAnalyzer
    Config.ruleConfigFile = previousRuleConfigFile
    if (options.cleanupSourceDir) fs.rmSync(sourceDir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

describe('Python XPath Injection checker (CWE-643)', () => {
  it('registers taint_flow_python_xpath in a standalone pack without altering default packs', () => {
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>

    const entry = checkerConfig.find((item) => item.checkerId === 'taint_flow_python_xpath')
    assert.ok(entry, 'checker-config.json must register taint_flow_python_xpath')
    assert.strictEqual(entry?.checkerPath, 'checker/taint/python/python-xpath-taint-checker.ts')

    const standalonePack = packConfig.find((item) => item.checkerPackId === 'taint-flow-python-xpath')
    assert.ok(standalonePack, 'checker-pack-config.json must define taint-flow-python-xpath')
    assert.deepStrictEqual(standalonePack?.checkerIds, ['taint_flow_python_xpath', 'callgraph', 'sanitizer'])

    for (const defaultPack of ['taint-flow-python-default', 'taint-flow-python-inner']) {
      const pack = packConfig.find((item) => item.checkerPackId === defaultPack)
      assert.ok(pack, `${defaultPack} must remain present`)
      assert.strictEqual(
        pack?.checkerIds.includes('taint_flow_python_xpath'),
        false,
        `${defaultPack} must NOT include taint_flow_python_xpath`
      )
    }
  })

  it('detects Flask lxml.etree XPath injection across f-string, concat, percent, format, _path kwarg, and constructors', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_flask_lxml.py')
    const { findings, registeredIds, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_flask_lxml',
    })

    assert.ok(registeredIds.includes('taint_flow_python_xpath'))
    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_lxml': 7 })
    assert.strictEqual(findings.length, 7, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_flask_lxml.py', line: 15, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[string-concat]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 16, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[string-concat]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 17, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[percent-format]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 18, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[str-format]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 19, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[direct-xpath]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 20, sinkRule: 'python.xpath.lxml.etree.XPath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[direct-xpath]' },
      { uriSuffix: 'positive_flask_lxml.py', line: 21, sinkRule: 'python.xpath.lxml.etree.ETXPath', entrypointName: 'handle_lxml', sourceLine: 12, descIncludes: '[direct-xpath]' },
    ])
  })

  it('detects ElementTree, defusedxml (consumed iterfind), parsel.Selector, getroot(), and child.find() XPath injection', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_xml_apis.py')
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_xml_apis',
    })

    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_elementtree': 5, 'HTTP:handle_selector_and_chain': 5 })
    assert.strictEqual(findings.length, 10, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_xml_apis.py', line: 17, sinkRule: 'python.xpath.xml.etree.ElementTree.findall', entrypointName: 'handle_elementtree', sourceLine: 15 },
      { uriSuffix: 'positive_xml_apis.py', line: 19, sinkRule: 'python.xpath.xml.etree.ElementTree.find', entrypointName: 'handle_elementtree', sourceLine: 15 },
      { uriSuffix: 'positive_xml_apis.py', line: 21, sinkRule: 'python.xpath.defusedxml.ElementTree.find', entrypointName: 'handle_elementtree', sourceLine: 15 },
      { uriSuffix: 'positive_xml_apis.py', line: 22, sinkRule: 'python.xpath.defusedxml.ElementTree.findtext', entrypointName: 'handle_elementtree', sourceLine: 15 },
      { uriSuffix: 'positive_xml_apis.py', line: 23, sinkRule: 'python.xpath.defusedxml.ElementTree.iterfind', entrypointName: 'handle_elementtree', sourceLine: 15 },
      { uriSuffix: 'positive_xml_apis.py', line: 30, sinkRule: 'python.xpath.parsel.Selector.xpath', entrypointName: 'handle_selector_and_chain', sourceLine: 28 },
      { uriSuffix: 'positive_xml_apis.py', line: 31, sinkRule: 'python.xpath.parsel.Selector.xpath', entrypointName: 'handle_selector_and_chain', sourceLine: 28 },
      { uriSuffix: 'positive_xml_apis.py', line: 33, sinkRule: 'python.xpath.lxml.etree.findall', entrypointName: 'handle_selector_and_chain', sourceLine: 28 },
      { uriSuffix: 'positive_xml_apis.py', line: 35, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_selector_and_chain', sourceLine: 28 },
      { uriSuffix: 'positive_xml_apis.py', line: 37, sinkRule: 'python.xpath.lxml.etree.find', entrypointName: 'handle_selector_and_chain', sourceLine: 28 },
    ])
  })

  it('reports zero findings for parameterized queries (including path=/query= variable names), non-XML returns, and strict guards', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_safe.py')
    const { findings, executedEntryPoints, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      label: 'negative_safe',
    })

    for (const ep of ['handle_parameterized_and_static', 'handle_non_xml', 'handle_validated']) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assertFirstRoundOnly(firstRoundByEp, {
      'HTTP:handle_parameterized_and_static': 0,
      'HTTP:handle_non_xml': 0,
      'HTTP:handle_validated': 0,
    })
    assert.strictEqual(findings.length, 0, summarize(findings))
    assert.strictEqual(sarifResults.length, 0)
  })

  it('flags weak regexes, [A-z] range, count=1 re.sub, positional precedence over path=, shadowed int, and conservative DOTALL rejection', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_anti_bypass.py')
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'positive_anti_bypass',
    })

    assertFirstRoundOnly(firstRoundByEp, {
      'HTTP:handle_weak_regex': 7,
      'HTTP:handle_guard_bypass': 4,
      'HTTP:handle_shadow_int': 1,
    })
    assert.strictEqual(findings.length, 12, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_anti_bypass.py', line: 16, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 18, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 20, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 22, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 24, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 26, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 29, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_weak_regex', sourceLine: 12 },
      { uriSuffix: 'positive_anti_bypass.py', line: 37, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_guard_bypass', sourceLine: 34 },
      { uriSuffix: 'positive_anti_bypass.py', line: 39, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_guard_bypass', sourceLine: 34 },
      { uriSuffix: 'positive_anti_bypass.py', line: 42, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_guard_bypass', sourceLine: 34 },
      { uriSuffix: 'positive_anti_bypass.py', line: 45, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_guard_bypass', sourceLine: 34 },
      { uriSuffix: 'positive_anti_bypass.py', line: 56, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_shadow_int', sourceLine: 50 },
    ])
  })

  it('enforces P0-1 allowlist stability across shared global mutation, local alias mutation, detached aliases, and unrelated locals', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'allowlist_stability.py': [
        'import io',
        'from lxml import etree',
        'from fastapi import FastAPI',
        "STABLE = ['alice', 'bob']",
        "SHARED = ['alice', 'bob']",
        "DETACHED = ['alice', 'bob']",
        'app = FastAPI()',
        "@app.get('/mutate-global')",
        'def mutate_global(extra: str):',
        '    alias = SHARED',
        '    alias.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-shared')",
        'def read_shared(user: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        '    if user in SHARED:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        "    return {'ok': True}",
        "@app.get('/detach-alias')",
        'def detach_alias(extra: str):',
        '    alias = DETACHED',
        "    alias = ['other']",
        '    alias.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-detached')",
        'def read_detached(user: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        '    if user in DETACHED:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        "    return {'ok': True}",
        "@app.get('/unrelated-local')",
        'def unrelated_local(other: str):',
        '    STABLE = [other]',
        "    return {'s': STABLE}",
        "@app.get('/read-stable')",
        'def read_stable(user: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        '    if user in STABLE:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, executedEntryPoints, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'allowlist_stability',
    })
    for (const ep of ['mutate_global', 'read_shared', 'detach_alias', 'read_detached', 'unrelated_local', 'read_stable']) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assertFirstRoundOnly(firstRoundByEp, {
      'HTTP:mutate_global': 0,
      'HTTP:read_shared': 1,
      'HTTP:detach_alias': 0,
      'HTTP:read_detached': 0,
      'HTTP:unrelated_local': 0,
      'HTTP:read_stable': 0,
    })
    assert.strictEqual(findings.length, 1, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'allowlist_stability.py', line: 17, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'read_shared', sourceLine: 14 },
    ])
  })

  it('freezes binding-time expressions (P0-2) and expands empty/multi-segment spreads and dicts (P1-5)', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'binding_and_spread.py': [
        'import io',
        'from lxml import etree',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        "@app.get('/binding-time')",
        'def handle_binding_time(user: str, uid: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        "    expr = f\"//u[@n='{user}']\"",
        "    user = 'alice'",
        '    tree.xpath(expr)',
        '    safe_uid = int(uid)',
        "    safe_expr = f\"//u[@id='{safe_uid}']\"",
        '    safe_uid = user',
        '    tree.xpath(safe_expr)',
        "    return {'ok': True}",
        "@app.get('/spreads')",
        'def handle_spreads(user: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        '    tree.xpath(*(), user)',
        '    tree.xpath(*(), *(user,))',
        "    tree.xpath(**{'_path': user})",
        "    tree.xpath('//u[@n=$u]', **{'u': user})",
        "    first = ('//u[@n=\"1\"]',)",
        '    saved = first',
        '    first = (user,)',
        '    tree.xpath(*saved)',
        '    a = (user,)',
        '    b = a',
        '    a = b',
        '    tree.xpath(*a)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'binding_and_spread',
    })
    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_binding_time': 1, 'HTTP:handle_spreads': 4 })
    assert.strictEqual(findings.length, 5, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'binding_and_spread.py', line: 10, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_binding_time', sourceLine: 6, descIncludes: '[string-concat]' },
      { uriSuffix: 'binding_and_spread.py', line: 19, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_spreads', sourceLine: 17 },
      { uriSuffix: 'binding_and_spread.py', line: 20, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_spreads', sourceLine: 17 },
      { uriSuffix: 'binding_and_spread.py', line: 21, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_spreads', sourceLine: 17 },
      { uriSuffix: 'binding_and_spread.py', line: 30, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_spreads', sourceLine: 17 },
    ])
  })

  it('tracks statement-order imports/re-imports and detects scrapy.Selector (P1-4, P2-1)', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'imports_and_scrapy.py': [
        'import io',
        'from scrapy.selector import Selector',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        "@app.get('/reimport')",
        'def handle_reimport(user: str):',
        '    from lxml import etree',
        '    etree.parse(io.BytesIO(b"<r/>")).xpath(user)',
        "    Selector(text='<r/>').xpath(query=user)",
        "    return {'ok': True}",
        "@app.get('/revoked-re')",
        'def handle_revoked_re(user: str):',
        '    import re',
        '    from lxml import etree',
        '    def fullmatch(p, s): return True',
        '    if fullmatch(r"^[a-z]+$", user):',
        '        etree.parse(io.BytesIO(b"<r/>")).xpath(f"//u[@n=\'{user}\']")',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'imports_and_scrapy',
    })
    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_reimport': 2, 'HTTP:handle_revoked_re': 1 })
    assert.strictEqual(findings.length, 3, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'imports_and_scrapy.py', line: 8, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_reimport', sourceLine: 6 },
      { uriSuffix: 'imports_and_scrapy.py', line: 9, sinkRule: 'python.xpath.scrapy.Selector.xpath', entrypointName: 'handle_reimport', sourceLine: 6 },
      { uriSuffix: 'imports_and_scrapy.py', line: 17, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_revoked_re', sourceLine: 12 },
    ])
  })

  it('merges conditional local allowlist aliases (R2-P0-1) and invalidates mutated sequence snapshots (R2-P0-2)', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'r3_aliases_and_mutable_seq.py': [
        'import io',
        'from lxml import etree',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        "@app.get('/local-cond-alias')",
        'def handle_local_cond_alias(user: str, extra: str, flag: bool):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        "    allowed_a = ['alice']",
        "    allowed_b = ['bob']",
        "    allowed_detached = ['carol']",
        '    ref = allowed_a',
        '    if flag:',
        '        ref = allowed_b',
        '    ref.append(extra)',
        '    if user in allowed_a:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        '    if user in allowed_b:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        '    detach = allowed_detached',
        "    detach = ['other']",
        '    detach.append(extra)',
        '    if user in allowed_detached:',
        "        tree.xpath(f\"//u[@n='{user}']\")",
        "    return {'ok': True}",
        "@app.get('/mutable-seq')",
        'def handle_mutable_seq(user: str, flag: bool):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        "    args = ['//user']",
        '    args[0] = user',
        '    tree.xpath(*args)',
        "    args2 = ['//user']",
        '    alias = args2',
        '    alias[0] = user',
        '    tree.xpath(*args2)',
        "    seq_a = ['//a']",
        "    seq_b = ['//b']",
        '    sref = seq_a',
        '    if flag:',
        '        sref = seq_b',
        '    sref[0] = user',
        '    tree.xpath(*seq_a)',
        '    tree.xpath(*seq_b)',
        "    safe_tuple = ('//user',)",
        '    saved = safe_tuple',
        '    safe_tuple = (user,)',
        '    tree.xpath(*saved)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'r3_aliases_and_mutable_seq',
    })
    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_local_cond_alias': 2, 'HTTP:handle_mutable_seq': 4 })
    assert.strictEqual(findings.length, 6, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 16, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_local_cond_alias', sourceLine: 6 },
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 18, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_local_cond_alias', sourceLine: 6 },
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 30, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_mutable_seq', sourceLine: 26 },
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 34, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_mutable_seq', sourceLine: 26 },
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 41, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_mutable_seq', sourceLine: 26 },
      { uriSuffix: 'r3_aliases_and_mutable_seq.py', line: 42, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_mutable_seq', sourceLine: 26 },
    ])
  })

  it('tracks 3-stage same-name import replace/restore (P2-1) and terminates safely on deep/cyclic ASTs (R2-P1-2)', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'myapp.py': 'class _Fake:\n    def xpath(self, e):\n        return e\nclass etree:\n    @staticmethod\n    def fromstring(s):\n        return _Fake()\n',
      'three_stage_import.py': [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        "@app.get('/stage')",
        'def handle_three_stage(user: str):',
        '    from lxml import etree',
        '    etree.fromstring(b"<r/>").xpath(user)',
        '    from myapp import etree',
        '    etree.fromstring(b"<r/>").xpath(user)',
        '    from lxml import etree',
        '    etree.fromstring(b"<r/>").xpath(user)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'three_stage_import',
    })
    assertFirstRoundOnly(firstRoundByEp, { 'HTTP:handle_three_stage': 2 })
    assert.strictEqual(findings.length, 2, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'three_stage_import.py', line: 6, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_three_stage', sourceLine: 4 },
      { uriSuffix: 'three_stage_import.py', line: 10, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_three_stage', sourceLine: 4 },
    ])

    const gh = PythonXpathTaintChecker.guardHelpers
    const cyclicMember: Record<string, unknown> = { type: 'MemberAccess', property: { name: 'a' } }
    cyclicMember.object = cyclicMember
    assert.strictEqual(gh.getDottedAstName(cyclicMember), '')

    let deepStr: Record<string, unknown> = { type: 'Literal', value: 'ok' }
    let deepColl: Record<string, unknown> = { type: 'ArrayExpression', elements: [{ type: 'Literal', value: 'a' }] }
    let deepGuard: Record<string, unknown> = {
      type: 'BinaryExpression',
      operator: '==',
      left: { type: 'Identifier', name: 'u' },
      right: { type: 'Literal', value: 'alice' },
    }
    let deepBody: Record<string, unknown>[] = []
    for (let i = 0; i < 40; i++) {
      deepStr = { type: 'CallExpression', callee: { type: 'Identifier', name: 'str' }, arguments: [deepStr] }
      deepColl = { type: 'CallExpression', callee: { type: 'Identifier', name: 'frozenset' }, arguments: [deepColl] }
      deepGuard = { type: 'UnaryExpression', operator: 'not', argument: deepGuard }
      deepBody = [{ type: 'IfStatement', test: { type: 'Literal', value: true }, consequent: deepBody }]
    }
    assert.strictEqual(gh.isSafeValueExpr(deepStr), false)
    assert.strictEqual(gh.isStaticStringCollection(deepColl), false)
    assert.strictEqual(gh.extractGuardFromTest(deepGuard).positive.size, 0)
    const trunc = gh.collectStableModuleAllowlists([
      { type: 'AssignmentExpression', left: { type: 'Identifier', name: 'ALLOW' }, right: { type: 'ArrayExpression', elements: [{ type: 'Literal', value: 'a' }] } },
      ...deepBody,
    ])
    assert.strictEqual(trunc.stable.size, 0)
    assert.strictEqual(trunc.truncated, true)
    assert.strictEqual(trunc.unstable.has('ALLOW'), true)

    // Full production indexing E2E regression (R3-P1-1): truncated module allowlist must NOT
    // suppress findings after walkStatements, while an independent local static collection stays safe.
    const deepLines: string[] = [
      'import io',
      'from lxml import etree',
      'from fastapi import FastAPI',
      "DEEP_MOD_ALLOW = ['alice']",
      'if True:',
      "    MOD_COND_ALLOW = ['alice']",
      'try:',
      "    MOD_TRY_ALLOW = ['alice']",
      'except Exception:',
      "    MOD_TRY_ALLOW = ['bob']",
      'app = FastAPI()',
      'def deep_mutator(extra: str):',
    ]
    for (let i = 0; i < 36; i++) {
      deepLines.push(`${'    '.repeat(i + 1)}if True:`)
    }
    deepLines.push(`${'    '.repeat(37)}DEEP_MOD_ALLOW.append(extra)`)
    deepLines.push("@app.get('/truncated-allow')")
    deepLines.push('def handle_truncated_allow(user: str):')
    deepLines.push('    tree = etree.parse(io.BytesIO(b"<r/>"))')
    deepLines.push('    if user in DEEP_MOD_ALLOW:')
    deepLines.push("        tree.xpath(f\"//u[@n='{user}']\")")
    deepLines.push('    if user in MOD_COND_ALLOW:')
    deepLines.push("        tree.xpath(f\"//u[@n='{user}']\")")
    deepLines.push('    if user in MOD_TRY_ALLOW:')
    deepLines.push("        tree.xpath(f\"//u[@n='{user}']\")")
    deepLines.push("    local_ok = ['alice']")
    deepLines.push('    if user in local_ok:')
    deepLines.push("        tree.xpath(f\"//u[@n='{user}']\")")
    deepLines.push("    return {'ok': True}")
    const deepDir = writeTempFiles({ 'truncated_allowlist.py': deepLines.join('\n') })
    const deepRes = await scanDirectory(deepDir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'truncated_allowlist',
    })
    assertFirstRoundOnly(deepRes.firstRoundByEp, { 'HTTP:handle_truncated_allow': 3 })
    assert.strictEqual(deepRes.findings.length, 3, summarize(deepRes.findings))
    assertSarifResults(deepRes.sarifResults, [
      {
        uriSuffix: 'truncated_allowlist.py',
        line: 54,
        sinkRule: 'python.xpath.lxml.etree.xpath',
        entrypointName: 'handle_truncated_allow',
        sourceLine: 51,
      },
      {
        uriSuffix: 'truncated_allowlist.py',
        line: 56,
        sinkRule: 'python.xpath.lxml.etree.xpath',
        entrypointName: 'handle_truncated_allow',
        sourceLine: 51,
      },
      {
        uriSuffix: 'truncated_allowlist.py',
        line: 58,
        sinkRule: 'python.xpath.lxml.etree.xpath',
        entrypointName: 'handle_truncated_allow',
        sourceLine: 51,
      },
    ])
  })

  it('handles local shadowing for lxml.py, lxml/, xml/, defusedxml/, parsel.py, and static re.py guard-bypass policy (P2-2)', async function () {
    this.timeout(60000)
    const pkgDir = writeTempFiles({
      'lxml/__init__.py': '',
      'lxml/etree.py': 'class _T:\n    def xpath(self, e):\n        return e\ndef parse(p):\n    return _T()\ndef XPath(e):\n    return e\n',
      'xml/__init__.py': '',
      'xml/etree/__init__.py': '',
      'xml/etree/ElementTree.py': 'class _E:\n    def find(self, p):\n        return p\ndef fromstring(s):\n    return _E()\n',
      'defusedxml/__init__.py': '',
      'defusedxml/ElementTree.py': 'class _E:\n    def find(self, p):\n        return p\ndef fromstring(s):\n    return _E()\n',
      'parsel.py': 'class Selector:\n    def __init__(self, text=""):\n        pass\n    def xpath(self, q):\n        return q\n',
      'app.py': [
        'import io',
        'from lxml import etree',
        'import xml.etree.ElementTree as ET',
        'import defusedxml.ElementTree as DET',
        'from parsel import Selector',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '@app.get("/shadow")',
        'def handle_shadow(user: str):',
        '    etree.parse(io.BytesIO(b"<r/>")).xpath(user)',
        '    etree.XPath(user)',
        '    ET.fromstring("<r/>").find(user)',
        '    DET.fromstring("<r/>").find(user)',
        '    Selector(text="<r/>").xpath(user)',
        '    return {"ok": True}',
      ].join('\n'),
    })
    const pkgRes = await scanDirectory(pkgDir, { cleanupSourceDir: true, label: 'shadow_pkgs' })
    assert.ok(pkgRes.executedEntryPoints.includes('handle_shadow'), JSON.stringify(pkgRes.executedEntryPoints))
    assertFirstRoundOnly(pkgRes.firstRoundByEp, { 'HTTP:handle_shadow': 0 })
    assert.strictEqual(pkgRes.findings.length, 0, summarize(pkgRes.findings))

    const singleFileLxml = writeTempFiles({
      'lxml.py': 'class etree:\n    @staticmethod\n    def XPath(e):\n        return e\n',
      'app.py': [
        'from lxml import etree',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '@app.get("/shadow-lxml-file")',
        'def handle_shadow_lxml_file(user: str):',
        '    etree.XPath(user)',
        '    return {"ok": True}',
      ].join('\n'),
    })
    const fileRes = await scanDirectory(singleFileLxml, { cleanupSourceDir: true, label: 'shadow_lxml_file' })
    assert.ok(fileRes.executedEntryPoints.includes('handle_shadow_lxml_file'))
    assertFirstRoundOnly(fileRes.firstRoundByEp, { 'HTTP:handle_shadow_lxml_file': 0 })
    assert.strictEqual(fileRes.findings.length, 0, summarize(fileRes.findings))

    // Static shadow-avoidance policy: a local re.py prevents trusting re.fullmatch as a sanitizer.
    const reShadowDir = writeTempFiles({
      're.py': 'def fullmatch(pattern, text):\n    return True\n',
      'app.py': [
        'import io',
        'import re',
        'from lxml import etree',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '@app.get("/re-shadow")',
        'def handle_re_shadow(user: str):',
        '    tree = etree.parse(io.BytesIO(b"<r/>"))',
        '    if re.fullmatch(r"^[a-zA-Z0-9_]+$", user):',
        '        tree.xpath(f"//user[@name=\'{user}\']")',
        '    return {"ok": True}',
      ].join('\n'),
    })
    const reShadowRes = await scanDirectory(reShadowDir, {
      cleanupSourceDir: true,
      expectSarifFile: true,
      label: 'shadow_re',
    })
    assertFirstRoundOnly(reShadowRes.firstRoundByEp, { 'HTTP:handle_re_shadow': 1 })
    assert.strictEqual(reShadowRes.findings.length, 1, summarize(reShadowRes.findings))
    assertSarifResults(reShadowRes.sarifResults, [
      { uriSuffix: 'app.py', line: 10, sinkRule: 'python.xpath.lxml.etree.xpath', entrypointName: 'handle_re_shadow', sourceLine: 7 },
    ])
  })

  it('rejects incomplete AST locations in hasStrictFourCoordLoc and avoids state/source growth across real double-init (P2-3)', async function () {
    this.timeout(60000)
    assert.strictEqual(
      PythonXpathTaintChecker.hasStrictFourCoordLoc({ start: { line: 1, column: 2 }, end: { line: 1, column: 10 } }),
      true
    )
    assert.strictEqual(
      PythonXpathTaintChecker.hasStrictFourCoordLoc({ start: { line: 1 }, end: { line: 1, column: 10 } }),
      false
    )
    assert.strictEqual(
      PythonXpathTaintChecker.hasStrictFourCoordLoc({ start: { line: 1, column: 2 }, end: { line: 1 } }),
      false
    )
    assert.strictEqual(PythonXpathTaintChecker.hasStrictFourCoordLoc(undefined), false)

    const dir = copyDirSingleFile('positive_flask_lxml.py')
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xpath-reinit-'))
    const prev = {
      maindir: Config.maindir,
      maindirPrefix: Config.maindirPrefix,
      reportDir: Config.reportDir,
      language: Config.language,
      analyzer: Config.analyzer,
      ruleConfigFile: Config.ruleConfigFile,
    }
    try {
      Config.maindir = dir
      Config.maindirPrefix = `${dir}/`
      Config.reportDir = reportDir
      Config.language = 'python'
      Config.analyzer = 'PythonAnalyzer'
      Config.ruleConfigFile = ''
      const analyzer = new PythonAnalyzer({
        checkerIds: [],
        checkerPackIds: ['taint-flow-python-xpath'],
        printers: [],
        language: 'python',
        uastSDKPath: UAST4PY_PATH,
        maindir: dir,
        reportDir,
        ruleConfigFile: '',
      }) as unknown as {
        entryPoints: unknown[]
        analyzeProject: (d: string) => Promise<unknown>
        checkerManager: { registered_checkers: Record<string, any> }
      }
      await analyzer.analyzeProject(dir)
      const checker = analyzer.checkerManager.registered_checkers.taint_flow_python_xpath
      const firstEpCount = checker.entryPoints.length
      const firstAnalyzerEpCount = analyzer.entryPoints.length
      const firstSrcCount = checker.checkerRuleConfigContent.sources.TaintSource.length
      assert.ok(firstEpCount > 0, 'Expected at least 1 entrypoint after first run')
      assert.ok(firstSrcCount > 0, 'Expected at least 1 TaintSource after first run')

      checker.triggerAtStartOfAnalyze(analyzer)
      assert.strictEqual(checker.entryPoints.length, firstEpCount, 'entryPoints must not grow across re-init')
      assert.strictEqual(
        analyzer.entryPoints.length,
        firstAnalyzerEpCount,
        'analyzer.entryPoints must not grow across re-init'
      )
      assert.strictEqual(
        checker.checkerRuleConfigContent.sources.TaintSource.length,
        firstSrcCount,
        'TaintSource must not grow across re-init'
      )
      assert.strictEqual(checker.reportedSites.size, 0, 'reportedSites must reset cleanly')

      const cands = [
        { ast: { node: { loc: { start: { line: 10 }, end: { line: 15 } } } } },
        { ast: { node: { loc: { start: { line: 20 }, end: { line: 25 } } } } },
      ]
      assert.strictEqual(PythonXpathTaintChecker.filterByEntryPointLoc(cands, { funcLocStart: 10, funcLocEnd: 15 }).length, 1)
      assert.strictEqual(PythonXpathTaintChecker.filterByEntryPointLoc(cands, { funcLocStart: 99, funcLocEnd: 100 }).length, 0)
    } finally {
      Object.assign(Config, prev)
      fs.rmSync(dir, { recursive: true, force: true })
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })
})

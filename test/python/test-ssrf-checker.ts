import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const PythonSsrfChecker = require('../../src/checker/taint/python/python-ssrf-checker')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/ssrf')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface SsrfFindingLike {
  type?: string
  ruleId?: string
  sinkRule?: string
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
  findings: SsrfFindingLike[]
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
      getFindings: () => Record<string, SsrfFindingLike[]>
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
  entrypointName?: string
  descIncludes?: string
  sourceLine?: number
  intermediateLine?: number
}

function summarize(findings: SsrfFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      ruleId: f.ruleId,
      line: f.line,
      ep: f.entrypoint?.functionName,
      desc: f.desc,
    }))
  )
}

function countByEntryPoint(findings: SsrfFindingLike[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const f of findings) {
    const key = f.entrypoint?.functionName ?? '<module>'
    counts[key] = (counts[key] ?? 0) + 1
  }
  return counts
}

function getFlowLines(result: SarifResultLike): number[] {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => loc.location?.physicalLocation?.region?.startLine ?? -1)
}

function assertSarifResults(sarifResults: SarifResultLike[], expected: ExpectedSarifSpec[]): void {
  assert.strictEqual(
    sarifResults.length,
    expected.length,
    `SARIF count mismatch: got ${sarifResults.length}, expected ${expected.length}`
  )
  const sortedActual = [...sarifResults].sort((a, b) => {
    const lineA = a.locations?.[0]?.physicalLocation?.region?.startLine ?? -1
    const lineB = b.locations?.[0]?.physicalLocation?.region?.startLine ?? -1
    if (lineA !== lineB) return lineA - lineB
    return String(a.sinkInfo?.sinkRule ?? '').localeCompare(String(b.sinkInfo?.sinkRule ?? ''))
  })
  const sortedExpected = [...expected].sort((a, b) => {
    if (a.line !== b.line) return a.line - b.line
    return a.sinkRule.localeCompare(b.sinkRule)
  })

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
    assert.deepStrictEqual(actual.sinkInfo?.sinkAttribute, ['CWE-918'])
    if (spec.entrypointName !== undefined) {
      assert.strictEqual(
        actual.entrypoint?.functionName,
        spec.entrypointName,
        `Entrypoint mismatch for line ${spec.line}`
      )
    }
    if (spec.descIncludes !== undefined) {
      assert.ok(
        actual.message?.text?.includes(spec.descIncludes),
        `Expected message at line ${spec.line} to include ${spec.descIncludes}, got: ${actual.message?.text}`
      )
    }
    const flowLines = getFlowLines(actual)
    assert.ok(flowLines.length >= 2, `Expected >=2 codeFlow locations for line ${spec.line}, got ${flowLines.length}`)
    assert.strictEqual(
      flowLines[flowLines.length - 1],
      spec.line,
      `Expected codeFlow to end at sink line ${spec.line}, got ${JSON.stringify(flowLines)}`
    )
    if (spec.sourceLine !== undefined) {
      assert.strictEqual(
        flowLines[0],
        spec.sourceLine,
        `Expected codeFlow to start at source line ${spec.sourceLine}, got ${JSON.stringify(flowLines)}`
      )
    }
    if (spec.intermediateLine !== undefined) {
      assert.ok(
        flowLines.includes(spec.intermediateLine),
        `Expected codeFlow to include helper line ${spec.intermediateLine}, got ${JSON.stringify(flowLines)}`
      )
    }
  }
}

function copyDirSingleFile(fixtureName: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-ssrf-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-ssrf-tmp-'))
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  return tmpDir
}

async function scanDirectory(
  sourceDir: string,
  options: {
    packId?: string
    cleanupSourceDir?: boolean
    expectSarifFile?: boolean
  } = {}
): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-ssrf-report-'))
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
      checkerPackIds: options.packId ? [options.packId] : [],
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
    const findingsMap = resultManager.getFindings()
    const findings = findingsMap[TaintOutputStrategy.outputStrategyId] ?? []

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
    if (options.cleanupSourceDir) {
      fs.rmSync(sourceDir, { recursive: true, force: true })
    }
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

describe('Python SSRF checker (CWE-918)', () => {
  it('registers python_ssrf_checker in a standalone pack without altering default packs', () => {
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>

    const entry = checkerConfig.find((item) => item.checkerId === 'python_ssrf_checker')
    assert.ok(entry, 'checker-config.json must register python_ssrf_checker')
    assert.strictEqual(entry?.checkerPath, 'checker/taint/python/python-ssrf-checker.ts')

    const standalonePack = packConfig.find((item) => item.checkerPackId === 'taint-flow-python-ssrf')
    assert.ok(standalonePack, 'checker-pack-config.json must define taint-flow-python-ssrf')
    assert.deepStrictEqual(standalonePack?.checkerIds, ['python_ssrf_checker', 'callgraph', 'sanitizer'])

    for (const defaultPack of ['taint-flow-python-default', 'taint-flow-python-inner']) {
      const pack = packConfig.find((item) => item.checkerPackId === defaultPack)
      assert.ok(pack, `${defaultPack} must remain present`)
      assert.strictEqual(
        pack?.checkerIds.includes('python_ssrf_checker'),
        false,
        `${defaultPack} must NOT include python_ssrf_checker`
      )
    }
  })

  it('detects Flask requests SSRF on first HTTP round in single-route fixture', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_flask_requests.py')
    const { findings, registeredIds, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.ok(registeredIds.includes('python_ssrf_checker'))
    assert.strictEqual(firstRoundByEp['HTTP:handle_requests'], 6, JSON.stringify(firstRoundByEp))
    assert.strictEqual(findings.length, 6, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_flask_requests.py', line: 11, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_requests', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_requests.py', line: 12, sinkRule: 'python.ssrf.requests.post', entrypointName: 'handle_requests', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_requests.py', line: 13, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_requests', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_requests.py', line: 14, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_requests', descIncludes: 'allow_redirects=False', sourceLine: 10 },
      { uriSuffix: 'positive_flask_requests.py', line: 16, sinkRule: 'python.ssrf.requests.Session.get', entrypointName: 'handle_requests', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_requests.py', line: 18, sinkRule: 'python.ssrf.requests.Session.put', entrypointName: 'handle_requests', descIncludes: '[direct-url]', sourceLine: 10 },
    ])
  })

  it('detects Flask urllib.request SSRF on first HTTP round in single-route fixture', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_flask_urllib.py')
    const { findings, sarifResults, firstRoundByEp } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(firstRoundByEp['HTTP:handle_urllib'], 4, JSON.stringify(firstRoundByEp))
    assert.strictEqual(findings.length, 4, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_flask_urllib.py', line: 11, sinkRule: 'python.ssrf.urllib.request.urlopen', entrypointName: 'handle_urllib', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_urllib.py', line: 12, sinkRule: 'python.ssrf.urllib.request.urlretrieve', entrypointName: 'handle_urllib', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_urllib.py', line: 14, sinkRule: 'python.ssrf.urllib.request.urlopen', entrypointName: 'handle_urllib', descIncludes: '[direct-url]', sourceLine: 10 },
      { uriSuffix: 'positive_flask_urllib.py', line: 16, sinkRule: 'python.ssrf.urllib.request.urlopen', entrypointName: 'handle_urllib', descIncludes: '[direct-url]', sourceLine: 10 },
    ])
  })

  it('detects FastAPI SSRF across httpx (top-level, Client, AsyncClient) and aiohttp.ClientSession including helper flow', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_fastapi.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(findings.length, 6, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_httpx: 3,
      handle_async_clients: 3,
    })

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_fastapi.py', line: 10, sinkRule: 'python.ssrf.httpx.AsyncClient.get', entrypointName: 'handle_async_clients', descIncludes: '[direct-url]', sourceLine: 23, intermediateLine: 24 },
      { uriSuffix: 'positive_fastapi.py', line: 15, sinkRule: 'python.ssrf.httpx.get', entrypointName: 'handle_httpx', descIncludes: '[direct-url]', sourceLine: 14 },
      { uriSuffix: 'positive_fastapi.py', line: 16, sinkRule: 'python.ssrf.httpx.request', entrypointName: 'handle_httpx', descIncludes: '[direct-url]', sourceLine: 14 },
      { uriSuffix: 'positive_fastapi.py', line: 18, sinkRule: 'python.ssrf.httpx.Client.delete', entrypointName: 'handle_httpx', descIncludes: '[direct-url]', sourceLine: 14 },
      { uriSuffix: 'positive_fastapi.py', line: 26, sinkRule: 'python.ssrf.aiohttp.ClientSession.get', entrypointName: 'handle_async_clients', descIncludes: '[direct-url]', sourceLine: 23 },
      { uriSuffix: 'positive_fastapi.py', line: 28, sinkRule: 'python.ssrf.aiohttp.ClientSession.request', entrypointName: 'handle_async_clients', descIncludes: '[direct-url]', sourceLine: 23 },
    ])
  })

  it('detects Django request.GET and request.POST SSRF across requests, urllib.request, and httpx', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_django.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(findings.length, 3, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      fetch_profile_view: 1,
      webhook_view: 2,
    })

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_django.py', line: 8, sinkRule: 'python.ssrf.requests.get', entrypointName: 'fetch_profile_view', descIncludes: '[direct-url]', sourceLine: 7 },
      { uriSuffix: 'positive_django.py', line: 14, sinkRule: 'python.ssrf.urllib.request.urlopen', entrypointName: 'webhook_view', descIncludes: '[direct-url]', sourceLine: 13 },
      { uriSuffix: 'positive_django.py', line: 15, sinkRule: 'python.ssrf.httpx.post', entrypointName: 'webhook_view', descIncludes: '[direct-url]', sourceLine: 13 },
    ])
  })

  it('distinguishes [url-construction] from [partial-url-path] and notes default quote(safe="/")', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_url_construction.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(findings.length, 7, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_url_construction.py', line: 10, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[url-construction]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 11, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[url-construction]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 12, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[partial-url-path]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 13, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[partial-url-path]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 14, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[partial-url-path]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 15, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: '[partial-url-path]', sourceLine: 9 },
      { uriSuffix: 'positive_url_construction.py', line: 16, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_construct', descIncludes: 'defaults to safe="/"', sourceLine: 9 },
    ])
  })

  it('reports zero findings for fixed URLs (including Request and static spreads), trusted allowlist, hostname-derived IP guards, and sanitized paths', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_safe.py')
    const { findings, executedEntryPoints, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
    })

    for (const ep of ['handle_fixed_url', 'handle_allowlist', 'handle_ip_guard', 'handle_ip_try_guard', 'handle_sanitized_path']) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assert.strictEqual(findings.length, 0, summarize(findings))
    assert.strictEqual(sarifResults.length, 0)
  })

  it('flags anti-bypass patterns including dynamic/shadowed allowlists, partial IP checks, loop/except reassign, quote_plus safe arg, and quote shadowing', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_anti_bypass.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(findings.length, 17, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_anti_bypass.py', line: 24, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_after_sink', descIncludes: '[direct-url]', sourceLine: 23 },
      { uriSuffix: 'positive_anti_bypass.py', line: 33, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_wrong_var', descIncludes: '[direct-url]', sourceLine: 31 },
      { uriSuffix: 'positive_anti_bypass.py', line: 42, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_reassigned', descIncludes: '[direct-url]', sourceLine: 38 },
      { uriSuffix: 'positive_anti_bypass.py', line: 50, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_no_exit', descIncludes: '[direct-url]', sourceLine: 47 },
      { uriSuffix: 'positive_anti_bypass.py', line: 58, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_blocklist', descIncludes: '[direct-url]', sourceLine: 55 },
      { uriSuffix: 'positive_anti_bypass.py', line: 70, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_swallowed_except', descIncludes: '[direct-url]', sourceLine: 63 },
      { uriSuffix: 'positive_anti_bypass.py', line: 77, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_startswith', descIncludes: '[direct-url]', sourceLine: 75 },
      { uriSuffix: 'positive_anti_bypass.py', line: 84, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_dynamic_allowlist', descIncludes: '[direct-url]', sourceLine: 82 },
      { uriSuffix: 'positive_anti_bypass.py', line: 91, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_shadowed_allowlist', descIncludes: '[direct-url]', sourceLine: 89 },
      { uriSuffix: 'positive_anti_bypass.py', line: 101, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_single_ip_flag', descIncludes: '[direct-url]', sourceLine: 96 },
      { uriSuffix: 'positive_anti_bypass.py', line: 111, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_loop_reassign', descIncludes: '[direct-url]', sourceLine: 106 },
      { uriSuffix: 'positive_anti_bypass.py', line: 123, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_except_reassign', descIncludes: '[direct-url]', sourceLine: 116 },
      { uriSuffix: 'positive_anti_bypass.py', line: 129, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_quote_plus_safe_arg', descIncludes: 'quote_plus()', sourceLine: 128 },
      { uriSuffix: 'positive_anti_bypass.py', line: 135, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_param_shadow_quote', descIncludes: '[direct-url]', sourceLine: 134 },
      { uriSuffix: 'positive_anti_bypass.py', line: 143, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_local_def_quote', descIncludes: '[partial-url-path]', sourceLine: 140 },
      { uriSuffix: 'positive_anti_bypass.py', line: 151, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_mutated_allowlist', descIncludes: '[direct-url]', sourceLine: 148 },
      { uriSuffix: 'positive_anti_bypass.py', line: 158, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_post_def_rebind', descIncludes: '[direct-url]', sourceLine: 156 },
    ])
  })

  it('rejects unparsed ipaddress.ip_address(url) as an invalid hostname guard in static AST analysis', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'raw_ip_guard.py': [
        'import ipaddress',
        'import requests',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        "@app.get('/raw-ip')",
        'def handle_raw_ip(url: str):',
        '    if not ipaddress.ip_address(url).is_global:',
        "        return {'error': 'not-global'}",
        '    requests.get(url)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })
    assert.strictEqual(findings.length, 1, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'raw_ip_guard.py', line: 9, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_raw_ip', descIncludes: '[direct-url]', sourceLine: 6 },
    ])
  })

  it('reports module-level reassigned allowlist/quote and tainted multi-segment static *args/**kwargs spreads', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'module_and_spread.py': [
        'import os',
        'from urllib.parse import quote, urlparse',
        'import requests',
        'from fastapi import FastAPI',
        "dynamic_source = os.environ.get('EXTRA_HOST', 'evil.example')",
        "ALLOWED_HOSTS = {'api.example.com'}",
        'ALLOWED_HOSTS = [dynamic_source]',
        'quote = lambda val, safe="": val',
        'app = FastAPI()',
        "@app.get('/reassigned-mod')",
        'def handle_mod_reassigned(url: str, item_id: str):',
        '    if urlparse(url).hostname in ALLOWED_HOSTS:',
        '        requests.get(url)',
        "    requests.get(f'https://api.example.com/items/{quote(item_id, safe=\"\")}')",
        "    return {'ok': True}",
        "@app.get('/spread-pos')",
        'def handle_spread_pos(url: str, method: str):',
        '    requests.request(*(method, url))',
        "    requests.request(*('GET',), url)",
        "    requests.request(*('GET',), *(url,))",
        "    requests.get(**{'url': url})",
        "    requests.request(*(method, 'https://api.example.com/ok'))",
        "    requests.request(*('GET',), 'https://api.example.com/ok')",
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    assert.strictEqual(findings.length, 6, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'module_and_spread.py', line: 13, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_mod_reassigned', descIncludes: '[direct-url]', sourceLine: 11 },
      { uriSuffix: 'module_and_spread.py', line: 14, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_mod_reassigned', descIncludes: '[partial-url-path]', sourceLine: 11 },
      { uriSuffix: 'module_and_spread.py', line: 18, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_pos', descIncludes: '[direct-url]', sourceLine: 17 },
      { uriSuffix: 'module_and_spread.py', line: 19, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_pos', descIncludes: '[direct-url]', sourceLine: 17 },
      { uriSuffix: 'module_and_spread.py', line: 20, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_pos', descIncludes: '[direct-url]', sourceLine: 17 },
      { uriSuffix: 'module_and_spread.py', line: 21, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_spread_pos', descIncludes: '[direct-url]', sourceLine: 17 },
    ])
  })

  it('reports zero findings when local modules or functions shadow requests, httpx, aiohttp, or urllib.request', async function () {
    this.timeout(60000)
    const reqShadow = await scanDirectory(path.join(FIXTURES_DIR, 'negative_local_shadow'), {
      packId: 'taint-flow-python-ssrf',
    })
    assert.ok(reqShadow.executedEntryPoints.includes('handle_shadow'))
    assert.strictEqual(reqShadow.findings.length, 0, summarize(reqShadow.findings))

    const multiShadowDir = writeTempFiles({
      'httpx.py': 'def get(url):\n    return url\n',
      'aiohttp/__init__.py': [
        'class ClientSession:',
        '    async def __aenter__(self):',
        '        return self',
        '    async def __aexit__(self, exc_type, exc, tb):',
        '        return False',
        '    def get(self, url):',
        '        return url',
      ].join('\n'),
      'urllib/__init__.py': '',
      'urllib/request.py': 'def urlopen(url):\n    return url\n',
      'app.py': [
        'import httpx',
        'import aiohttp',
        'import urllib.request',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        'def get(url):',
        '    return url',
        '@app.get("/shadow-all")',
        'async def handle_shadow_all(url: str):',
        '    httpx.get(url)',
        '    urllib.request.urlopen(url)',
        '    get(url)',
        '    async with aiohttp.ClientSession() as s:',
        '        s.get(url)',
        '    return {"ok": True}',
      ].join('\n'),
    })
    const multiShadow = await scanDirectory(multiShadowDir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
    })
    assert.ok(multiShadow.executedEntryPoints.includes('handle_shadow_all'))
    assert.strictEqual(multiShadow.findings.length, 0, summarize(multiShadow.findings))
  })

  it('resets internal state when the same PythonSsrfChecker instance runs triggerAtStartOfAnalyze twice', () => {
    const mockResultManager = { newFinding: () => {}, getFindings: () => ({}) }
    const checker = new PythonSsrfChecker(mockResultManager) as {
      reportedSites: Set<string>
      fileImports: Map<string, unknown>
      entryPoints: unknown[]
      sourceScope: { value: unknown[] }
      callGuardSnapshots: WeakMap<object, unknown>
      localShadowedModules: Map<string, Set<string>>
      triggerAtStartOfAnalyze: (analyzer: unknown) => void
      prepareEntryPoints: () => void
    }
    checker.prepareEntryPoints = () => {}
    const sentinelCallNode = { type: 'CallExpression' }
    const seedDirtyState = () => {
      checker.reportedSites.add('stale-site')
      checker.fileImports.set('stale.py', {})
      checker.entryPoints.push({ functionName: 'stale_ep' })
      checker.sourceScope.value.push({ path: 'stale_source' })
      checker.callGuardSnapshots.set(sentinelCallNode, { safeUrlVars: new Set(['url']) })
      checker.localShadowedModules.set('requests', new Set(['/stale']))
    }
    const assertCleanState = () => {
      assert.strictEqual(checker.reportedSites.size, 0)
      assert.strictEqual(checker.fileImports.size, 0)
      assert.strictEqual(checker.entryPoints.length, 0)
      assert.strictEqual(checker.sourceScope.value.length, 0)
      assert.strictEqual(checker.callGuardSnapshots.has(sentinelCallNode), false)
      assert.strictEqual(checker.localShadowedModules.size, 0)
    }
    const fakeAnalyzer = {
      topScope: { context: { modules: {}, files: {} } },
      entryPoints: [],
      symbolTable: new Map(),
    }

    seedDirtyState()
    checker.triggerAtStartOfAnalyze(fakeAnalyzer)
    assertCleanState()

    seedDirtyState()
    checker.triggerAtStartOfAnalyze(fakeAnalyzer)
    assertCleanState()
  })

  it('links allowlist alias mutations, isolates unrelated local bindings, and unifies spread URL AST/symbolic slots', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'r4_alias_scope_spread.py': [
        'from urllib.parse import urlparse',
        'import requests',
        'from fastapi import FastAPI',
        "ALLOWED_HOSTS = {'api.example.com'}",
        "MOD_LIST = ['api.example.com']",
        'MOD_ALIAS = MOD_LIST',
        'app = FastAPI()',
        "@app.get('/alias-mod')",
        'def handle_alias_mod(url: str, extra: str):',
        '    MOD_ALIAS.append(extra)',
        '    if urlparse(url).hostname in MOD_LIST:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/alias-local')",
        'def handle_alias_local(url: str, extra: str):',
        "    local_list = ['api.example.com']",
        '    alias_ref = local_list',
        '    alias_ref.append(extra)',
        '    if urlparse(url).hostname in local_list:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/unrelated-local')",
        'def handle_unrelated_local(other: str):',
        '    ALLOWED_HOSTS = [other]',
        "    return {'hosts': ALLOWED_HOSTS}",
        "@app.get('/safe-global')",
        'def handle_safe_global(url: str):',
        '    if urlparse(url).hostname in ALLOWED_HOSTS:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/safe-local-allow')",
        'def handle_safe_local_allow(url: str):',
        "    local_hosts = {'api.example.com'}",
        '    if urlparse(url).hostname in local_hosts:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/spread-unified')",
        'def handle_spread_unified(url: str, item_id: str, method: str):',
        "    requests.request(*(method, 'https://api.example.com/fixed'))",
        "    requests.request(*('GET',), *(f'https://api.example.com/items/{item_id}',))",
        '    if urlparse(url).hostname not in ALLOWED_HOSTS:',
        "        return {'error': 'forbidden'}",
        "    requests.request(*('GET',), *(url,))",
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    for (const ep of [
      'handle_alias_mod',
      'handle_alias_local',
      'handle_unrelated_local',
      'handle_safe_global',
      'handle_safe_local_allow',
      'handle_spread_unified',
    ]) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assert.strictEqual(findings.length, 3, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'r4_alias_scope_spread.py', line: 12, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_alias_mod', descIncludes: '[direct-url]', sourceLine: 9 },
      { uriSuffix: 'r4_alias_scope_spread.py', line: 20, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_alias_local', descIncludes: '[direct-url]', sourceLine: 15 },
      { uriSuffix: 'r4_alias_scope_spread.py', line: 40, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_unified', descIncludes: '[partial-url-path]', sourceLine: 38 },
    ])
  })

  it('revokes shared module allowlists mutated via local aliases, keeps detached aliases isolated, and guards spread cycles/rebinding', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'r5_cross_fn_and_cycle.py': [
        'from urllib.parse import urlparse',
        'import requests',
        'from fastapi import FastAPI',
        "SHARED_HOSTS = ['api.example.com']",
        "DETACH_HOSTS = ['api.example.com']",
        'app = FastAPI()',
        "@app.get('/mutate-shared')",
        'def handle_mutate_shared(extra: str):',
        '    local_alias = SHARED_HOSTS',
        '    local_alias.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-shared')",
        'def handle_read_shared(url: str):',
        '    if urlparse(url).hostname in SHARED_HOSTS:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/detach-alias')",
        'def handle_detach_alias(extra: str):',
        '    local_alias = DETACH_HOSTS',
        "    local_alias = ['other.example.com']",
        '    local_alias.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-detach')",
        'def handle_read_detach(url: str):',
        '    if urlparse(url).hostname in DETACH_HOSTS:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/spread-cycle')",
        'def handle_spread_cycle(url: str):',
        "    safe_seq = ('GET', 'https://api.example.com/ok')",
        '    requests.request(*safe_seq)',
        "    a = ('GET', url)",
        '    b = a',
        '    a = b',
        '    requests.request(*a)',
        "    first = ('GET', url)",
        '    saved = first',
        "    first = ('GET', 'https://api.example.com/fixed')",
        '    requests.request(*saved)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    for (const ep of ['handle_mutate_shared', 'handle_read_shared', 'handle_detach_alias', 'handle_read_detach', 'handle_spread_cycle']) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assert.strictEqual(findings.length, 3, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'r5_cross_fn_and_cycle.py', line: 15, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_read_shared', descIncludes: '[direct-url]', sourceLine: 13 },
      { uriSuffix: 'r5_cross_fn_and_cycle.py', line: 35, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_cycle', descIncludes: '[direct-url]', sourceLine: 29 },
      { uriSuffix: 'r5_cross_fn_and_cycle.py', line: 39, sinkRule: 'python.ssrf.requests.request', entrypointName: 'handle_spread_cycle', descIncludes: '[direct-url]', sourceLine: 29 },
    ])
  })

  it('revokes all possible module allowlist roots when a local alias is conditionally rebound', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'r6_conditional_alias_roots.py': [
        'from urllib.parse import urlparse',
        'import requests',
        'from fastapi import FastAPI',
        "HOSTS_A = ['api.example.com']",
        "HOSTS_B = ['api.example.com']",
        "DETACH_HOSTS = ['api.example.com']",
        'app = FastAPI()',
        "@app.get('/mutate-cond')",
        'def handle_mutate_cond(flag: bool, extra: str):',
        '    ref = HOSTS_A',
        '    if flag:',
        '        ref = HOSTS_B',
        '    ref.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-a')",
        'def handle_read_a(url: str):',
        '    if urlparse(url).hostname in HOSTS_A:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/read-b')",
        'def handle_read_b(url: str):',
        '    if urlparse(url).hostname in HOSTS_B:',
        '        requests.get(url)',
        "    return {'ok': True}",
        "@app.get('/detach-alias')",
        'def handle_detach_alias(extra: str):',
        '    ref = DETACH_HOSTS',
        "    ref = ['other.example.com']",
        '    ref.append(extra)',
        "    return {'ok': True}",
        "@app.get('/read-detach')",
        'def handle_read_detach(url: str):',
        '    if urlparse(url).hostname in DETACH_HOSTS:',
        '        requests.get(url)',
        "    return {'ok': True}",
      ].join('\n'),
    })
    const { findings, sarifResults, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-ssrf',
      cleanupSourceDir: true,
      expectSarifFile: true,
    })

    for (const ep of ['handle_mutate_cond', 'handle_read_a', 'handle_read_b', 'handle_detach_alias', 'handle_read_detach']) {
      assert.ok(executedEntryPoints.includes(ep), `Expected ${ep} to execute: ${JSON.stringify(executedEntryPoints)}`)
    }
    assert.strictEqual(findings.length, 2, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'r6_conditional_alias_roots.py', line: 18, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_read_a', descIncludes: '[direct-url]', sourceLine: 16 },
      { uriSuffix: 'r6_conditional_alias_roots.py', line: 23, sinkRule: 'python.ssrf.requests.get', entrypointName: 'handle_read_b', descIncludes: '[direct-url]', sourceLine: 21 },
    ])
  })

  it('produces identical results across sequential positive, negative, and positive scans', async function () {
    this.timeout(60000)
    const posDir = copyDirSingleFile('positive_django.py')
    const negDir = copyDirSingleFile('negative_safe.py')
    try {
      const first = await scanDirectory(posDir, { packId: 'taint-flow-python-ssrf', expectSarifFile: true })
      const middle = await scanDirectory(negDir, { packId: 'taint-flow-python-ssrf' })
      const second = await scanDirectory(posDir, { packId: 'taint-flow-python-ssrf', expectSarifFile: true })

      assert.strictEqual(first.findings.length, 3, summarize(first.findings))
      assert.strictEqual(middle.findings.length, 0, summarize(middle.findings))
      assert.strictEqual(second.findings.length, 3, summarize(second.findings))
      assert.deepStrictEqual(
        first.sarifResults.map((r) => `${r.sinkInfo?.sinkRule}@${r.locations?.[0]?.physicalLocation?.region?.startLine}`).sort(),
        second.sarifResults.map((r) => `${r.sinkInfo?.sinkRule}@${r.locations?.[0]?.physicalLocation?.region?.startLine}`).sort()
      )
    } finally {
      fs.rmSync(posDir, { recursive: true, force: true })
      fs.rmSync(negDir, { recursive: true, force: true })
    }
  })
})

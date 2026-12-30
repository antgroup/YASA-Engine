import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/xxe')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface XxeFindingLike {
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
  findings: XxeFindingLike[]
  registeredIds: string[]
  sarifResults: SarifResultLike[]
  executedEntryPoints: string[]
}

interface AnalyzerHarness {
  analyzeProject: (dir: string) => Promise<unknown>
  checkerManager: {
    getResultManager: () => {
      getFindings: () => Record<string, XxeFindingLike[]>
    }
    registered_checkers: Record<string, unknown>
    checkAtFunctionCallBefore: (...args: unknown[]) => unknown
  }
}

interface ExpectedSarifSpec {
  uriSuffix: string
  line: number
  sinkRule: string
  entrypointName?: string
  sourceLine?: number
  intermediateLine?: number
}

function summarize(findings: XxeFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      ruleId: f.ruleId,
      line: f.line,
      ep: f.entrypoint?.functionName,
      desc: f.desc,
    }))
  )
}

function countByEntryPoint(findings: XxeFindingLike[]): Record<string, number> {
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
    assert.deepStrictEqual(actual.sinkInfo?.sinkAttribute, ['CWE-611'])
    if (spec.entrypointName !== undefined) {
      assert.strictEqual(
        actual.entrypoint?.functionName,
        spec.entrypointName,
        `Entrypoint mismatch for line ${spec.line}`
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xxe-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xxe-tmp-'))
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
    checkerIds?: string[]
    ruleConfigFile?: string
    cleanupSourceDir?: boolean
  } = {}
): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xxe-report-'))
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
    Config.ruleConfigFile = options.ruleConfigFile ?? ''

    const analyzer = new PythonAnalyzer({
      checkerIds: options.checkerIds ?? [],
      checkerPackIds: options.packId ? [options.packId] : [],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: options.ruleConfigFile ?? '',
    }) as unknown as AnalyzerHarness

    const seenEntryPoints = new Set<string>()
    const origCallBefore = analyzer.checkerManager.checkAtFunctionCallBefore.bind(analyzer.checkerManager)
    const currentEntryPointMod = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
      getCurrentEntryPoint: () => { functionName?: string } | undefined
    }
    analyzer.checkerManager.checkAtFunctionCallBefore = (...args: unknown[]) => {
      const epName = currentEntryPointMod.getCurrentEntryPoint()?.functionName
      if (epName) seenEntryPoints.add(epName)
      return origCallBefore(...args)
    }

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const findingsMap = resultManager.getFindings()
    const findings = findingsMap[TaintOutputStrategy.outputStrategyId] ?? []

    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    let sarifResults: SarifResultLike[] = []
    if (fs.existsSync(sarifPath)) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      sarifResults = parsed.runs?.flatMap((run) => run.results ?? []) ?? []
    }

    return {
      findings,
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      sarifResults,
      executedEntryPoints: [...seenEntryPoints],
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

describe('Python XXE checker (CWE-611)', () => {
  it('registers python_xxe_checker in a standalone pack without altering default packs', () => {
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>

    const entry = checkerConfig.find((item) => item.checkerId === 'python_xxe_checker')
    assert.ok(entry, 'checker-config.json must register python_xxe_checker')
    assert.strictEqual(entry?.checkerPath, 'checker/taint/python/python-xxe-checker.ts')

    const standalonePack = packConfig.find((item) => item.checkerPackId === 'taint-flow-python-xxe')
    assert.ok(standalonePack, 'checker-pack-config.json must define taint-flow-python-xxe')
    assert.deepStrictEqual(standalonePack?.checkerIds, ['python_xxe_checker', 'callgraph', 'sanitizer'])

    for (const forbiddenPack of ['taint-flow-python-default', 'taint-flow-python-inner']) {
      const pack = packConfig.find((item) => item.checkerPackId === forbiddenPack)
      assert.ok(pack, `${forbiddenPack} must remain present`)
      assert.strictEqual(
        pack?.checkerIds.includes('python_xxe_checker'),
        false,
        `${forbiddenPack} must NOT include python_xxe_checker`
      )
    }
  })

  it('detects categorized lxml.etree risks (explicit-unsafe, external-dtd, version-dependent, dynamic-config, path note)', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_lxml.py')
    const { findings, registeredIds, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.ok(registeredIds.includes('python_xxe_checker'))
    assert.strictEqual(findings.length, 15, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_lxml_explicit: 8,
      handle_lxml_defaults: 6,
      handle_lxml_path: 1,
    })

    const localXxe = findings.find((f) => f.line === 23)
    assert.ok(localXxe?.desc?.includes('[explicit-unsafe]'), `Expected [explicit-unsafe]: ${localXxe?.desc}`)
    assert.ok(localXxe?.desc?.includes('not local file'), `Expected local-file caveat: ${localXxe?.desc}`)

    const dtdNet = findings.find((f) => f.line === 27)
    assert.ok(dtdNet?.desc?.includes('[external-dtd]'), `Expected [external-dtd]: ${dtdNet?.desc}`)
    assert.ok(dtdNet?.desc?.includes('no_network=False'), `Expected no_network=False detail: ${dtdNet?.desc}`)

    const dtdValid = findings.find((f) => f.line === 28)
    assert.ok(dtdValid?.desc?.includes('[external-dtd]'), `Expected [external-dtd]: ${dtdValid?.desc}`)

    const attrDefault = findings.find((f) => f.line === 29)
    assert.ok(attrDefault?.desc?.includes('[external-dtd]'), `Expected [external-dtd]: ${attrDefault?.desc}`)

    const defaultParserFinding = findings.find((f) => f.line === 41)
    assert.ok(defaultParserFinding?.desc?.includes('[version-dependent]'), `Expected [version-dependent]: ${defaultParserFinding?.desc}`)
    assert.ok(defaultParserFinding?.desc?.includes('lxml < 5.0'), `Expected lxml < 5.0 note: ${defaultParserFinding?.desc}`)

    const iterparseDefault = findings.find((f) => f.line === 44)
    assert.ok(iterparseDefault?.desc?.includes('lxml < 6.1.0'), `Expected lxml < 6.1.0 note: ${iterparseDefault?.desc}`)

    const dynFactoryFinding = findings.find((f) => f.line === 47)
    assert.ok(dynFactoryFinding?.desc?.includes('[dynamic-config]'), `Expected [dynamic-config]: ${dynFactoryFinding?.desc}`)

    const pathInputFinding = findings.find((f) => f.line === 55)
    assert.ok(pathInputFinding?.desc?.includes('file path or URL'), `Expected path-input note: ${pathInputFinding?.desc}`)

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_lxml.py', line: 21, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 22, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 23, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 24, sinkRule: 'python.xxe.lxml.etree.parse', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 25, sinkRule: 'python.xxe.lxml.etree.iterparse', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 27, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 28, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 29, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_explicit', sourceLine: 14 },
      { uriSuffix: 'positive_lxml.py', line: 41, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 42, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 43, sinkRule: 'python.xxe.lxml.etree.XML', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 44, sinkRule: 'python.xxe.lxml.etree.iterparse', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 46, sinkRule: 'python.xxe.lxml.etree.parse', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 47, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lxml_defaults', sourceLine: 35 },
      { uriSuffix: 'positive_lxml.py', line: 55, sinkRule: 'python.xxe.lxml.etree.parse', entrypointName: 'handle_lxml_path', sourceLine: 53 },
    ])
  })

  it('detects xml.sax, pulldom, compatible cross-lib parsers, and defusedxml.lxml custom unsafe parser across isolated handlers', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_sax_pulldom.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 11, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_sax_defaults: 3,
      handle_sax_explicit: 2,
      handle_pulldom: 3,
      handle_cross_lib: 2,
      handle_defusedxml_custom_parser: 1,
    })

    const defaultSax = findings.find((f) => f.line === 19)
    assert.ok(defaultSax?.desc?.includes('[version-dependent]'), `Expected [version-dependent]: ${defaultSax?.desc}`)
    const explicitGes = findings.find((f) => f.line === 32)
    assert.ok(explicitGes?.desc?.includes('[explicit-unsafe]'), `Expected [explicit-unsafe]: ${explicitGes?.desc}`)
    const defusedCustom = findings.find((f) => f.line === 73)
    assert.ok(
      defusedCustom?.desc?.includes('check_docinfo'),
      `Expected defusedxml.lxml check_docinfo note: ${defusedCustom?.desc}`
    )

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_sax_pulldom.py', line: 19, sinkRule: 'python.xxe.xml.sax.parse', entrypointName: 'handle_sax_defaults', sourceLine: 15 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 20, sinkRule: 'python.xxe.xml.sax.parseString', entrypointName: 'handle_sax_defaults', sourceLine: 16 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 23, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_sax_defaults', sourceLine: 15 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 32, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_sax_explicit', sourceLine: 29 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 36, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_sax_explicit', sourceLine: 29 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 47, sinkRule: 'python.xxe.xml.dom.pulldom.parse', entrypointName: 'handle_pulldom', sourceLine: 42 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 49, sinkRule: 'python.xxe.xml.dom.pulldom.parseString', entrypointName: 'handle_pulldom', sourceLine: 43 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 51, sinkRule: 'python.xxe.xml.dom.pulldom.parseString', entrypointName: 'handle_pulldom', sourceLine: 43 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 64, sinkRule: 'python.xxe.xml.etree.ElementTree.fromstring', entrypointName: 'handle_cross_lib', sourceLine: 58 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 65, sinkRule: 'python.xxe.xml.dom.minidom.parseString', entrypointName: 'handle_cross_lib', sourceLine: 59 },
      { uriSuffix: 'positive_sax_pulldom.py', line: 73, sinkRule: 'python.xxe.defusedxml.lxml.fromstring', entrypointName: 'handle_defusedxml_custom_parser', sourceLine: 71 },
    ])
  })

  it('tracks bidirectional SAX setFeature mutations (False->True, True->False) and variable reassignment', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_sax_mutation.py')
    const { findings, sarifResults, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.ok(executedEntryPoints.includes('handle_sax_false_to_true'))
    assert.ok(executedEntryPoints.includes('handle_sax_true_to_false'))
    assert.ok(executedEntryPoints.includes('handle_sax_reassign'))
    assert.strictEqual(findings.length, 1, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_sax_mutation.py', line: 16, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_sax_false_to_true', sourceLine: 11 },
    ])
  })

  it('isolates mixed safe and unsafe instances returned from the same factory function and tracks aliases', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'factory_isolation.py': [
        'import io',
        'import xml.sax',
        'from xml.sax.handler import feature_external_ges',
        'from lxml import etree',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        'def make_lxml(resolve):',
        '    return etree.XMLParser(resolve_entities=resolve)',
        '',
        'def make_sax():',
        '    return xml.sax.make_parser()',
        '',
        '@app.route("/factory-mixed")',
        'def handle_factory_mixed():',
        '    data = request.data',
        '    safe_p = make_lxml(False)',
        '    safe_alias = safe_p',
        '    unsafe_p = make_lxml(True)',
        '    etree.fromstring(data, parser=safe_alias)',
        '    etree.fromstring(data, parser=unsafe_p)',
        '',
        '    s1 = make_sax()',
        '    s2 = make_sax()',
        '    s1_alias = s1',
        '    s1_alias.setFeature(feature_external_ges, False)',
        '    s2.setFeature(feature_external_ges, True)',
        '    s1.parse(io.BytesIO(data))',
        '    s2.parse(io.BytesIO(data))',
        '    return "ok"',
      ].join('\n'),
    })

    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'factory_isolation.py', line: 22, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_factory_mixed', sourceLine: 17 },
      { uriSuffix: 'factory_isolation.py', line: 30, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_factory_mixed', sourceLine: 17 },
    ])
  })

  it('tracks module-level SAX parser singletons and isolates per-handler mutations across entrypoints', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'mod_sax.py': [
        'import io',
        'import xml.sax',
        'from xml.sax.handler import feature_external_ges',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        'MOD_SAX_SAFE = xml.sax.make_parser()',
        'MOD_SAX_SAFE.setFeature(feature_external_ges, False)',
        '',
        'MOD_SAX_UNSAFE = xml.sax.make_parser()',
        'MOD_SAX_UNSAFE.setFeature(feature_external_ges, True)',
        '',
        '@app.route("/mutator")',
        'def handle_mutator():',
        '    data = request.data',
        '    MOD_SAX_SAFE.setFeature(feature_external_ges, True)',
        '    MOD_SAX_SAFE.parse(io.BytesIO(data))',
        '    return "ok"',
        '',
        '@app.route("/reader")',
        'def handle_reader():',
        '    data = request.data',
        '    MOD_SAX_SAFE.parse(io.BytesIO(data))',
        '    MOD_SAX_UNSAFE.parse(io.BytesIO(data))',
        '    return "ok"',
      ].join('\n'),
    })

    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_mutator: 1,
      handle_reader: 1,
    })
    assertSarifResults(sarifResults, [
      { uriSuffix: 'mod_sax.py', line: 18, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_mutator', sourceLine: 16 },
      { uriSuffix: 'mod_sax.py', line: 25, sinkRule: 'python.xxe.xml.sax.XMLReader.parse', entrypointName: 'handle_reader', sourceLine: 23 },
    ])
  })

  it('detects FastAPI cross-function data flow and cross-function parser parameter passing selectively', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_fastapi.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assertSarifResults(sarifResults, [
      {
        uriSuffix: 'positive_fastapi.py',
        line: 9,
        sinkRule: 'python.xxe.lxml.etree.fromstring',
        entrypointName: 'parse_endpoint',
        sourceLine: 18,
        intermediateLine: 19,
      },
      {
        uriSuffix: 'positive_fastapi.py',
        line: 13,
        sinkRule: 'python.xxe.lxml.etree.fromstring',
        entrypointName: 'parse_passed_endpoint',
        sourceLine: 25,
        intermediateLine: 29,
      },
    ])
  })

  it('detects Django request body and text query taint into unsafe lxml.etree and pulldom', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_django.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      parse_xml_view: 1,
      pulldom_view: 1,
    })
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_django.py', line: 8, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'parse_xml_view', sourceLine: 7 },
      { uriSuffix: 'positive_django.py', line: 14, sinkRule: 'python.xxe.xml.dom.pulldom.parseString', entrypointName: 'pulldom_view', sourceLine: 13 },
    ])
  })

  it('reports zero findings for defusedxml defaults, resolve_entities=False with no_network=False (no DTD), attribute_defaults with schema, Expat PES, and incompatible ET.iterparse', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_safe_options.py')
    const { findings, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.ok(executedEntryPoints.includes('handle_safe_xml'), `Expected handle_safe_xml to execute: ${executedEntryPoints}`)
    assert.ok(
      executedEntryPoints.includes('handle_expat_pes_unsupported'),
      `Expected handle_expat_pes_unsupported to execute: ${executedEntryPoints}`
    )
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('reports zero findings for untainted static XML literals, custom classes, and unrelated json.loads', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_untainted_and_shadow.py')
    const { findings, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.ok(executedEntryPoints.includes('handle_untainted'), `Expected handle_untainted to execute: ${executedEntryPoints}`)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('reports zero findings when local lxml.py or local xml package shadows external modules across import forms', async function () {
    this.timeout(60000)
    const lxmlShadow = await scanDirectory(path.join(FIXTURES_DIR, 'negative_local_shadow'), {
      packId: 'taint-flow-python-xxe',
    })
    assert.ok(
      lxmlShadow.executedEntryPoints.includes('handle_local_shadow'),
      `Expected handle_local_shadow to execute: ${lxmlShadow.executedEntryPoints}`
    )
    assert.strictEqual(lxmlShadow.findings.length, 0, summarize(lxmlShadow.findings))

    const xmlShadowDir = writeTempFiles({
      'xml/__init__.py': '',
      'xml/sax.py': 'def make_parser():\n    return object()\ndef parseString(s, h):\n    return s\n',
      'app.py': [
        'from flask import Flask, request',
        'import xml.sax',
        'app = Flask(__name__)',
        '@app.route("/shadow-xml")',
        'def handle_shadow_xml():',
        '    xml.sax.parseString(request.args.get("xml"), None)',
        '    return "ok"',
      ].join('\n'),
    })
    const xmlShadow = await scanDirectory(xmlShadowDir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })
    assert.ok(xmlShadow.executedEntryPoints.includes('handle_shadow_xml'))
    assert.strictEqual(xmlShadow.findings.length, 0, summarize(xmlShadow.findings))
  })

  it('detects an unsafe module-level lxml XMLParser singleton while keeping the safe singleton clean', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'mod_parser.py': [
        'from flask import Flask, request',
        'from lxml import etree',
        '',
        'app = Flask(__name__)',
        'UNSAFE_MODULE_PARSER = etree.XMLParser(resolve_entities=True)',
        'SAFE_MODULE_PARSER = etree.XMLParser(resolve_entities=False, no_network=True)',
        '',
        '@app.route("/mod-parser")',
        'def handle_mod_parser():',
        '    data = request.data',
        '    etree.fromstring(data, parser=SAFE_MODULE_PARSER)',
        '    etree.fromstring(data, parser=UNSAFE_MODULE_PARSER)',
        '    return "ok"',
      ].join('\n'),
    })
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 1, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'mod_parser.py', line: 12, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_mod_parser', sourceLine: 10 },
    ])
  })

  it('produces identical relative SARIF findings on first-round execution regardless of safe/unsafe handler order', async function () {
    this.timeout(60000)
    const header = [
      'from fastapi import FastAPI, Request',
      'from lxml import etree',
      'app = FastAPI()',
      '',
    ].join('\n')
    const safeHandler = [
      '@app.post("/safe")',
      'async def handle_safe(request: Request):',
      '    body = await request.body()',
      '    p = etree.XMLParser(resolve_entities=False)',
      '    etree.fromstring(body, parser=p)',
      '    return {"ok": True}',
      '',
    ].join('\n')
    const unsafeHandler = [
      '@app.post("/unsafe")',
      'async def handle_unsafe(request: Request):',
      '    body = await request.body()',
      '    p = etree.XMLParser(resolve_entities=True)',
      '    etree.fromstring(body, parser=p)',
      '    return {"ok": True}',
      '',
    ].join('\n')

    const toRelative = (src: string, results: SarifResultLike[]) => {
      const defLines = new Map<string, number>()
      src.split('\n').forEach((line, idx) => {
        const m = /^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line)
        if (m) defLines.set(m[1], idx + 1)
      })
      return results
        .map((r) => {
          const epName = r.entrypoint?.functionName ?? '<module>'
          const base = defLines.get(epName) ?? 0
          const flowLines = getFlowLines(r)
          return JSON.stringify({
            epName,
            sinkRule: r.sinkInfo?.sinkRule,
            cwe: r.sinkInfo?.sinkAttribute,
            relSource: (flowLines[0] ?? 0) - base,
            relSink: (r.locations?.[0]?.physicalLocation?.region?.startLine ?? 0) - base,
          })
        })
        .sort()
    }

    const runWithFirstRoundTrace = async (fileName: string, source: string) => {
      const dir = writeTempFiles({ [fileName]: source })
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-xxe-ord-r-'))
      const prev = [Config.maindir, Config.maindirPrefix, Config.reportDir, Config.language, Config.analyzer, Config.ruleConfigFile]
      try {
        Config.maindir = dir
        Config.maindirPrefix = `${dir}/`
        Config.reportDir = reportDir
        Config.language = 'python'
        Config.analyzer = 'PythonAnalyzer'
        Config.ruleConfigFile = ''
        const analyzer = new PythonAnalyzer({
          checkerIds: [],
          checkerPackIds: ['taint-flow-python-xxe'],
          printers: [],
          language: 'python',
          uastSDKPath: UAST4PY_PATH,
          maindir: dir,
          reportDir,
        }) as unknown as AnalyzerHarness & {
          checkerManager: {
            checkAtSymbolInterpretOfEntryPointBefore: (...args: unknown[]) => unknown
            checkAtSymbolInterpretOfEntryPointAfter: (...args: unknown[]) => unknown
          }
        }
        const currentEntryPointMod = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint') as {
          getCurrentEntryPoint: () => { functionName?: string } | undefined
        }
        const firstRoundFindings = new Map<string, number>()
        const seenEp = new Set<string>()
        let curEp = ''
        let beforeCount = 0
        const origB = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore.bind(analyzer.checkerManager)
        const origA = analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter.bind(analyzer.checkerManager)
        analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointBefore = (...args: unknown[]) => {
          curEp = currentEntryPointMod.getCurrentEntryPoint()?.functionName ?? '<module>'
          beforeCount = (analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? []).length
          return origB(...args)
        }
        analyzer.checkerManager.checkAtSymbolInterpretOfEntryPointAfter = (...args: unknown[]) => {
          const res = origA(...args)
          const afterCount = (analyzer.checkerManager.getResultManager().getFindings()[TaintOutputStrategy.outputStrategyId] ?? []).length
          if (!seenEp.has(curEp)) {
            seenEp.add(curEp)
            firstRoundFindings.set(curEp, afterCount - beforeCount)
          }
          return res
        }
        await analyzer.analyzeProject(dir)
        const rm = analyzer.checkerManager.getResultManager()
        new TaintOutputStrategy().outputFindings(rm, 'report.sarif', Config, null)
        const parsed = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
          runs?: Array<{ results?: SarifResultLike[] }>
        }
        return {
          findings: rm.getFindings()[TaintOutputStrategy.outputStrategyId] ?? [],
          sarifResults: parsed.runs?.flatMap((r) => r.results ?? []) ?? [],
          firstRoundFindings,
        }
      } finally {
        ;[Config.maindir, Config.maindirPrefix, Config.reportDir, Config.language, Config.analyzer, Config.ruleConfigFile] = prev
        fs.rmSync(dir, { recursive: true, force: true })
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
    }

    const srcA = `${header}\n${safeHandler}\n${unsafeHandler}`
    const srcB = `${header}\n${unsafeHandler}\n${safeHandler}`
    const resA = await runWithFirstRoundTrace('ord_a.py', srcA)
    const resB = await runWithFirstRoundTrace('ord_b.py', srcB)

    assert.strictEqual(resA.firstRoundFindings.get('handle_safe'), 0, 'handle_safe must be 0 in order A')
    assert.strictEqual(resA.firstRoundFindings.get('handle_unsafe'), 1, 'handle_unsafe must hit on first round in order A')
    assert.strictEqual(resB.firstRoundFindings.get('handle_safe'), 0, 'handle_safe must be 0 in order B')
    assert.strictEqual(resB.firstRoundFindings.get('handle_unsafe'), 1, 'handle_unsafe must hit on first round in order B')
    assert.strictEqual(resA.sarifResults.length, 1, summarize(resA.findings))
    assert.strictEqual(resB.sarifResults.length, 1, summarize(resB.findings))
    assert.strictEqual(resA.sarifResults[0].entrypoint?.functionName, 'handle_unsafe')
    assert.strictEqual(resB.sarifResults[0].entrypoint?.functionName, 'handle_unsafe')
    assert.deepStrictEqual(toRelative(srcA, resA.sarifResults), toRelative(srcB, resB.sarifResults))
  })

  it('returns the exact selected parser from factories and treats rebound multi-return variables conservatively', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'factory_return_identity.py': [
        'from flask import Flask, request',
        'from lxml import etree',
        '',
        'app = Flask(__name__)',
        '',
        'def pick_safe_first():',
        '    selected = etree.XMLParser(resolve_entities=False)',
        '    other = etree.XMLParser(resolve_entities=True)',
        '    return selected',
        '',
        'def pick_unsafe_first():',
        '    selected = etree.XMLParser(resolve_entities=True)',
        '    other = etree.XMLParser(resolve_entities=False)',
        '    return selected',
        '',
        'def create_and_return_str():',
        '    unused = etree.XMLParser(resolve_entities=True)',
        '    return "plain"',
        '',
        'def pass_through_alias(p):',
        '    unrelated = etree.XMLParser(resolve_entities=True)',
        '    alias = p',
        '    return alias',
        '',
        'def select_rebound_parser(flag):',
        '    selected = etree.XMLParser(resolve_entities=True)',
        '    if flag:',
        '        return selected',
        '    selected = etree.XMLParser(resolve_entities=False)',
        '    return selected',
        '',
        '@app.route("/factory-ret")',
        'def handle_factory_ret():',
        '    xml_text = request.args.get("xml")',
        '    flag = request.args.get("flag")',
        '    etree.fromstring(xml_text, parser=pick_safe_first())',
        '    etree.fromstring(xml_text, parser=pick_unsafe_first())',
        '    etree.fromstring(xml_text, parser=pass_through_alias(etree.XMLParser(resolve_entities=False)))',
        '    etree.fromstring(xml_text, parser=select_rebound_parser(flag))',
        '    return "ok"',
        '',
        '@app.route("/factory-non-parser")',
        'def handle_factory_non_parser():',
        '    xml_text = request.args.get("xml")',
        '    non_parser = create_and_return_str()',
        '    etree.fromstring(xml_text, parser=non_parser)',
        '    return "ok"',
      ].join('\n'),
    })
    const { findings, sarifResults, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    // L37: pick_unsafe_first() => [explicit-unsafe]
    // L39: select_rebound_parser(flag) rebinds `selected` across return paths => [dynamic-config]
    // L46: isolated non_parser ("plain") negative handler (TypeError on lxml), NOT a CWE-611 finding
    assert.ok(executedEntryPoints.includes('handle_factory_ret'), `Expected handle_factory_ret to execute: ${executedEntryPoints}`)
    assert.ok(
      executedEntryPoints.includes('handle_factory_non_parser'),
      `Expected handle_factory_non_parser to execute: ${executedEntryPoints}`
    )
    assert.strictEqual(findings.length, 2, summarize(findings))
    const l37 = findings.find((f) => f.line === 37)
    assert.ok(l37?.desc?.includes('[explicit-unsafe]'), `Expected [explicit-unsafe] on L37: ${l37?.desc}`)
    const l39 = findings.find((f) => f.line === 39)
    assert.ok(l39?.desc?.includes('[dynamic-config]'), `Expected [dynamic-config] on L39: ${l39?.desc}`)
    assertSarifResults(sarifResults, [
      { uriSuffix: 'factory_return_identity.py', line: 37, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_factory_ret', sourceLine: 34 },
      { uriSuffix: 'factory_return_identity.py', line: 39, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_factory_ret', sourceLine: 34 },
    ])
  })

  it('enforces lexical scope boundaries and explicit shadowing without turning string TypeErrors into findings', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'lexical_shadow.py': [
        'from flask import Flask, request',
        'from lxml import etree',
        '',
        'app = Flask(__name__)',
        'SHARED = etree.XMLParser(resolve_entities=True)',
        '',
        'def inner_uses_param(xml_text, p):',
        '    etree.fromstring(xml_text, parser=p)',
        '',
        'def inner_shadows_global(xml_text):',
        '    SHARED = "plain"',
        '    etree.fromstring(xml_text, parser=SHARED)',
        '',
        '@app.route("/lexical")',
        'def handle_lexical():',
        '    xml_text = request.args.get("xml")',
        '    p = etree.XMLParser(resolve_entities=False)',
        '    inner_uses_param(xml_text, etree.XMLParser(resolve_entities=True))',
        '    inner_shadows_global(xml_text)',
        '    return "ok"',
      ].join('\n'),
    })
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    // L8: explicit unsafe param p => [explicit-unsafe]
    // L12: local SHARED="plain" explicitly shadows unsafe module SHARED (no revival of unsafe module parser, no string TypeError FP)
    assert.strictEqual(findings.length, 1, summarize(findings))
    const l8 = findings.find((f) => f.line === 8)
    assert.ok(l8?.desc?.includes('[explicit-unsafe]'), `Expected [explicit-unsafe] on L8: ${l8?.desc}`)
    assertSarifResults(sarifResults, [
      { uriSuffix: 'lexical_shadow.py', line: 8, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_lexical', sourceLine: 16 },
    ])
  })

  it('flags valid dynamic XMLSchema|None, defusedxml.ElementTree.parse with BytesIO(bytes), and static/dynamic spreads', async function () {
    this.timeout(60000)
    const dir = writeTempFiles({
      'edge_cases.py': [
        'import io',
        'from flask import Flask, request',
        'from lxml import etree',
        'import defusedxml.ElementTree as DET',
        '',
        'app = Flask(__name__)',
        '',
        '@app.route("/edges")',
        'def handle_edges():',
        '    data = request.data',
        '    schema_doc = etree.XML(b\'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root" type="xs:string"/></xs:schema>\')',
        '    dyn_schema = etree.XMLSchema(schema_doc) if request.args.get("use_schema") else None',
        '    dyn_p = etree.XMLParser(resolve_entities=False, attribute_defaults=True, schema=dyn_schema)',
        '    etree.fromstring(data, parser=dyn_p)',
        '',
        '    safe_lxml = etree.XMLParser(resolve_entities=False)',
        '    unsafe_lxml = etree.XMLParser(resolve_entities=True)',
        '    DET.parse(io.BytesIO(data))',
        '    DET.parse(io.BytesIO(data), parser=safe_lxml)',
        '    DET.parse(io.BytesIO(data), parser=unsafe_lxml)',
        '',
        '    etree.fromstring(data, parser=etree.XMLParser(**{"resolve_entities": False}))',
        '    etree.fromstring(data, parser=etree.XMLParser(**{"resolve_entities": True}))',
        '    etree.fromstring(data, parser=etree.XMLParser(**request.args))',
        '    safe_tuple = (data, safe_lxml)',
        '    unsafe_tuple = (data, unsafe_lxml)',
        '    etree.fromstring(*safe_tuple)',
        '    etree.fromstring(*unsafe_tuple)',
        '    return "ok"',
      ].join('\n'),
    })
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-xxe',
      cleanupSourceDir: true,
    })

    // Expected: L14 (dynamic XMLSchema|None), L20 (DET.parse unsafe with BytesIO(bytes)),
    // L23 (static unsafe kwspread), L24 (dynamic kwspread), L28 (static unsafe pos spread)
    assert.strictEqual(findings.length, 5, summarize(findings))
    const l14 = findings.find((f) => f.line === 14)
    assert.ok(l14?.desc?.includes('[dynamic-config]'), `Expected [dynamic-config] on L14: ${l14?.desc}`)
    assertSarifResults(sarifResults, [
      { uriSuffix: 'edge_cases.py', line: 14, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_edges', sourceLine: 10 },
      { uriSuffix: 'edge_cases.py', line: 20, sinkRule: 'python.xxe.defusedxml.ElementTree.parse', entrypointName: 'handle_edges', sourceLine: 10 },
      { uriSuffix: 'edge_cases.py', line: 23, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_edges', sourceLine: 10 },
      { uriSuffix: 'edge_cases.py', line: 24, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_edges', sourceLine: 10 },
      { uriSuffix: 'edge_cases.py', line: 28, sinkRule: 'python.xxe.lxml.etree.fromstring', entrypointName: 'handle_edges', sourceLine: 10 },
    ])
  })

  it('resets rule config, sourceScope, reportedSites, and all parser tracking maps cleanly when run twice', () => {
    const PythonXxeChecker = require('../../src/checker/taint/python/python-xxe-checker')
    const checker = new PythonXxeChecker({})
    const makeAnalyzer = () => ({
      topScope: {
        context: {
          modules: { members: new Map() },
          files: {},
          funcs: {},
        },
      },
      symbolTable: new Map(),
      entryPoints: [] as unknown[],
      ainfo: { callgraph: undefined },
    })

    const previousMode = Config.entryPointMode
    const previousMainDir = Config.maindir
    try {
      Config.entryPointMode = 'BOTH'
      Config.maindir = os.tmpdir()
      checker.triggerAtStartOfAnalyze(makeAnalyzer())
      const firstSourceScopeLen = checker.sourceScope.value.length
      const firstTaintSourcesLen = checker.checkerRuleConfigContent.sources?.TaintSource?.length ?? 0
      const firstEntryPointsLen = checker.entryPoints.length

      // Populate every internal tracking map before the second analyze run.
      checker.lxmlParserStates.set('h1', { status: 'safe', isEtCompat: false, reason: '' })
      checker.saxParserStates.set('s1', { ges: 'true', pes: 'default' })
      checker.parserRecords.set(1, { id: 1, kind: 'sax', isModuleOwned: false, saxState: { ges: 'true', pes: 'default' } })
      checker.moduleBindings.set('a.py|MOD', 1)
      checker.epBindings.set('scope|p', 1)
      checker.epSaxOverrides.set(1, { ges: 'false', pes: 'default' })
      checker.reportedSites.add('site-1')

      checker.triggerAtStartOfAnalyze(makeAnalyzer())
      assert.ok(firstSourceScopeLen > 0, 'Expected default Python sources to be loaded')
      assert.strictEqual(checker.sourceScope.value.length, firstSourceScopeLen)
      assert.strictEqual(checker.checkerRuleConfigContent.sources?.TaintSource?.length ?? 0, firstTaintSourcesLen)
      assert.strictEqual(checker.entryPoints.length, firstEntryPointsLen)
      assert.strictEqual(checker.lxmlParserStates.size, 0)
      assert.strictEqual(checker.saxParserStates.size, 0)
      assert.strictEqual(checker.parserRecords.size, 0)
      assert.strictEqual(checker.moduleBindings.size, 0)
      assert.strictEqual(checker.epBindings.size, 0)
      assert.strictEqual(checker.epSaxOverrides.size, 0)
      assert.strictEqual(checker.reportedSites.size, 0)
    } finally {
      Config.entryPointMode = previousMode
      Config.maindir = previousMainDir
    }
  })
})

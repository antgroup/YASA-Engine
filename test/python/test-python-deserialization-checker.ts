import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/deserialization')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface DeserialFindingLike {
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
  findings: DeserialFindingLike[]
  registeredIds: string[]
  sarifResults: SarifResultLike[]
  executedEntryPoints: string[]
}

interface AnalyzerHarness {
  analyzeProject: (dir: string) => Promise<unknown>
  entryPoints?: Array<{ functionName?: string; filePath?: string }>
  checkerManager: {
    getResultManager: () => {
      getFindings: () => Record<string, DeserialFindingLike[]>
    }
    registered_checkers: Record<string, unknown>
    checkAtFunctionCallBefore: (...args: unknown[]) => unknown
  }
}

interface ExpectedSarifSpec {
  uriSuffix: string
  line: number
  sinkRule: string
  sourceLine?: number
  intermediateLine?: number
}

function summarize(findings: DeserialFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      ruleId: f.ruleId,
      sinkRule: f.sinkRule,
      line: f.line,
      ep: f.entrypoint?.functionName,
      desc: f.desc,
    }))
  )
}

function countByEntryPoint(findings: DeserialFindingLike[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const f of findings) {
    const key = f.entrypoint?.functionName ?? '<module>'
    counts[key] = (counts[key] ?? 0) + 1
  }
  return counts
}

function extractLines(findings: DeserialFindingLike[]): number[] {
  return findings.map((f) => f.line ?? -1).sort((a, b) => a - b)
}

function getFlowLines(result: SarifResultLike): number[] {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => loc.location?.physicalLocation?.region?.startLine ?? -1)
}

/**
 * Shared SARIF assertion helper verifying uriSuffix, sink line, sinkInfo,
 * and codeFlows start/end lines across every positive fixture.
 */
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
    assert.deepStrictEqual(actual.sinkInfo?.sinkAttribute, ['CWE-502'])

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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-deser-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempSingleFile(fileName: string, content: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-deser-iso-'))
  fs.writeFileSync(path.join(tmpDir, fileName), content, 'utf8')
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
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-deser-report-'))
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

describe('Python unsafe deserialization checker (CWE-502)', () => {
  it('registers python_unsafe_deserialization in a standalone pack without altering default packs', () => {
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>

    const entry = checkerConfig.find((item) => item.checkerId === 'python_unsafe_deserialization')
    assert.ok(entry, 'checker-config.json must register python_unsafe_deserialization')
    assert.strictEqual(
      entry?.checkerPath,
      'checker/taint/python/python-unsafe-deserialization-checker.ts'
    )

    const standalonePack = packConfig.find(
      (item) => item.checkerPackId === 'taint-flow-python-deserialization'
    )
    assert.ok(standalonePack, 'checker-pack-config.json must define taint-flow-python-deserialization')
    assert.deepStrictEqual(standalonePack?.checkerIds, [
      'python_unsafe_deserialization',
      'callgraph',
      'sanitizer',
    ])

    for (const forbiddenPack of ['taint-flow-python-default', 'taint-flow-python-inner']) {
      const pack = packConfig.find((item) => item.checkerPackId === forbiddenPack)
      assert.ok(pack, `${forbiddenPack} must remain present`)
      assert.strictEqual(
        pack?.checkerIds.includes('python_unsafe_deserialization'),
        false,
        `${forbiddenPack} must NOT include python_unsafe_deserialization`
      )
    }
  })

  it('detects pickle, _pickle, Unpickler, io.BytesIO, *args, dill, marshal, shelve, and jsonpickle with exact SARIF', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_flask.py')
    const { findings, registeredIds, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.ok(registeredIds.includes('python_unsafe_deserialization'))
    assert.strictEqual(findings.length, 13, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_pickle: 8,
      handle_others: 5,
    })
    assert.deepStrictEqual(extractLines(findings), [18, 19, 20, 21, 22, 24, 25, 27, 35, 36, 37, 38, 39])

    const marshalFinding = findings.find((f) => f.line === 37)
    assert.ok(
      marshalFinding?.desc?.includes('crash the interpreter or load untrusted code objects'),
      `Unexpected marshal desc: ${marshalFinding?.desc}`
    )
    const shelveFinding = findings.find((f) => f.line === 38)
    assert.ok(
      shelveFinding?.desc?.includes('Untrusted database path passed to shelve.open()'),
      `Unexpected shelve desc: ${shelveFinding?.desc}`
    )

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_flask.py', line: 18, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 19, sinkRule: 'python.deserialization.pickle.load', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 20, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 21, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 22, sinkRule: 'python.deserialization.pickle.Unpickler.load', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 24, sinkRule: 'python.deserialization.pickle.Unpickler.load', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 25, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 27, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 17 },
      { uriSuffix: 'positive_flask.py', line: 35, sinkRule: 'python.deserialization._pickle.loads', sourceLine: 33 },
      { uriSuffix: 'positive_flask.py', line: 36, sinkRule: 'python.deserialization.dill.load', sourceLine: 33 },
      { uriSuffix: 'positive_flask.py', line: 37, sinkRule: 'python.deserialization.marshal.loads', sourceLine: 33 },
      { uriSuffix: 'positive_flask.py', line: 38, sinkRule: 'python.deserialization.shelve.open', sourceLine: 34 },
      { uriSuffix: 'positive_flask.py', line: 39, sinkRule: 'python.deserialization.jsonpickle.decode', sourceLine: 33 },
    ])
  })

  it('detects legacy Python 2 cPickle.loads in a dedicated fixture with exact SARIF', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_legacy_cpickle.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 1, summarize(findings))
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_legacy_cpickle.py', line: 10, sinkRule: 'python.deserialization.cPickle.loads', sourceLine: 9 },
    ])
  })

  it('detects unsafe PyYAML calls with version-accurate descriptions, C loaders, shadowed SafeLoader, and **kwargs', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_yaml.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 15, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      handle_yaml: 12,
      handle_yaml_edge: 3,
    })

    const fullLoaderFinding = findings.find((f) => f.line === 19)
    assert.ok(fullLoaderFinding?.desc?.includes('version-dependent'), `Unexpected FullLoader desc: ${fullLoaderFinding?.desc}`)
    const missingLoaderFinding = findings.find((f) => f.line === 21)
    assert.ok(missingLoaderFinding?.desc?.includes('PyYAML < 6.0'), `Unexpected missing-Loader desc: ${missingLoaderFinding?.desc}`)

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_yaml.py', line: 11, sinkRule: 'python.deserialization.yaml.unsafe_load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 12, sinkRule: 'python.deserialization.yaml.unsafe_load_all', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 13, sinkRule: 'python.deserialization.yaml.unsafe_load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 14, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 15, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 16, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 17, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 18, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 19, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 20, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 21, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 22, sinkRule: 'python.deserialization.yaml.load_all', sourceLine: 10 },
      { uriSuffix: 'positive_yaml.py', line: 34, sinkRule: 'python.deserialization.yaml.load', sourceLine: 28 },
      { uriSuffix: 'positive_yaml.py', line: 35, sinkRule: 'python.deserialization.yaml.load', sourceLine: 28 },
      { uriSuffix: 'positive_yaml.py', line: 36, sinkRule: 'python.deserialization.yaml.load', sourceLine: 28 },
    ])
  })

  it('detects handle_others independently in a standalone single-handler file', async function () {
    this.timeout(60000)
    const dir = writeTempSingleFile(
      'standalone_others.py',
      [
        'import io',
        'import _pickle',
        'import dill',
        'import marshal',
        'import shelve',
        'import jsonpickle',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        '@app.route("/others")',
        'def handle_others():',
        '    data = request.data',
        '    db_path = request.args.get("db_path")',
        '    _pickle.loads(data)',
        '    dill.load(io.BytesIO(data))',
        '    marshal.loads(data)',
        '    shelve.open(db_path)',
        '    jsonpickle.decode(data)',
        '    return "ok"',
      ].join('\n')
    )
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 5, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), { handle_others: 5 })
    assertSarifResults(sarifResults, [
      { uriSuffix: 'standalone_others.py', line: 15, sinkRule: 'python.deserialization._pickle.loads', sourceLine: 13 },
      { uriSuffix: 'standalone_others.py', line: 16, sinkRule: 'python.deserialization.dill.load', sourceLine: 13 },
      { uriSuffix: 'standalone_others.py', line: 17, sinkRule: 'python.deserialization.marshal.loads', sourceLine: 13 },
      { uriSuffix: 'standalone_others.py', line: 18, sinkRule: 'python.deserialization.shelve.open', sourceLine: 14 },
      { uriSuffix: 'standalone_others.py', line: 19, sinkRule: 'python.deserialization.jsonpickle.decode', sourceLine: 13 },
    ])
  })

  it('detects handle_yaml_edge independently in a standalone single-handler file', async function () {
    this.timeout(60000)
    const dir = writeTempSingleFile(
      'standalone_yaml_edge.py',
      [
        'import yaml',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        '@app.route("/yaml-edge")',
        'def handle_yaml_edge():',
        '    data = request.data',
        '    extra = request.args',
        '',
        '    class ShadowSafeLoader:',
        '        pass',
        '',
        '    yaml.load(data, Loader=ShadowSafeLoader)',
        '    yaml.load(**{"stream": data, "Loader": yaml.UnsafeLoader})',
        '    yaml.load(data, **extra)',
        '    return "ok"',
      ].join('\n')
    )
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 3, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), { handle_yaml_edge: 3 })
    assertSarifResults(sarifResults, [
      { uriSuffix: 'standalone_yaml_edge.py', line: 14, sinkRule: 'python.deserialization.yaml.load', sourceLine: 8 },
      { uriSuffix: 'standalone_yaml_edge.py', line: 15, sinkRule: 'python.deserialization.yaml.load', sourceLine: 8 },
      { uriSuffix: 'standalone_yaml_edge.py', line: 16, sinkRule: 'python.deserialization.yaml.load', sourceLine: 8 },
    ])
  })

  it('detects unsafe torch.load calls with version-aware descriptions and exact SARIF', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_torch.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 6, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), { handle_torch: 6 })
    const explicitFalse = findings.find((f) => f.line === 13)
    assert.ok(explicitFalse?.desc?.includes('across all PyTorch versions'), `Unexpected weights_only=False desc: ${explicitFalse?.desc}`)
    const missingFlag = findings.find((f) => f.line === 15)
    assert.ok(missingFlag?.desc?.includes('PyTorch < 2.6'), `Unexpected missing weights_only desc: ${missingFlag?.desc}`)

    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_torch.py', line: 13, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'positive_torch.py', line: 14, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'positive_torch.py', line: 15, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'positive_torch.py', line: 16, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'positive_torch.py', line: 17, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'positive_torch.py', line: 18, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
    ])
  })

  it('detects FastAPI request body taint including inter-procedural helper flow in SARIF codeFlows', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_fastapi.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assertSarifResults(sarifResults, [
      {
        uriSuffix: 'positive_fastapi.py',
        line: 9,
        sinkRule: 'python.deserialization.yaml.unsafe_load',
        sourceLine: 13,
        intermediateLine: 16,
      },
      {
        uriSuffix: 'positive_fastapi.py',
        line: 15,
        sinkRule: 'python.deserialization.pickle.loads',
        sourceLine: 13,
      },
    ])
  })

  it('detects Django view request taint into pickle.loads and torch.load with exact SARIF', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('positive_django.py')
    const { findings, sarifResults } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(findings.length, 2, summarize(findings))
    assert.deepStrictEqual(countByEntryPoint(findings), {
      load_pickle_view: 1,
      load_torch_view: 1,
    })
    assertSarifResults(sarifResults, [
      { uriSuffix: 'positive_django.py', line: 7, sinkRule: 'python.deserialization.pickle.loads', sourceLine: 6 },
      { uriSuffix: 'positive_django.py', line: 12, sinkRule: 'python.deserialization.torch.load', sourceLine: 11 },
    ])
  })

  it('reports zero findings for safe PyYAML loaders, Loader=None, static safe **kwargs, and weights_only=True', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_safe_options.py')
    const { findings, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })
    assert.ok(executedEntryPoints.includes('handle_safe_yaml'), `Expected handle_safe_yaml to execute: ${executedEntryPoints}`)
    assert.ok(executedEntryPoints.includes('handle_safe_torch'), `Expected handle_safe_torch to execute: ${executedEntryPoints}`)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('keeps safe PyYAML loaders at zero findings even when rule_config_python.json is loaded', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_safe_options.py')
    const { findings, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      ruleConfigFile: path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python.json'),
      cleanupSourceDir: true,
    })
    assert.ok(executedEntryPoints.includes('handle_safe_yaml'))
    assert.ok(executedEntryPoints.includes('handle_safe_torch'))
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('reports zero findings for untainted data, json.loads, custom objects, shadowing, and reassigned imports', async function () {
    this.timeout(60000)
    const dir = copyDirSingleFile('negative_untainted_and_unrelated.py')
    const { findings, executedEntryPoints } = await scanDirectory(dir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })
    assert.ok(executedEntryPoints.includes('handle_untainted'))
    assert.ok(executedEntryPoints.includes('handle_unrelated'))
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('reports zero findings when a local pickle.py shadows stdlib pickle across import, alias, from-import, and re-declaration', async function () {
    this.timeout(60000)
    const { findings, executedEntryPoints } = await scanDirectory(path.join(FIXTURES_DIR, 'negative_local_shadow'), {
      packId: 'taint-flow-python-deserialization',
    })
    assert.ok(executedEntryPoints.includes('handle_local'), `Expected handle_local to execute: ${executedEntryPoints}`)
    assert.ok(
      executedEntryPoints.includes('handle_redeclare'),
      `Expected handle_redeclare to execute: ${executedEntryPoints}`
    )
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('produces identical SARIF findings regardless of Flask handler declaration order', async function () {
    this.timeout(60000)
    const header = [
      'import io',
      'import pickle',
      'import _pickle',
      'import dill',
      'import marshal',
      'import shelve',
      'import jsonpickle',
      'from flask import Flask, request',
      '',
      'app = Flask(__name__)',
      '',
    ].join('\n')
    const pickleHandler = [
      '@app.route("/pickle")',
      'def handle_pickle():',
      '    data = request.data',
      '    pickle.loads(data)',
      '    pickle.load(io.BytesIO(data))',
      '    return "ok"',
      '',
    ].join('\n')
    const othersHandler = [
      '@app.route("/others")',
      'def handle_others():',
      '    data = request.data',
      '    db_path = request.args.get("db_path")',
      '    _pickle.loads(data)',
      '    dill.load(io.BytesIO(data))',
      '    marshal.loads(data)',
      '    shelve.open(db_path)',
      '    jsonpickle.decode(data)',
      '    return "ok"',
      '',
    ].join('\n')

    const toRelativeSet = (sourceText: string, sarifResults: SarifResultLike[]): string[] => {
      const lines = sourceText.split('\n')
      const defLines = new Map<string, number>()
      lines.forEach((line, idx) => {
        const match = /^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line)
        if (match) defLines.set(match[1], idx + 1)
      })
      return sarifResults
        .map((r) => {
          const epName = r.entrypoint?.functionName ?? '<module>'
          const base = defLines.get(epName) ?? 0
          const sinkLine = r.locations?.[0]?.physicalLocation?.region?.startLine ?? -1
          const flowLines = getFlowLines(r)
          const sourceLine = flowLines[0] ?? -1
          return JSON.stringify({
            epName,
            sinkRule: r.sinkInfo?.sinkRule,
            cwe: r.sinkInfo?.sinkAttribute,
            relSink: sinkLine - base,
            relSource: sourceLine - base,
          })
        })
        .sort()
    }

    const srcA = `${header}\n${pickleHandler}\n${othersHandler}`
    const srcB = `${header}\n${othersHandler}\n${pickleHandler}`
    const resA = await scanDirectory(writeTempSingleFile('order_a.py', srcA), {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })
    const resB = await scanDirectory(writeTempSingleFile('order_b.py', srcB), {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })

    assert.strictEqual(resA.sarifResults.length, 7, summarize(resA.findings))
    assert.strictEqual(resB.sarifResults.length, 7, summarize(resB.findings))
    assert.deepStrictEqual(toRelativeSet(srcA, resA.sarifResults), toRelativeSet(srcB, resB.sarifResults))
  })

  it('respects explicit safe keyword options with positional *args while still flagging missing or unsafe options', async function () {
    this.timeout(60000)
    const safeDir = writeTempSingleFile(
      'pos_spread_safe.py',
      [
        'import io',
        'import yaml',
        'import torch',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        '@app.route("/safe-spread")',
        'def handle_safe_spread():',
        '    data = request.data',
        '    y_args = (data,)',
        '    yaml.load(*y_args, Loader=yaml.SafeLoader)',
        '    t_args = (io.BytesIO(data),)',
        '    torch.load(*t_args, weights_only=True)',
        '    return "ok"',
      ].join('\n')
    )
    const safeRes = await scanDirectory(safeDir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })
    assert.ok(safeRes.executedEntryPoints.includes('handle_safe_spread'))
    assert.strictEqual(safeRes.findings.length, 0, summarize(safeRes.findings))

    const unsafeDir = writeTempSingleFile(
      'pos_spread_unsafe.py',
      [
        'import io',
        'import yaml',
        'import torch',
        'from flask import Flask, request',
        '',
        'app = Flask(__name__)',
        '',
        '@app.route("/unsafe-spread")',
        'def handle_unsafe_spread():',
        '    data = request.data',
        '    y_args = (data,)',
        '    yaml.load(*y_args)',
        '    yaml.load(*y_args, Loader=yaml.UnsafeLoader)',
        '    t_args = (io.BytesIO(data),)',
        '    torch.load(*t_args)',
        '    torch.load(*t_args, weights_only=False)',
        '    return "ok"',
      ].join('\n')
    )
    const unsafeRes = await scanDirectory(unsafeDir, {
      packId: 'taint-flow-python-deserialization',
      cleanupSourceDir: true,
    })
    assert.strictEqual(unsafeRes.findings.length, 4, summarize(unsafeRes.findings))
    assertSarifResults(unsafeRes.sarifResults, [
      { uriSuffix: 'pos_spread_unsafe.py', line: 12, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'pos_spread_unsafe.py', line: 13, sinkRule: 'python.deserialization.yaml.load', sourceLine: 10 },
      { uriSuffix: 'pos_spread_unsafe.py', line: 15, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
      { uriSuffix: 'pos_spread_unsafe.py', line: 16, sinkRule: 'python.deserialization.torch.load', sourceLine: 10 },
    ])
  })

  it('resets rule config and sourceScope cleanly when the same checker instance runs twice', () => {
    const PythonUnsafeDeserializationChecker = require('../../src/checker/taint/python/python-unsafe-deserialization-checker')
    const checker = new PythonUnsafeDeserializationChecker({})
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

      checker.triggerAtStartOfAnalyze(makeAnalyzer())
      assert.ok(firstSourceScopeLen > 0, 'Expected default Python sources to be loaded')
      assert.strictEqual(checker.sourceScope.value.length, firstSourceScopeLen)
      assert.strictEqual(checker.checkerRuleConfigContent.sources?.TaintSource?.length ?? 0, firstTaintSourcesLen)
      assert.strictEqual(checker.entryPoints.length, firstEntryPointsLen)
    } finally {
      Config.entryPointMode = previousMode
      Config.maindir = previousMainDir
    }
  })
})

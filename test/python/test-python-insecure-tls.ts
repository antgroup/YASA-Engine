import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const PythonInsecureTlsChecker = require('../../src/checker/taint/python/python-insecure-tls-checker')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/tls')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface SarifFlowLocationLike {
  location?: {
    message?: { text?: string }
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: {
        startLine?: number
        snippet?: { text?: string }
      }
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

interface ExpectedSarifSpec {
  uriSuffix: string
  line: number
  sourceLine?: number
  sinkRule: string
  cwe: string
  entrypointName: string
}

interface ScanResult {
  registeredIds: string[]
  parsedFileCount: number
  sarifResults: SarifResultLike[]
  sarifExists: boolean
}

function copyFixtureToTemp(fixtureName: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-tls-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-tls-tmp-'))
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  return tmpDir
}

async function scanDirectory(sourceDir: string, expectSarif: boolean): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-tls-report-'))
  const prevMainDir = Config.maindir
  const prevMainDirPrefix = Config.maindirPrefix
  const prevReportDir = Config.reportDir
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevRuleConfigFile = Config.ruleConfigFile
  try {
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    Config.reportDir = reportDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    Config.ruleConfigFile = ''

    const analyzer = new PythonAnalyzer({
      checkerIds: [],
      checkerPackIds: ['taint-flow-python-insecure-tls'],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: '',
    }) as any

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    const sarifExists = fs.existsSync(sarifPath)
    if (expectSarif) {
      assert.strictEqual(sarifExists, true, `Expected SARIF report at ${sarifPath}`)
    }
    let sarifResults: SarifResultLike[] = []
    if (sarifExists) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      sarifResults = parsed.runs?.[0]?.results ?? []
    }
    const parsedFileCount = Object.keys(analyzer.topScope?.context?.files ?? {}).length
    return {
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      parsedFileCount,
      sarifResults,
      sarifExists,
    }
  } finally {
    Config.maindir = prevMainDir
    Config.maindirPrefix = prevMainDirPrefix
    Config.reportDir = prevReportDir
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.ruleConfigFile = prevRuleConfigFile
    fs.rmSync(reportDir, { recursive: true, force: true })
    fs.rmSync(sourceDir, { recursive: true, force: true })
  }
}

function getFlowEntries(result: SarifResultLike): Array<{ uri: string; line: number; msg: string; snippet: string }> {
  const locs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  return locs.map((loc) => ({
    uri: String(loc.location?.physicalLocation?.artifactLocation?.uri ?? ''),
    line: loc.location?.physicalLocation?.region?.startLine ?? -1,
    msg: String(loc.location?.message?.text ?? ''),
    snippet: String(loc.location?.physicalLocation?.region?.snippet?.text ?? ''),
  }))
}

function assertSarifMatches(actual: SarifResultLike[], expected: ExpectedSarifSpec[]): void {
  const summarize = (items: SarifResultLike[]) =>
    JSON.stringify(
      items.map((r) => ({
        line: r.locations?.[0]?.physicalLocation?.region?.startLine,
        rule: r.sinkInfo?.sinkRule,
        cwe: r.sinkInfo?.sinkAttribute,
        ep: r.entrypoint?.functionName,
        msg: r.message?.text,
      }))
    )
  assert.strictEqual(
    actual.length,
    expected.length,
    `SARIF count mismatch: got ${actual.length} (${summarize(actual)}), expected ${expected.length}`
  )
  const sortKey = (line: number, rule: string, ep: string) => `${String(line).padStart(5, '0')}|${rule}|${ep}`
  const sortedActual = [...actual].sort((a, b) =>
    sortKey(
      a.locations?.[0]?.physicalLocation?.region?.startLine ?? -1,
      String(a.sinkInfo?.sinkRule ?? ''),
      String(a.entrypoint?.functionName ?? '')
    ).localeCompare(
      sortKey(
        b.locations?.[0]?.physicalLocation?.region?.startLine ?? -1,
        String(b.sinkInfo?.sinkRule ?? ''),
        String(b.entrypoint?.functionName ?? '')
      )
    )
  )
  const sortedExpected = [...expected].sort((a, b) =>
    sortKey(a.line, a.sinkRule, a.entrypointName).localeCompare(sortKey(b.line, b.sinkRule, b.entrypointName))
  )

  for (let i = 0; i < sortedExpected.length; i++) {
    const res = sortedActual[i]
    const spec = sortedExpected[i]
    const physLoc = res.locations?.[0]?.physicalLocation
    assert.strictEqual(
      physLoc?.artifactLocation?.uri?.endsWith(spec.uriSuffix),
      true,
      `URI mismatch at index ${i}: got ${physLoc?.artifactLocation?.uri}, expected suffix ${spec.uriSuffix}`
    )
    assert.strictEqual(physLoc?.region?.startLine, spec.line, `Line mismatch for ${spec.entrypointName}`)
    assert.strictEqual(res.sinkInfo?.sinkRule, spec.sinkRule, `sinkRule mismatch at line ${spec.line}`)
    assert.deepStrictEqual(res.sinkInfo?.sinkAttribute, [spec.cwe], `CWE mismatch at line ${spec.line}`)
    assert.strictEqual(res.entrypoint?.functionName, spec.entrypointName, `Entrypoint mismatch at line ${spec.line}`)
    assert.ok(res.message?.text && res.message.text.includes(spec.cwe), `Message missing ${spec.cwe}`)

    const flow = getFlowEntries(res)
    assert.ok(flow.length >= 1, `Expected codeFlow locations at line ${spec.line}`)
    assert.strictEqual(flow[0].msg, 'Step 0', `Expected Step 0 at line ${spec.line}`)
    assert.strictEqual(flow[0].uri.endsWith(spec.uriSuffix), true, `Flow start URI mismatch at line ${spec.line}`)
    assert.strictEqual(
      flow[flow.length - 1].uri.endsWith(spec.uriSuffix),
      true,
      `Flow end URI mismatch at line ${spec.line}`
    )
    assert.strictEqual(flow[flow.length - 1].line, spec.line, `Flow end line mismatch at line ${spec.line}`)
    assert.ok(flow[flow.length - 1].snippet.includes('SINK:'), `Expected SINK: in flow end at line ${spec.line}`)
    if (spec.sourceLine !== undefined) {
      assert.ok(flow.length >= 2, `Expected >=2 codeFlow steps at line ${spec.line}, got ${JSON.stringify(flow)}`)
      assert.strictEqual(flow[0].line, spec.sourceLine, `Flow sourceLine mismatch at line ${spec.line}`)
      assert.ok(flow[0].snippet.includes('SOURCE:'), `Expected SOURCE: in flow start at line ${spec.line}`)
    }
  }
}

describe('Python insecure TLS/SSL checker (CWE-295 / CWE-327)', function () {
  this.timeout(120000)

  it('registers standalone pack without modifying default or inner packs', function () {
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>

    const tlsPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-insecure-tls')
    const defaultPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    const tlsChecker = checkerConfig.find((c) => c.checkerId === 'taint_flow_python_insecure_tls')

    assert.ok(tlsPack, 'Missing standalone taint-flow-python-insecure-tls pack')
    assert.ok(tlsChecker, 'Missing taint_flow_python_insecure_tls in checker-config.json')
    assert.deepStrictEqual(tlsPack?.checkerIds, ['taint_flow_python_insecure_tls', 'callgraph', 'sanitizer'])
    assert.strictEqual(defaultPack?.checkerIds.includes('taint_flow_python_insecure_tls'), false)
    assert.strictEqual(innerPack?.checkerIds.includes('taint_flow_python_insecure_tls'), false)
  })

  it('validates strict finite integer non-inverted 4-coord locations including same-line column inversion', function () {
    const ok = PythonInsecureTlsChecker.hasValidLoc
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 5, column: 2 }, end: { line: 5, column: 10 } }), true)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 5, column: 10 }, end: { line: 6, column: 0 } }), true)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 5, column: 10 }, end: { line: 5, column: 4 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 6, column: 0 }, end: { line: 5, column: 10 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 0, column: 0 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: '', start: { line: 1, column: 0 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok({ sourcefile: 'app.py', start: { line: 1, column: -1 }, end: { line: 1, column: 5 } }), false)
    assert.strictEqual(ok(undefined), false)
  })

  it('detects requests verify=False, verify=None inheritance, slot 13, dict mutations, and duplicate-kw conflicts', async function () {
    const res = await scanDirectory(copyFixtureToTemp('requests_cases.py'), true)
    assert.ok(res.registeredIds.includes('taint_flow_python_insecure_tls'))
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'requests_cases.py', line: 5, sourceLine: 5, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_direct_false' },
      { uriSuffix: 'requests_cases.py', line: 10, sourceLine: 10, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_local_var' },
      { uriSuffix: 'requests_cases.py', line: 15, sourceLine: 15, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_dict_kwargs' },
      { uriSuffix: 'requests_cases.py', line: 21, sourceLine: 20, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_attr' },
      { uriSuffix: 'requests_cases.py', line: 27, sourceLine: 26, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_verify_none_inherits' },
      { uriSuffix: 'requests_cases.py', line: 33, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_remutated_after_get' },
      { uriSuffix: 'requests_cases.py', line: 39, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_request_pos13' },
      { uriSuffix: 'requests_cases.py', line: 43, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_chained_session' },
      { uriSuffix: 'requests_cases.py', line: 48, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_unconsumed_session' },
      { uriSuffix: 'requests_cases.py', line: 55, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_attr_vs_str_var_collision' },
      { uriSuffix: 'requests_cases.py', line: 64, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_dict_update_and_alias_detach' },
      { uriSuffix: 'requests_cases.py', line: 70, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_const_key_dict' },
      { uriSuffix: 'requests_cases.py', line: 132, sourceLine: 131, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_indirect_none_var_inherits' },
      { uriSuffix: 'requests_cases.py', line: 140, sourceLine: 139, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_indirect_none_kwargs_inherits' },
      { uriSuffix: 'requests_cases.py', line: 151, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_chained_session_request_pos13' },
      { uriSuffix: 'requests_cases.py', line: 159, sourceLine: 158, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_double_disable' },
      { uriSuffix: 'requests_cases.py', line: 161, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_double_disable' },
    ])
  })

  it('detects httpx verify=False, with Client, and inline SSLContext without checking Client.get', async function () {
    const res = await scanDirectory(copyFixtureToTemp('httpx_cases.py'), true)
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'httpx_cases.py', line: 6, sinkRule: 'python.tls.httpx.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_get_false' },
      { uriSuffix: 'httpx_cases.py', line: 10, sinkRule: 'python.tls.httpx.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_stream_false' },
      { uriSuffix: 'httpx_cases.py', line: 14, sinkRule: 'python.tls.httpx.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_with_client_false' },
      { uriSuffix: 'httpx_cases.py', line: 20, sourceLine: 19, sinkRule: 'python.tls.httpx.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_async_client_unsafe_ctx' },
      { uriSuffix: 'httpx_cases.py', line: 24, sinkRule: 'python.tls.httpx.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_client_inline_unverified_ctx' },
    ])
  })

  it('detects aiohttp async sessions, legacy ssl_context, and skips conflicting ssl/verify_ssl args', async function () {
    const res = await scanDirectory(copyFixtureToTemp('aiohttp_cases.py'), true)
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'aiohttp_cases.py', line: 6, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 10, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_verify_ssl_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 15, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_get_ssl_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 20, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_post_verify_ssl_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 27, sourceLine: 26, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_session_with_unsafe_ctx_connector' },
      { uriSuffix: 'aiohttp_cases.py', line: 33, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_inline_unsafe_connector' },
      { uriSuffix: 'aiohttp_cases.py', line: 39, sourceLine: 38, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_legacy_ssl_context' },
      { uriSuffix: 'aiohttp_cases.py', line: 43, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_false_verify_true' },
      { uriSuffix: 'aiohttp_cases.py', line: 47, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_true_verify_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 51, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_none_verify_false' },
      { uriSuffix: 'aiohttp_cases.py', line: 55, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_false_ctx_none' },
      { uriSuffix: 'aiohttp_cases.py', line: 60, sourceLine: 59, sinkRule: 'python.tls.aiohttp.ssl_disabled', cwe: 'CWE-295', entrypointName: 'tp_connector_ssl_true_unsafe_ctx' },
    ])
  })

  it('detects urllib3 cert_reqs=CERT_NONE string, ssl.CERT_NONE, and HTTPSConnectionPool slot 11', async function () {
    const res = await scanDirectory(copyFixtureToTemp('urllib3_cases.py'), true)
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'urllib3_cases.py', line: 6, sinkRule: 'python.tls.urllib3.cert_reqs_none', cwe: 'CWE-295', entrypointName: 'tp_pool_manager_str' },
      { uriSuffix: 'urllib3_cases.py', line: 10, sinkRule: 'python.tls.urllib3.cert_reqs_none', cwe: 'CWE-295', entrypointName: 'tp_https_pool_ssl_const' },
      { uriSuffix: 'urllib3_cases.py', line: 15, sinkRule: 'python.tls.urllib3.cert_reqs_none', cwe: 'CWE-295', entrypointName: 'tp_pool_manager_var' },
      { uriSuffix: 'urllib3_cases.py', line: 19, sinkRule: 'python.tls.urllib3.cert_reqs_none', cwe: 'CWE-295', entrypointName: 'tp_https_pool_pos11' },
    ])
  })

  it('aligns with CPython 3.12 SSLContext state machine, PROTOCOL_SSLv23 == PROTOCOL_TLS, and split weak protocols', async function () {
    const res = await scanDirectory(copyFixtureToTemp('ssl_urllib_cases.py'), true)
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'ssl_urllib_cases.py', line: 7, sourceLine: 6, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_unverified_urlopen' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 11, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_inline_unverified_urlopen' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 18, sourceLine: 17, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_mutated_ctx_urlopen' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 24, sourceLine: 22, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_mutated_ctx_unconsumed' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 33, sourceLine: 30, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_partial_restore_verify_mode_only' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 41, sourceLine: 40, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_ssl_dual_alias' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 45, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_global_https_disable' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 49, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_proto_sslv2' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 49, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_sslv2' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 53, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_proto_sslv3' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 53, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_sslv3' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 57, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_proto_tlsv1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 57, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_tlsv1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 61, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_proto_tlsv1_1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 61, sinkRule: 'python.tls.ssl.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_tlsv1_1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 65, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_wrap_socket_tlsv1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 69, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_wrap_socket_pos5' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 74, sourceLine: 73, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_sslv23_unverified' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 79, sourceLine: 78, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_proto_tls_unverified' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 84, sourceLine: 83, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_weak_min_tlsv1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 90, sourceLine: 89, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_weak_min_tlsv1_1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 96, sourceLine: 95, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_weak_min_sslv3' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 168, sourceLine: 167, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_server_weak_min_version' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 198, sourceLine: 195, sinkRule: 'python.tls.ssl.weak_protocol', cwe: 'CWE-327', entrypointName: 'tp_server_disable_and_weak_tlsv1' },
      { uriSuffix: 'ssl_urllib_cases.py', line: 206, sourceLine: 205, sinkRule: 'python.tls.urllib.unverified_context', cwe: 'CWE-295', entrypointName: 'tp_client_legal_order_disable' },
    ])
  })

  it('handles unreachable code, non-throwing try, return throw snapshots, ternary expr, and conditional session alias', async function () {
    const res = await scanDirectory(copyFixtureToTemp('control_flow_cases.py'), true)
    assertSarifMatches(res.sarifResults, [
      { uriSuffix: 'control_flow_cases.py', line: 11, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_branch_merge_flag' },
      { uriSuffix: 'control_flow_cases.py', line: 40, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_try_return_expr_may_throw' },
      { uriSuffix: 'control_flow_cases.py', line: 45, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_ternary_verify_flag' },
      { uriSuffix: 'control_flow_cases.py', line: 50, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_loop_call' },
      { uriSuffix: 'control_flow_cases.py', line: 59, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_try_except_opts' },
      { uriSuffix: 'control_flow_cases.py', line: 80, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_try_nested_def_isolation' },
      { uriSuffix: 'control_flow_cases.py', line: 91, sourceLine: 90, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_conditional_session_alias' },
      { uriSuffix: 'control_flow_cases.py', line: 92, sourceLine: 90, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_conditional_session_alias' },
      { uriSuffix: 'control_flow_cases.py', line: 120, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_nested_try_finally_propagates' },
      { uriSuffix: 'control_flow_cases.py', line: 132, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_nested_typed_except_unmatched' },
      { uriSuffix: 'control_flow_cases.py', line: 157, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_nested_cond_return_outer_finally' },
      { uriSuffix: 'control_flow_cases.py', line: 179, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_cond_init_var_may_throw_unbound' },
      { uriSuffix: 'control_flow_cases.py', line: 201, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_except_cond_return_same_finally' },
      { uriSuffix: 'control_flow_cases.py', line: 212, sinkRule: 'python.tls.requests.verify_disabled', cwe: 'CWE-295', entrypointName: 'tp_except_throw_same_finally' },
    ])
  })

  it('suppresses false positives for unrelated APIs, rebinds, and sibling shadows with non-empty scan verification', async function () {
    const unrelated = await scanDirectory(copyFixtureToTemp('negative_shadow_and_unrelated.py'), false)
    assert.ok(unrelated.registeredIds.includes('taint_flow_python_insecure_tls'))
    assert.ok(unrelated.parsedFileCount >= 1)
    assert.strictEqual(unrelated.sarifResults.length, 0)

    const rebound = await scanDirectory(copyFixtureToTemp('negative_rebind_shadow.py'), false)
    assert.ok(rebound.registeredIds.includes('taint_flow_python_insecure_tls'))
    assert.ok(rebound.parsedFileCount >= 1)
    assert.strictEqual(rebound.sarifResults.length, 0)

    const mixedShadow = await scanDirectory(
      writeTempFiles({
        'requests.py': 'def get(url, verify=True):\n    return (url, verify)\n',
        'app.py': 'import requests\nimport httpx\n\ndef fetch(url):\n    requests.get(url, verify=False)\n    return httpx.get(url, verify=False)\n',
      }),
      true
    )
    assert.ok(mixedShadow.registeredIds.includes('taint_flow_python_insecure_tls'))
    assert.ok(mixedShadow.parsedFileCount >= 2)
    assertSarifMatches(mixedShadow.sarifResults, [
      {
        uriSuffix: 'app.py',
        line: 6,
        sinkRule: 'python.tls.httpx.verify_disabled',
        cwe: 'CWE-295',
        entrypointName: 'fetch',
      },
    ])

    const shadowCases = [
      {
        'ssl.py': 'def _create_unverified_context():\n    return object()\n',
        'app.py': 'import ssl\n\ndef make():\n    return ssl._create_unverified_context()\n',
      },
      {
        'httpx.py': 'def get(url, verify=True):\n    return (url, verify)\n',
        'app.py': 'import httpx\n\ndef fetch(url):\n    return httpx.get(url, verify=False)\n',
      },
      {
        'urllib3/__init__.py': 'def PoolManager(cert_reqs=None):\n    return cert_reqs\n',
        'app.py': 'import urllib3\n\ndef mk():\n    return urllib3.PoolManager(cert_reqs="CERT_NONE")\n',
      },
    ]
    for (const files of shadowCases) {
      const res = await scanDirectory(writeTempFiles(files), false)
      assert.ok(res.registeredIds.includes('taint_flow_python_insecure_tls'))
      assert.ok(res.parsedFileCount >= 2)
      assert.strictEqual(res.sarifResults.length, 0)
    }
  })

  it('produces identical deduplicated results across double triggerAtStartOfAnalyze invocations on one checker instance', function () {
    const findings: any[] = []
    const resultManager = {
      findings: {} as Record<string, any[]>,
      dedupIndex: {} as Record<string, any[]>,
      newFinding(f: any, strategyId: string) {
        findings.push(f)
        this.findings[strategyId] = [...(this.findings[strategyId] ?? []), f]
      },
    }
    const checker = new PythonInsecureTlsChecker(resultManager)
    const fakeAnalyzer = {
      topScope: { context: { files: { 'double_init.py': 'u1' }, modules: {} } },
      symbolTable: new Map([
        [
          'u1',
          {
            astNode: {
              type: 'CompileUnit',
              body: [
                {
                  type: 'VariableDeclaration',
                  id: { name: 'requests' },
                  init: { type: 'ImportExpression', imported: { name: 'requests' }, from: null },
                },
                {
                  type: 'ExpressionStatement',
                  expression: {
                    type: 'CallExpression',
                    callee: {
                      type: 'MemberAccess',
                      object: { type: 'Identifier', name: 'requests' },
                      property: { type: 'Identifier', name: 'get' },
                    },
                    arguments: [
                      { type: 'Literal', value: 'https://example.com', literalType: 'string' },
                      {
                        type: 'VariableDeclaration',
                        id: { name: 'verify' },
                        init: { type: 'Literal', value: false, literalType: 'boolean' },
                      },
                    ],
                    loc: { sourcefile: 'double_init.py', start: { line: 2, column: 0 }, end: { line: 2, column: 45 } },
                  },
                },
              ],
            },
          },
        ],
      ]),
    }
    checker.triggerAtStartOfAnalyze(fakeAnalyzer)
    const firstCount = findings.length
    checker.triggerAtStartOfAnalyze(fakeAnalyzer)
    assert.strictEqual(firstCount, 1)
    assert.strictEqual(findings.length, 1)
  })
})

import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { before, describe, it } from 'mocha'

const _ = require('lodash')
const config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4GO_BIN = path.join(REPO_ROOT, 'deps/uast4go/uast4go')
const UAST4PY_BIN = path.join(REPO_ROOT, 'deps/uast4py/uast4py')
const GO_RULES_PATH = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_go.json')
const GO_REAL_SINKS_PATH = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_go_for_real_sinks.json')
const PYTHON_RULES_PATH = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python.json')

interface SanitizerRule {
  id: string
  sanitizerType: string
  sanitizerScenario: string
  calleeType?: string
  fsig?: string
  args?: string[]
}

interface SinkRule {
  args?: string[]
  attribute?: string | string[]
  calleeType?: string
  fsig?: string
  fregex?: string
  sanitizerIds?: string[]
  kind?: string
}

interface RuleConfigEntry {
  checkerIds: string[]
  sources?: Record<string, any[]>
  sanitizers?: SanitizerRule[]
  sinks?: {
    FuncCallTaintSink?: SinkRule[]
  }
  entrypoints?: any[]
}

interface SarifResult {
  entrypoint?: { functionName?: string }
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
  matchedSanitizerTags?: string
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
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

function runYasaScan(
  language: 'golang' | 'python',
  tmpDir: string,
  ruleFile: string,
  reportDir: string,
  checkerIds: string,
  entryPointMode?: string
): SarifResult[] {
  const cliArgs = [
    'src/main.ts',
    '--sourcePath', tmpDir,
    '--language', language,
    '--checkerIds', checkerIds,
    '--ruleConfigFile', ruleFile,
    '--uastSDKPath', path.join(REPO_ROOT, 'deps'),
    '--maindirPrefix', tmpDir,
    '--report', reportDir,
  ]
  if (entryPointMode) {
    cliArgs.push('--entryPointMode', entryPointMode)
  }
  execFileSync(path.join(REPO_ROOT, 'node_modules/.bin/tsx'), cliArgs, {
    cwd: REPO_ROOT,
    stdio: 'pipe',
  })
  const sarifFile = fs.existsSync(reportDir)
    ? fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
    : undefined
  if (!sarifFile) {
    return []
  }
  const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
  return (sarif.runs?.[0]?.results || []) as SarifResult[]
}

function extractLineRangeMap(source: string, funcNames: string[]): Map<string, [number, number]> {
  const lines = source.split('\n')
  const ranges = new Map<string, [number, number]>()
  for (const fn of funcNames) {
    const startIdx = lines.findIndex((l) => l.startsWith(`func ${fn}(`))
    assert.ok(startIdx >= 0, `missing test function ${fn}`)
    if (lines[startIdx].includes('}')) {
      ranges.set(fn, [startIdx + 1, startIdx + 1])
      continue
    }
    let endIdx = startIdx + 1
    while (endIdx < lines.length && !lines[endIdx].startsWith('}')) endIdx++
    ranges.set(fn, [startIdx + 1, endIdx + 1])
  }
  return ranges
}

function resultsForFunction(results: SarifResult[], range: [number, number]): SarifResult[] {
  const [start, end] = range
  return results.filter((r) => {
    const ln = r.locations?.[0]?.physicalLocation?.region?.startLine
    return typeof ln === 'number' && ln >= start && ln <= end
  })
}

function parseSanitizerIds(result: SarifResult): string[] {
  if (!result.matchedSanitizerTags) return []
  const parsed = JSON.parse(result.matchedSanitizerTags) as Array<{ id?: string }>
  return parsed.map((item) => item.id).filter((id): id is string => typeof id === 'string')
}

const EXPECTED_PYTHON_SANITIZERS: Array<{ id: string; fsig: string; args: string[] }> = [
  { id: 'PYTHON_SANITIZER_SHLEX_QUOTE', fsig: 'shlex.quote', args: ['0'] },
  { id: 'PYTHON_SANITIZER_HTML_ESCAPE', fsig: 'html.escape', args: ['0'] },
  { id: 'PYTHON_SANITIZER_MARKUPSAFE_ESCAPE', fsig: 'markupsafe.escape', args: ['0'] },
  { id: 'PYTHON_SANITIZER_INT', fsig: 'int', args: ['0'] },
  { id: 'PYTHON_SANITIZER_FLOAT', fsig: 'float', args: ['0'] },
  { id: 'PYTHON_SANITIZER_BOOL', fsig: 'bool', args: ['0'] },
  { id: 'PYTHON_SANITIZER_OS_PATH_BASENAME', fsig: 'os.path.basename', args: ['0'] },
  { id: 'PYTHON_SANITIZER_URLLIB_PARSE_QUOTE', fsig: 'urllib.parse.quote', args: ['0'] },
  { id: 'PYTHON_SANITIZER_URLLIB_PARSE_QUOTE_PLUS', fsig: 'urllib.parse.quote_plus', args: ['0'] },
  { id: 'PYTHON_SANITIZER_LDAP3_ESCAPE_FILTER', fsig: 'ldap3.utils.conv.escape_filter_chars', args: ['0'] },
]

const REQUIRED_NEW_PYTHON_SINKS: Array<[string, string]> = [
  ['requests.put', 'PythonSSRF'],
  ['requests.delete', 'PythonSSRF'],
  ['requests.patch', 'PythonSSRF'],
  ['requests.head', 'PythonSSRF'],
  ['requests.request', 'PythonSSRF'],
  ['httpx.get', 'PythonSSRF'],
  ['httpx.post', 'PythonSSRF'],
  ['httpx.Client.request', 'PythonSSRF'],
  ['aiohttp.ClientSession.get', 'PythonSSRF'],
  ['aiohttp.ClientSession.request', 'PythonSSRF'],
  ['xml.etree.ElementTree.fromstring', 'PythonXXE'],
  ['xml.etree.ElementTree.parse', 'PythonXXE'],
  ['lxml.etree.fromstring', 'PythonXXE'],
  ['lxml.etree.parse', 'PythonXXE'],
  ['xml.dom.minidom.parseString', 'PythonXXE'],
  ['pickle.load', 'PythonDeserialization'],
  ['yaml.unsafe_load', 'PythonDeserialization'],
  ['marshal.loads', 'PythonDeserialization'],
  ['flask.render_template_string', 'PythonTemplateInjection'],
  ['jinja2.Template', 'PythonTemplateInjection'],
  ['jinja2.Environment.from_string', 'PythonTemplateInjection'],
  ['subprocess.check_output', 'PythonCommandExec'],
  ['subprocess.check_call', 'PythonCommandExec'],
  ['shutil.rmtree', 'PythonPathTraversal'],
  ['os.unlink', 'PythonPathTraversal'],
  ['tarfile.open', 'PythonPathTraversal'],
  ['ldap3.Connection.search', 'PythonLdapInjection'],
]

describe('RuleConfig Go & Python sinks, sources, and sanitizers', () => {
  it('validates JSON schema, fregex compilation, sanitizer referential integrity, and Go rule synchronization', () => {
    const files: Array<{ name: string; filePath: string }> = [
      { name: 'rule_config_go.json', filePath: GO_RULES_PATH },
      { name: 'rule_config_go_for_real_sinks.json', filePath: GO_REAL_SINKS_PATH },
      { name: 'rule_config_python.json', filePath: PYTHON_RULES_PATH },
    ]

    const loaded = new Map<string, RuleConfigEntry>()
    for (const { name, filePath } of files) {
      const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as RuleConfigEntry[]
      assert.ok(Array.isArray(parsed) && parsed.length >= 1, `${name} must be a non-empty JSON array`)
      const entry = parsed[0]
      loaded.set(name, entry)

      assert.ok(Array.isArray(entry.checkerIds) && entry.checkerIds.length > 0, `${name} must declare checkerIds`)
      assert.ok(Array.isArray(entry.sanitizers) && entry.sanitizers.length > 0, `${name} must define sanitizers`)

      const sanitizerIds = new Set<string>()
      for (const san of entry.sanitizers!) {
        assert.ok(san.id && typeof san.id === 'string', `${name}: sanitizer missing id`)
        assert.ok(!sanitizerIds.has(san.id), `${name}: duplicate sanitizer id ${san.id}`)
        sanitizerIds.add(san.id)
        assert.strictEqual(san.sanitizerType, 'FunctionCallSanitizer', `${name}: unexpected sanitizerType on ${san.id}`)
        assert.strictEqual(
          san.sanitizerScenario,
          'SANITIZER.FILTER_BY_FUNCTIONCALL',
          `${name}: unexpected sanitizerScenario on ${san.id}`
        )
        assert.ok(san.fsig && typeof san.fsig === 'string', `${name}: sanitizer ${san.id} missing fsig`)
      }

      const sinks = entry.sinks?.FuncCallTaintSink || []
      assert.ok(sinks.length > 0, `${name} must define FuncCallTaintSink rules`)
      for (const sink of sinks) {
        if (sink.fregex) {
          assert.doesNotThrow(() => new RegExp(sink.fregex!, 'g'), `${name}: invalid fregex ${sink.fregex}`)
        }
        if (Array.isArray(sink.sanitizerIds)) {
          for (const sid of sink.sanitizerIds) {
            assert.ok(sanitizerIds.has(sid), `${name}: sink ${sink.fsig || sink.fregex} references unknown sanitizerId ${sid}`)
          }
        }
      }
    }

    // Verify zero duplicate signatures among the newly added Go sinks and synchronization across Go configs
    const goMain = loaded.get('rule_config_go.json')!
    const goReal = loaded.get('rule_config_go_for_real_sinks.json')!

    const goMainSanIds = new Set(goMain.sanitizers!.map((s) => s.id))
    const goRealSanIds = new Set(goReal.sanitizers!.map((s) => s.id))
    assert.deepStrictEqual(goMainSanIds, goRealSanIds, 'Go sanitizer IDs should stay synchronized across both Go configs')
    assert.strictEqual(goMainSanIds.size, 12)

    // Verify *sqlx.DB::Select FuncCallArgTaintSource only taints dest arg 0 (never query/bind args)
    const sqlxSelectSource = (goMain.sources?.FuncCallArgTaintSource || []).find(
      (s: any) => s.calleeType === '*sqlx.DB' && s.fsig === 'Select'
    )
    assert.ok(sqlxSelectSource, 'rule_config_go.json should define *sqlx.DB::Select arg source')
    assert.deepStrictEqual(sqlxSelectSource.args, ['0'], '*sqlx.DB::Select arg source must only taint arg 0 (&dst)')

    const sinkKey = (s: SinkRule) => `${s.calleeType || ''}::${s.fsig || s.fregex}::${Array.isArray(s.attribute) ? s.attribute.join(',') : s.attribute}`
    const requiredNewGoSinks: Array<[string, string, string]> = [
      ['os', 'Symlink', 'GoPathTraversal'],
      ['os', 'Link', 'GoPathTraversal'],
      ['os', 'Chmod', 'GoPathTraversal'],
      ['os', 'Chown', 'GoPathTraversal'],
      ['os', 'MkdirAll', 'GoPathTraversal'],
      ['os', 'Truncate', 'GoPathTraversal'],
      ['*sqlx.DB', 'Queryx', 'GoSqlInjection'],
      ['*sqlx.DB', 'QueryRowx', 'GoSqlInjection'],
      ['*sqlx.DB', 'Select', 'GoSqlInjection'],
      ['*sqlx.DB', 'Get', 'GoSqlInjection'],
      ['*sqlx.DB', 'Exec', 'GoSqlInjection'],
      ['*sqlx.DB', 'MustExec', 'GoSqlInjection'],
      ['*sqlx.DB', 'NamedQuery', 'GoSqlInjection'],
      ['*sqlx.DB', 'NamedExec', 'GoSqlInjection'],
      ['*sqlx.Tx', 'Queryx', 'GoSqlInjection'],
      ['*sqlx.Tx', 'MustExec', 'GoSqlInjection'],
      ['*bun.DB', 'NewRaw', 'GoSqlInjection'],
      ['*bun.Tx', 'NewRaw', 'GoSqlInjection'],
      ['*pgx.Conn', 'Query', 'GoSqlInjection'],
      ['*pgx.Conn', 'Exec', 'GoSqlInjection'],
      ['*pgxpool.Pool', 'Query', 'GoSqlInjection'],
      ['*pgxpool.Pool', 'Exec', 'GoSqlInjection'],
      ['encoding/gob', 'NewDecoder', 'GoDeserializationGadget'],
      ['', 'yaml.Unmarshal', 'GoDeserializationGadget'],
      ['', 'yaml.NewDecoder', 'GoDeserializationGadget'],
      ['', 'ldap.NewSearchRequest', 'GoLdapInjection'],
      ['*ldap.Conn', 'Search', 'GoLdapInjection'],
      ['plugin', 'Open', 'GoCodeExecution'],
      ['*redis.Client', 'Eval', 'GoCodeExecution'],
      ['*resty.Request', 'Get', 'GoSSRF'],
      ['*resty.Request', 'Post', 'GoSSRF'],
      ['', 'fasthttp.Get', 'GoSSRF'],
      ['', 'fasthttp.Post', 'GoSSRF'],
    ]

    const expectedSqlTemplateArgIndex: Record<string, string[]> = {
      Select: ['1'],
      Get: ['1'],
      Queryx: ['0'],
      QueryRowx: ['0'],
      Exec: ['0'],
      MustExec: ['0'],
      NamedQuery: ['0'],
      NamedExec: ['0'],
    }

    for (const [name, entry] of [
      ['rule_config_go.json', goMain],
      ['rule_config_go_for_real_sinks.json', goReal],
    ] as const) {
      const counts = new Map<string, number>()
      for (const s of entry.sinks!.FuncCallTaintSink!) {
        const k = sinkKey(s)
        counts.set(k, (counts.get(k) || 0) + 1)

        if ((s.calleeType === '*DB' || s.calleeType === '*sqlx.DB') && s.fsig && s.fsig in expectedSqlTemplateArgIndex) {
          assert.deepStrictEqual(
            s.args,
            expectedSqlTemplateArgIndex[s.fsig],
            `${name}: ${s.calleeType}::${s.fsig} must target SQL template arg ${JSON.stringify(expectedSqlTemplateArgIndex[s.fsig])}, got ${JSON.stringify(s.args)}`
          )
        }
      }
      for (const [ct, fsig, attr] of requiredNewGoSinks) {
        const k = `${ct}::${fsig}::${attr}`
        assert.strictEqual(counts.get(k), 1, `${name}: expected exactly 1 entry for ${k}, got ${counts.get(k) || 0}`)
      }
    }

    // Verify Python new sinks have zero duplicates and SSTI sinks do NOT bind HTML escaping sanitizers
    const pyEntry = loaded.get('rule_config_python.json')!
    assert.strictEqual(pyEntry.sanitizers!.length, EXPECTED_PYTHON_SANITIZERS.length)
    const pyCounts = new Map<string, number>()
    for (const s of pyEntry.sinks!.FuncCallTaintSink!) {
      const k = sinkKey(s)
      pyCounts.set(k, (pyCounts.get(k) || 0) + 1)
    }
    for (const [fsig, attr] of REQUIRED_NEW_PYTHON_SINKS) {
      const k = `::${fsig}::${attr}`
      assert.strictEqual(pyCounts.get(k), 1, `rule_config_python.json: expected exactly 1 entry for ${k}`)
    }

    const sstiSinks = ['flask.render_template_string', 'jinja2.Template', 'jinja2.Environment.from_string']
    for (const fsig of sstiSinks) {
      const rule = pyEntry.sinks!.FuncCallTaintSink!.find(
        (s) => s.fsig === fsig && s.attribute === 'PythonTemplateInjection'
      )
      assert.ok(rule, `missing PythonTemplateInjection sink ${fsig}`)
      assert.deepStrictEqual(
        rule!.sanitizerIds,
        ['PYTHON_SANITIZER_INT', 'PYTHON_SANITIZER_FLOAT', 'PYTHON_SANITIZER_BOOL'],
        `${fsig} must only allow strict numeric/bool sanitizers, never html/markupsafe escape`
      )
    }
  })

  it('loads rule_config_python.json via real BasicRuleHandler.initRules() and SanitizerChecker without mocks', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-ruleconfig-load-'))
    const tmpRuleFile = path.join(tmpDir, 'rule_config_python.json')
    fs.copyFileSync(PYTHON_RULES_PATH, tmpRuleFile)

    const origConfig = snapshotConfig()
    const origPreprocessReady = BasicRuleHandler.getPreprocessReady()
    const origRules = _.cloneDeep(BasicRuleHandler.getRules())
    const origSanitizerMap = SanitizerChecker.sanitizerMap
    const origMatchCache = SanitizerChecker.matchSanitizerResultMap

    try {
      config.ruleConfigFile = tmpRuleFile
      BasicRuleHandler.initRules()
      BasicRuleHandler.setPreprocessReady(true)
      SanitizerChecker.sanitizerMap = undefined
      SanitizerChecker.matchSanitizerResultMap = new Map()

      const loadedRules = BasicRuleHandler.getRules() as RuleConfigEntry[]
      assert.ok(Array.isArray(loadedRules) && loadedRules.length === 1, 'BasicRuleHandler should load 1 Python rule config entry')

      const loadedSanitizers = SanitizerChecker.findAllSanitizers() as SanitizerRule[]
      assert.strictEqual(
        loadedSanitizers.length,
        EXPECTED_PYTHON_SANITIZERS.length,
        'SanitizerChecker should load all 10 Python sanitizers from config.ruleConfigFile'
      )

      const loadedById = new Map(loadedSanitizers.map((s) => [s.id, s]))
      for (const expected of EXPECTED_PYTHON_SANITIZERS) {
        const actual = loadedById.get(expected.id)
        assert.ok(actual, `SanitizerChecker did not load ${expected.id}`)
        assert.strictEqual(actual!.sanitizerType, 'FunctionCallSanitizer')
        assert.strictEqual(actual!.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
        assert.strictEqual(actual!.fsig, expected.fsig)
        assert.deepStrictEqual(actual!.args, expected.args)
      }

      const pySinks = loadedRules[0].sinks?.FuncCallTaintSink || []
      const presentSinkKeys = new Set(
        pySinks.map((s) => `${s.fsig || s.fregex}::${Array.isArray(s.attribute) ? s.attribute.join(',') : s.attribute}`)
      )
      for (const [fsig, attr] of REQUIRED_NEW_PYTHON_SINKS) {
        assert.ok(
          presentSinkKeys.has(`${fsig}::${attr}`),
          `BasicRuleHandler did not load Python sink ${fsig} (${attr})`
        )
      }

      for (const sink of pySinks) {
        if (sink.fregex) {
          assert.doesNotThrow(() => new RegExp(sink.fregex!, 'g'), `invalid fregex in loaded Python rule: ${sink.fregex}`)
        }
        if (Array.isArray(sink.sanitizerIds) && sink.sanitizerIds.length > 0) {
          const resolved = SanitizerChecker.findSanitizerByIds(sink.sanitizerIds) as SanitizerRule[]
          assert.strictEqual(
            resolved.length,
            sink.sanitizerIds.length,
            `Python sink ${sink.fsig || sink.fregex} has unresolved sanitizerIds`
          )
        }
      }

      for (const sstiFsig of ['flask.render_template_string', 'jinja2.Template', 'jinja2.Environment.from_string']) {
        const sink = pySinks.find((s) => s.fsig === sstiFsig && s.attribute === 'PythonTemplateInjection')
        assert.ok(sink, `loaded Python rules missing ${sstiFsig}`)
        const resolvedIds = (SanitizerChecker.findSanitizerByIds(sink!.sanitizerIds || []) as SanitizerRule[]).map((s) => s.id)
        assert.deepStrictEqual(resolvedIds, ['PYTHON_SANITIZER_INT', 'PYTHON_SANITIZER_FLOAT', 'PYTHON_SANITIZER_BOOL'])
        assert.ok(!resolvedIds.includes('PYTHON_SANITIZER_HTML_ESCAPE'))
        assert.ok(!resolvedIds.includes('PYTHON_SANITIZER_MARKUPSAFE_ESCAPE'))
      }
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
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  describe('Go uast4go end-to-end verification', () => {
    before(function () {
      if (!fs.existsSync(UAST4GO_BIN)) {
        this.skip()
      }
    })

    it('end-to-end rule_config_go.json detects all added Go sources/sinks, tags all 12 sanitizers, and has zero FPs on constants and parameterized SQL queries', function () {
      this.timeout(45000)
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-ruleconfig-e2e-'))
      try {
        fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/ruleconfige2e\n\ngo 1.22\n')
        const cases = `package main

import (
	"encoding/gob"
	"fmt"
	"html"
	htpl "html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"plugin"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-resty/resty/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jmoiron/sqlx"
	"github.com/nats-io/nats.go"
	"github.com/redis/go-redis/v9"
	"github.com/uptrace/bun"
	"github.com/valyala/fasthttp"
	"gopkg.in/yaml.v3"
)

func SrcChiUrlParam(r *http.Request) { os.Chmod(chi.URLParam(r, "path"), 0644) }
func SrcNatsData(msg *nats.Msg) { os.Chmod(string(msg.Data), 0644) }
func SrcNatsSubject(msg *nats.Msg) { os.Chmod(msg.Subject, 0644) }

func PathSymlinkArg0(r *http.Request) { os.Symlink(r.FormValue("old"), "/tmp/link") }
func PathSymlinkArg1(r *http.Request) { os.Symlink("/tmp/orig", r.FormValue("new")) }
func PathLink(r *http.Request) { os.Link(r.FormValue("old"), "/tmp/hard") }
func PathChmod(r *http.Request) { os.Chmod(r.FormValue("p"), 0600) }
func PathChown(r *http.Request) { os.Chown(r.FormValue("p"), 0, 0) }
func PathMkdirAll(r *http.Request) { os.MkdirAll(r.FormValue("p"), 0755) }
func PathTruncate(r *http.Request) { os.Truncate(r.FormValue("p"), 0) }

func SqlxQueryx(db *sqlx.DB, r *http.Request) { db.Queryx(r.FormValue("q")) }
func SqlxQueryRowx(db *sqlx.DB, r *http.Request) { db.QueryRowx(r.FormValue("q")) }
func SqlxSelect(db *sqlx.DB, r *http.Request) { var dst []string; db.Select(&dst, r.FormValue("q")) }
func SqlxGet(db *sqlx.DB, r *http.Request) { var dst string; db.Get(&dst, r.FormValue("q")) }
func SqlxExec(db *sqlx.DB, r *http.Request) { db.Exec(r.FormValue("q")) }
func SqlxMustExec(db *sqlx.DB, r *http.Request) { db.MustExec(r.FormValue("q")) }
func SqlxNamedQuery(db *sqlx.DB, r *http.Request) { db.NamedQuery(r.FormValue("q"), nil) }
func SqlxNamedExec(db *sqlx.DB, r *http.Request) { db.NamedExec(r.FormValue("q"), nil) }
func SqlxTxQueryx(tx *sqlx.Tx, r *http.Request) { tx.Queryx(r.FormValue("q")) }
func SqlxTxMustExec(tx *sqlx.Tx, r *http.Request) { tx.MustExec(r.FormValue("q")) }
func BunDbNewRaw(db *bun.DB, r *http.Request) { db.NewRaw(r.FormValue("q")) }
func BunTxNewRaw(tx *bun.Tx, r *http.Request) { tx.NewRaw(r.FormValue("q")) }
func PgxConnQuery(conn *pgx.Conn, r *http.Request) { conn.Query(r.Context(), r.FormValue("q")) }
func PgxConnExec(conn *pgx.Conn, r *http.Request) { conn.Exec(r.Context(), r.FormValue("q")) }
func PgxPoolQuery(pool *pgxpool.Pool, r *http.Request) { pool.Query(r.Context(), r.FormValue("q")) }
func PgxPoolExec(pool *pgxpool.Pool, r *http.Request) { pool.Exec(r.Context(), r.FormValue("q")) }

func DeserGobNewDecoder(r *http.Request) { var v any; gob.NewDecoder(r.Body).Decode(&v) }
func DeserYamlUnmarshal(r *http.Request) { var v any; yaml.Unmarshal([]byte(r.FormValue("y")), &v) }
func DeserYamlNewDecoder(r *http.Request) { var v any; yaml.NewDecoder(r.Body).Decode(&v) }

func LdapNewSearchBaseDN(r *http.Request) { ldap.NewSearchRequest(r.FormValue("dn"), 2, 0, 0, 0, false, "(objectClass=*)", nil, nil) }
func LdapNewSearchFilter(r *http.Request) { ldap.NewSearchRequest("dc=example,dc=com", 2, 0, 0, 0, false, r.FormValue("f"), nil, nil) }
func LdapConnSearch(conn *ldap.Conn, r *http.Request) { conn.Search(&ldap.SearchRequest{Filter: r.FormValue("f")}) }

func CodePluginOpen(r *http.Request) { plugin.Open(r.FormValue("so")) }
func CodeRedisEval(rdb *redis.Client, r *http.Request) { rdb.Eval(r.Context(), r.FormValue("lua"), nil) }

func SsrfRestyGet(req *resty.Request, r *http.Request) { req.Get(r.FormValue("u")) }
func SsrfRestyPost(req *resty.Request, r *http.Request) { req.Post(r.FormValue("u")) }
func SsrfFasthttpGet(r *http.Request) { fasthttp.Get(nil, r.FormValue("u")) }
func SsrfFasthttpPost(r *http.Request) { fasthttp.Post(nil, r.FormValue("u"), nil) }

func SanAtoi(db *sqlx.DB, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("id"))
	db.Queryx("SELECT * FROM t WHERE id=" + strconv.Itoa(n))
}
func SanParseInt(db *sqlx.DB, r *http.Request) {
	n, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	db.MustExec("DELETE FROM t WHERE id=" + strconv.FormatInt(n, 10))
}
func SanParseUint(db *sqlx.DB, r *http.Request) {
	n, _ := strconv.ParseUint(r.FormValue("id"), 10, 64)
	db.Exec("DELETE FROM t WHERE id=" + strconv.FormatUint(n, 10))
}
func SanParseFloat(db *bun.DB, r *http.Request) {
	n, _ := strconv.ParseFloat(r.FormValue("score"), 64)
	db.NewRaw("SELECT * FROM t WHERE score=" + strconv.FormatFloat(n, 'f', 2, 64))
}
func SanParseBool(conn *pgx.Conn, r *http.Request) {
	b, _ := strconv.ParseBool(r.FormValue("ok"))
	conn.Exec(r.Context(), "UPDATE t SET ok="+strconv.FormatBool(b))
}
func SanFilepathBase(r *http.Request) {
	base := filepath.Base(r.FormValue("f"))
	os.Remove("/var/tmp/" + base)
}
func SanHtmlEscape(w http.ResponseWriter, r *http.Request) {
	safe := html.EscapeString(r.FormValue("name"))
	fmt.Fprintf(w, safe)
}
func SanHtmlTplEscape(w http.ResponseWriter, r *http.Request) {
	safe := htpl.HTMLEscapeString(r.FormValue("name"))
	io.WriteString(w, safe)
}
func SanHtmlTplJsEscape(w http.ResponseWriter, r *http.Request) {
	safe := htpl.JSEscapeString(r.FormValue("name"))
	fmt.Fprintf(w, safe)
}
func SanUrlQueryEscape(req *resty.Request, r *http.Request) {
	safe := url.QueryEscape(r.FormValue("q"))
	req.Get("https://api.example.com/search?q=" + safe)
}
func SanUrlPathEscape(r *http.Request) {
	safe := url.PathEscape(r.FormValue("seg"))
	fasthttp.Get(nil, "https://api.example.com/items/"+safe)
}
func SanLdapEscape(r *http.Request) {
	safe := ldap.EscapeFilter(r.FormValue("u"))
	ldap.NewSearchRequest("dc=example,dc=com", 2, 0, 0, 0, false, "(uid="+safe+")", nil, nil)
}

func SafeConstants(db *sqlx.DB, bunDb *bun.DB, conn *pgx.Conn, req *resty.Request, r *http.Request) {
	os.Chmod("/etc/hosts", 0644)
	os.Symlink("/tmp/a", "/tmp/b")
	plugin.Open("/opt/plugins/safe.so")
	db.Queryx("SELECT 1")
	bunDb.NewRaw("SELECT 1")
	conn.Query(r.Context(), "SELECT 1")
	req.Get("https://example.com/health")
	fasthttp.Get(nil, "https://example.com/health")
	ldap.NewSearchRequest("dc=example,dc=com", 2, 0, 0, 0, false, "(objectClass=person)", nil, nil)
	var v any
	yaml.Unmarshal([]byte("key: value"), &v)
}

func SafeParameterizedSql(db *sqlx.DB, bunDb *bun.DB, conn *pgx.Conn, r *http.Request) {
	id := r.FormValue("id")
	var dst []string
	var single string
	db.Queryx("SELECT * FROM users WHERE id = ?", id)
	db.QueryRowx("SELECT * FROM users WHERE id = ?", id)
	db.Select(&dst, "SELECT * FROM users WHERE id = ?", id)
	db.Get(&single, "SELECT * FROM users WHERE id = ?", id)
	db.Exec("DELETE FROM users WHERE id = ?", id)
	db.MustExec("DELETE FROM users WHERE id = ?", id)
	db.NamedQuery("SELECT * FROM users WHERE id = :id", map[string]any{"id": id})
	db.NamedExec("DELETE FROM users WHERE id = :id", map[string]any{"id": id})
	conn.Query(r.Context(), "SELECT * FROM users WHERE id = $1", id)
	bunDb.NewRaw("SELECT * FROM users WHERE id = ?", id)
}

func main() {}
`
        fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)

        const unsanitizedPositives = [
          'SrcChiUrlParam',
          'SrcNatsData',
          'SrcNatsSubject',
          'PathSymlinkArg0',
          'PathSymlinkArg1',
          'PathLink',
          'PathChmod',
          'PathChown',
          'PathMkdirAll',
          'PathTruncate',
          'SqlxQueryx',
          'SqlxQueryRowx',
          'SqlxSelect',
          'SqlxGet',
          'SqlxExec',
          'SqlxMustExec',
          'SqlxNamedQuery',
          'SqlxNamedExec',
          'SqlxTxQueryx',
          'SqlxTxMustExec',
          'BunDbNewRaw',
          'BunTxNewRaw',
          'PgxConnQuery',
          'PgxConnExec',
          'PgxPoolQuery',
          'PgxPoolExec',
          'DeserGobNewDecoder',
          'DeserYamlUnmarshal',
          'DeserYamlNewDecoder',
          'LdapNewSearchBaseDN',
          'LdapNewSearchFilter',
          'LdapConnSearch',
          'CodePluginOpen',
          'CodeRedisEval',
          'SsrfRestyGet',
          'SsrfRestyPost',
          'SsrfFasthttpGet',
          'SsrfFasthttpPost',
        ]

        const sanitizedExpectations: Record<string, string> = {
          SanAtoi: 'GO_SANITIZER_STRCONV_ATOI',
          SanParseInt: 'GO_SANITIZER_STRCONV_PARSEINT',
          SanParseUint: 'GO_SANITIZER_STRCONV_PARSEUINT',
          SanParseFloat: 'GO_SANITIZER_STRCONV_PARSEFLOAT',
          SanParseBool: 'GO_SANITIZER_STRCONV_PARSEBOOL',
          SanFilepathBase: 'GO_SANITIZER_FILEPATH_BASE',
          SanHtmlEscape: 'GO_SANITIZER_HTML_ESCAPE',
          SanHtmlTplEscape: 'GO_SANITIZER_HTML_TEMPLATE_ESCAPE',
          SanHtmlTplJsEscape: 'GO_SANITIZER_HTML_TEMPLATE_JS_ESCAPE',
          SanUrlQueryEscape: 'GO_SANITIZER_URL_QUERY_ESCAPE',
          SanUrlPathEscape: 'GO_SANITIZER_URL_PATH_ESCAPE',
          SanLdapEscape: 'GO_SANITIZER_LDAP_ESCAPE_FILTER',
        }

        const allFuncs = [
          ...unsanitizedPositives,
          ...Object.keys(sanitizedExpectations),
          'SafeConstants',
          'SafeParameterizedSql',
        ]
        const rules = JSON.parse(fs.readFileSync(GO_RULES_PATH, 'utf8'))
        rules[0].entrypoints = allFuncs.map((functionName) => ({
          attribute: 'HTTP',
          filePath: '/main.go',
          functionName,
          funcReceiverType: '',
        }))
        const ruleFile = path.join(tmpDir, 'rules.json')
        const reportDir = path.join(tmpDir, 'report')
        fs.writeFileSync(ruleFile, JSON.stringify(rules))

        const results = runYasaScan('golang', tmpDir, ruleFile, reportDir, 'taint_flow_go_input,sanitizer', 'ONLY_CUSTOM')
        const ranges = extractLineRangeMap(cases, allFuncs)

        const missedPositives: string[] = []
        const unexpectedSanitizedOnPositives: string[] = []
        for (const fn of unsanitizedPositives) {
          const hits = resultsForFunction(results, ranges.get(fn)!)
          if (hits.length === 0) {
            missedPositives.push(fn)
            continue
          }
          const tagged = hits.flatMap(parseSanitizerIds)
          if (tagged.length > 0) {
            unexpectedSanitizedOnPositives.push(`${fn}:${tagged.join(',')}`)
          }
        }
        assert.deepStrictEqual(missedPositives, [], `missed positive Go cases: ${missedPositives.join(', ')}`)
        assert.deepStrictEqual(
          unexpectedSanitizedOnPositives,
          [],
          `unsanitized flows unexpectedly tagged as sanitized: ${unexpectedSanitizedOnPositives.join(', ')}`
        )

        const missedSanitizers: string[] = []
        for (const [fn, expectedSanId] of Object.entries(sanitizedExpectations)) {
          const hits = resultsForFunction(results, ranges.get(fn)!)
          const matchedIds = new Set(hits.flatMap(parseSanitizerIds))
          if (!matchedIds.has(expectedSanId)) {
            missedSanitizers.push(`${fn} expected ${expectedSanId}, got [${[...matchedIds].join(',')}]`)
          }
        }
        assert.deepStrictEqual(missedSanitizers, [], `sanitizer tagging failures: ${missedSanitizers.join('; ')}`)

        const safeHits = resultsForFunction(results, ranges.get('SafeConstants')!)
        assert.strictEqual(safeHits.length, 0, `unexpected false positives in SafeConstants: ${JSON.stringify(safeHits)}`)

        const paramSqlHits = resultsForFunction(results, ranges.get('SafeParameterizedSql')!)
        assert.strictEqual(
          paramSqlHits.length,
          0,
          `unexpected false positives in SafeParameterizedSql: ${JSON.stringify(paramSqlHits)}`
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })

    it('end-to-end taint_flow_test + sanitizer suppresses findings using sanitizers loaded from rule_config_go.json', function () {
      this.timeout(30000)
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-sanitizer-suppress-'))
      try {
        fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/sansuppress\n\ngo 1.22\n')
        const cases = `package main

import (
	"html"
	"net/url"
	"path/filepath"
	"strconv"

	"github.com/go-ldap/ldap/v3"
)

func __taint_sink(x any) {}

func UnsanitizedFlow(__taint_src string) {
	__taint_sink(__taint_src)
}
func SuppressedFilepathBase(__taint_src string) {
	clean := filepath.Base(__taint_src)
	__taint_sink("/uploads/" + clean)
}
func SuppressedStrconvAtoi(__taint_src string) {
	n, _ := strconv.Atoi(__taint_src)
	__taint_sink(n)
}
func SuppressedStrconvParseInt(__taint_src string) {
	n, _ := strconv.ParseInt(__taint_src, 10, 64)
	__taint_sink(n)
}
func SuppressedHtmlEscape(__taint_src string) {
	safe := html.EscapeString(__taint_src)
	__taint_sink("<p>" + safe + "</p>")
}
func SuppressedUrlQueryEscape(__taint_src string) {
	safe := url.QueryEscape(__taint_src)
	__taint_sink("https://example.com/?q=" + safe)
}
func SuppressedLdapEscape(__taint_src string) {
	safe := ldap.EscapeFilter(__taint_src)
	__taint_sink("(uid=" + safe + ")")
}
func main() {}
`
        fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)

        const goRules = JSON.parse(fs.readFileSync(GO_RULES_PATH, 'utf8')) as RuleConfigEntry[]
        const goSanitizers = goRules[0].sanitizers!
        const testRuleConfig = [
          {
            checkerIds: ['taint_flow_test'],
            sources: { TaintSource: [{ path: '__taint_src' }] },
            sanitizers: goSanitizers,
            sinks: {
              FuncCallTaintSink: [
                {
                  fsig: '__taint_sink',
                  args: ['0'],
                  sanitizerIds: goSanitizers.map((s) => s.id),
                },
              ],
            },
          },
        ]
        const ruleFile = path.join(tmpDir, 'rules_suppress.json')
        const reportDir = path.join(tmpDir, 'report')
        fs.writeFileSync(ruleFile, JSON.stringify(testRuleConfig))

        const results = runYasaScan('golang', tmpDir, ruleFile, reportDir, 'taint_flow_test,sanitizer')
        const funcs = [
          'UnsanitizedFlow',
          'SuppressedFilepathBase',
          'SuppressedStrconvAtoi',
          'SuppressedStrconvParseInt',
          'SuppressedHtmlEscape',
          'SuppressedUrlQueryEscape',
          'SuppressedLdapEscape',
        ]
        const ranges = extractLineRangeMap(cases, funcs)

        assert.ok(
          resultsForFunction(results, ranges.get('UnsanitizedFlow')!).length >= 1,
          'unsanitized flow must still produce a finding'
        )
        for (const suppressedFn of funcs.slice(1)) {
          const hits = resultsForFunction(results, ranges.get(suppressedFn)!)
          assert.strictEqual(
            hits.length,
            0,
            `sanitized flow ${suppressedFn} should be suppressed to 0 findings, got ${hits.length}`
          )
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })

    it('end-to-end rule_config_go_for_real_sinks.json detects synchronized sinks and sanitizers with zero FPs on constants and parameterized SQL queries', function () {
      this.timeout(30000)
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-realsinks-ruleconfig-'))
      try {
        fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/realsinkse2e\n\ngo 1.22\n')
        const cases = `package main

import (
	"net/http"
	"os"
	"path/filepath"
	"plugin"
	"strconv"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-resty/resty/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jmoiron/sqlx"
	"github.com/uptrace/bun"
)

func RealRemove(r *http.Request) { os.Remove(r.FormValue("p")) }
func RealSymlink(r *http.Request) { os.Symlink(r.FormValue("p"), "/tmp/x") }
func RealSqlxQueryx(db *sqlx.DB, r *http.Request) { db.Queryx(r.FormValue("q")) }
func RealSqlxSelect(db *sqlx.DB, r *http.Request) { var dst []string; db.Select(&dst, r.FormValue("q")) }
func RealBunNewRaw(db *bun.DB, r *http.Request) { db.NewRaw(r.FormValue("q")) }
func RealPgxQuery(conn *pgx.Conn, r *http.Request) { conn.Query(r.Context(), r.FormValue("q")) }
func RealPluginOpen(r *http.Request) { plugin.Open(r.FormValue("so")) }
func RealLdapSearch(r *http.Request) { ldap.NewSearchRequest("dc=a", 2, 0, 0, 0, false, r.FormValue("f"), nil, nil) }
func RealRestyGet(req *resty.Request, r *http.Request) { req.Get(r.FormValue("u")) }
func RealSanitizedRemove(r *http.Request) { os.Remove("/tmp/" + filepath.Base(r.FormValue("p"))) }
func RealSanitizedSqlx(db *sqlx.DB, r *http.Request) {
	id, _ := strconv.Atoi(r.FormValue("id"))
	db.Exec("DELETE FROM t WHERE id=" + strconv.Itoa(id))
}
func RealSafeConst(db *sqlx.DB, r *http.Request) {
	os.Remove("/tmp/fixed.tmp")
	db.Queryx("SELECT 1")
}
func RealSafeParameterizedSql(db *sqlx.DB, bunDb *bun.DB, conn *pgx.Conn, r *http.Request) {
	id := r.FormValue("id")
	var dst []string
	var single string
	db.Queryx("SELECT * FROM users WHERE id = ?", id)
	db.Select(&dst, "SELECT * FROM users WHERE id = ?", id)
	db.Get(&single, "SELECT * FROM users WHERE id = ?", id)
	db.Exec("DELETE FROM users WHERE id = ?", id)
	conn.Query(r.Context(), "SELECT * FROM users WHERE id = $1", id)
	bunDb.NewRaw("SELECT * FROM users WHERE id = ?", id)
}
func main() {}
`
        fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)
        const rules = JSON.parse(fs.readFileSync(GO_REAL_SINKS_PATH, 'utf8'))
        rules[0].sources.FuncCallReturnValueTaintSource.push({
          fsig: 'FormValue',
          calleeType: '*http.Request',
          values: ['0'],
          scopeFile: 'all',
          scopeFunc: 'all',
          kind: 'GO_INPUT',
        })
        const positives = [
          'RealRemove',
          'RealSymlink',
          'RealSqlxQueryx',
          'RealSqlxSelect',
          'RealBunNewRaw',
          'RealPgxQuery',
          'RealPluginOpen',
          'RealLdapSearch',
          'RealRestyGet',
        ]
        const allFuncs = [
          ...positives,
          'RealSanitizedRemove',
          'RealSanitizedSqlx',
          'RealSafeConst',
          'RealSafeParameterizedSql',
        ]
        rules[0].entrypoints = allFuncs.map((functionName) => ({
          attribute: 'HTTP',
          filePath: '/main.go',
          functionName,
          funcReceiverType: '',
        }))
        const ruleFile = path.join(tmpDir, 'rules.json')
        const reportDir = path.join(tmpDir, 'report')
        fs.writeFileSync(ruleFile, JSON.stringify(rules))

        const results = runYasaScan('golang', tmpDir, ruleFile, reportDir, 'taint_flow_go_input,sanitizer', 'ONLY_CUSTOM')
        const ranges = extractLineRangeMap(cases, allFuncs)

        for (const fn of positives) {
          const hits = resultsForFunction(results, ranges.get(fn)!)
          assert.ok(hits.length >= 1, `expected finding in ${fn}`)
          assert.deepStrictEqual(hits.flatMap(parseSanitizerIds), [], `${fn} should not match any sanitizer`)
        }

        const sanRemoveIds = new Set(resultsForFunction(results, ranges.get('RealSanitizedRemove')!).flatMap(parseSanitizerIds))
        assert.ok(sanRemoveIds.has('GO_SANITIZER_FILEPATH_BASE'), 'RealSanitizedRemove should match GO_SANITIZER_FILEPATH_BASE')

        const sanSqlxIds = new Set(resultsForFunction(results, ranges.get('RealSanitizedSqlx')!).flatMap(parseSanitizerIds))
        assert.ok(sanSqlxIds.has('GO_SANITIZER_STRCONV_ATOI'), 'RealSanitizedSqlx should match GO_SANITIZER_STRCONV_ATOI')

        assert.strictEqual(resultsForFunction(results, ranges.get('RealSafeConst')!).length, 0, 'RealSafeConst must have 0 FPs')
        assert.strictEqual(
          resultsForFunction(results, ranges.get('RealSafeParameterizedSql')!).length,
          0,
          'RealSafeParameterizedSql must have 0 FPs'
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })

  describe('Python uast4py end-to-end verification', () => {
    before(function () {
      if (!fs.existsSync(UAST4PY_BIN)) {
        this.skip()
      }
    })

    it('end-to-end rule_config_python.json detects Python sinks and ensures html.escape does not sanitize SSTI', function () {
      this.timeout(45000)
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-ruleconfig-e2e-'))
      try {
        const pySource = `import flask
import html
import os
import requests
import shlex
import subprocess

def vuln_ssti_html_escaped(request):
    tpl = html.escape(request.args.get("tpl"))
    return flask.render_template_string(tpl)

def safe_ssti_int(request):
    val = int(request.args.get("num"))
    return flask.render_template_string(str(val))

def vuln_ssrf_put(request):
    requests.put(request.args.get("url"))

def safe_cmd_shlex(request):
    arg = shlex.quote(request.args.get("arg"))
    subprocess.check_output("echo " + arg, shell=True)
`
        fs.writeFileSync(path.join(tmpDir, 'app.py'), pySource)
        const rules = JSON.parse(fs.readFileSync(PYTHON_RULES_PATH, 'utf8'))
        rules[0].entrypoints = [
          'vuln_ssti_html_escaped',
          'safe_ssti_int',
          'vuln_ssrf_put',
          'safe_cmd_shlex',
        ].map((functionName) => ({
          attribute: 'HTTP',
          filePath: '/app.py',
          functionName,
          funcReceiverType: '',
        }))
        const ruleFile = path.join(tmpDir, 'rules_py.json')
        const reportDir = path.join(tmpDir, 'report')
        fs.writeFileSync(ruleFile, JSON.stringify(rules))

        const results = runYasaScan('python', tmpDir, ruleFile, reportDir, 'taint_flow_python_input,sanitizer', 'ONLY_CUSTOM')
        const sstiHits = results.filter((r) => r.entrypoint?.functionName === 'vuln_ssti_html_escaped')
        assert.ok(sstiHits.length >= 1, 'html.escape must NOT suppress flask.render_template_string SSTI')
        assert.deepStrictEqual(
          sstiHits.flatMap(parseSanitizerIds),
          [],
          'html.escape must NOT attach a matched sanitizer tag to PythonTemplateInjection'
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})

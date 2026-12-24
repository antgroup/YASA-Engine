import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'
import { describe, it, before } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const {
  isFormRequestClass,
  isLaravelActionMethod,
} = require('../../src/engine/analyzer/php/laravel/entrypoint-collector/laravel-entrypoint')

const WORKSPACE_ROOT = path.resolve(__dirname, '../..')
const RULE_CONFIG = path.resolve(WORKSPACE_ROOT, 'resource', 'example-rule-config', 'rule_config_php.json')
const LARAVEL_CASES_DIR = path.resolve(__dirname, 'laravel-cases')

/** 重置 Config 运行时状态，防止跨用例污染 */
function resetConfig(): void {
  Config.dumpCG = false
  Config.dumpAllCG = false
  Config.dumpAST = false
  Config.dumpAllAST = false
  Config.single = false
  Config.checkerIds = []
  Config.checkerPackIds = []
  Config.ruleConfigFile = ''
  Config.reportDir = ''
  Config.language = undefined
  Config.uastSDKPath = undefined
}

describe('Laravel Entrypoint & Taint Analysis Tests', function () {
  this.timeout(60000)

  describe('Helper unit checks', function () {
    it('should detect direct and multi-level FormRequest subclasses', function () {
      const inheritance = new Map<string, Set<string>>([
        ['BaseApiRequest', new Set(['FormRequest'])],
        ['StoreUserRequest', new Set(['BaseApiRequest'])],
        ['UserController', new Set(['Controller'])],
      ])
      assert.strictEqual(isFormRequestClass('StoreUserRequest', inheritance), true)
      assert.strictEqual(isFormRequestClass('FormRequest', inheritance), true)
      assert.strictEqual(isFormRequestClass('UserController', inheritance), false)
    })

    it('should accept 0-param public methods and __invoke, while excluding __construct and private methods', function () {
      assert.strictEqual(isLaravelActionMethod({ id: { name: 'rawSql' }, modifiers: ['public'], parameters: [] }), true)
      assert.strictEqual(isLaravelActionMethod({ id: { name: '__invoke' }, modifiers: ['public'], parameters: [] }), true)
      assert.strictEqual(isLaravelActionMethod({ id: { name: '__construct' }, modifiers: ['public'], parameters: [] }), false)
      assert.strictEqual(isLaravelActionMethod({ id: { name: 'helper' }, modifiers: ['private'], parameters: [] }), false)
      assert.strictEqual(isLaravelActionMethod({ id: { name: 'internal' }, modifiers: ['protected'], parameters: [] }), false)
    })
  })

  describe('End-to-end Laravel scan (routes, groups, FormRequest, Eloquent, Blade, Storage, Redirect, Http, dedup)', function () {
    const reportDir = path.join(os.tmpdir(), 'yasa-laravel-entrypoint-test')
    let summary: any
    let sarif: any

    before(async function () {
      if (fs.existsSync(reportDir)) {
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
      resetConfig()
      await execute(null, [
        LARAVEL_CASES_DIR,
        '--ruleConfigFile',
        RULE_CONFIG,
        '--checkerPackIds',
        'taint-flow-php-default',
        '--language',
        'php',
        '--report',
        reportDir,
      ])
      summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf-8'))
      sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf-8'))
    })

    it('should collect all 11 Laravel HTTP entrypoints (routes, groups, $router->, controller group, invokable, closure, 0-param)', function () {
      assert.strictEqual(summary.entryPointCount, 11, `Expected 11 Laravel entrypoints, got ${summary.entryPointCount}`)
    })

    it('should detect every expected sink class without duplicate Request-param + getter traces', function () {
      const results: any[] = sarif.runs[0].results
      const byEpAndRule = new Map<string, any[]>()
      for (const r of results) {
        const key = `${r.entrypoint?.functionName}::${r.sinkInfo?.sinkRule}::${r.sinkInfo?.sinkAttribute?.[0]}`
        const list = byEpAndRule.get(key) || []
        list.push(r)
        byEpAndRule.set(key, list)
      }

      // 1-to-1 exact findings (proving $request + $request->input() dedup works!)
      const expectedExactOne = [
        'search::select::PhpSqlInjection',
        'runCmd::shell_exec::PhpCommandInjection',
        'store::whereRaw::PhpSqlInjection',
        'store::orderByRaw::PhpSqlInjection',
        'download::download::PhpPathTraversal',
        'jump::away::PhpOpenRedirect',
        'proxy::get::PhpSSRF',
        'rawSql::mysqli_query::PhpSqlInjection',
        'magicProp::statement::PhpSqlInjection',
        '__invoke::render::PhpSSTI',
        'laravel_route_closure_L23::system::PhpCommandInjection',
      ]

      for (const expectedKey of expectedExactOne) {
        const hits = byEpAndRule.get(expectedKey) || []
        assert.strictEqual(
          hits.length,
          1,
          `Expected exactly 1 finding for ${expectedKey}, got ${hits.length}`
        )
      }

      // OrderController::show(Request $request, $id) uses BOTH route param $id and $request->input('filter'):
      // dedup must collapse redundant $request param trace while PRESERVING independent route param $id!
      const orderShowHits = byEpAndRule.get('show::select::PhpSqlInjection') || []
      assert.strictEqual(
        orderShowHits.length,
        2,
        `Expected 2 distinct findings for OrderController::show ($id + $request->input('filter')), got ${orderShowHits.length}`
      )
    })

    it('should tag all findings with LaravelHTTP entrypoint attribute', function () {
      const results: any[] = sarif.runs[0].results
      assert.ok(results.length >= 13)
      for (const r of results) {
        assert.strictEqual(r.entrypoint?.attribute, 'LaravelHTTP')
      }
    })
  })
})

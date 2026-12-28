import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'

import {
  detectCatastrophicBacktracking,
  formatValidationReport,
  loadKnownCheckerIds,
  validateRuleConfig,
  validateRuleConfigFile,
  validateRuleConfigPath,
} from '../../src/util/rule-config-validator'

const REPO_ROOT = path.resolve(__dirname, '../..')
const EXAMPLE_RULES_DIR = path.join(REPO_ROOT, 'resource/example-rule-config')

describe('RuleConfigValidator 静态规则健康检查器', function () {
  this.timeout(30000)

  it('1. 应从 checker-config.json 成功加载所有已注册 checkerIds', () => {
    const known = loadKnownCheckerIds()
    assert.ok(known.size >= 20, `expected >=20 registered checkers, got ${known.size}`)
    assert.ok(known.has('taint_flow_go_input'))
    assert.ok(known.has('taint_flow_go_http_input'))
    assert.ok(known.has('taint_flow_java_input'))
    assert.ok(known.has('taint_flow_python_input'))
  })

  it('2. 实测扫描全部官方 resource/example-rule-config/*.json 不产生误报 error', () => {
    const results = validateRuleConfigPath(EXAMPLE_RULES_DIR)
    assert.ok(results.length >= 10, `expected >=10 official rule config files, got ${results.length}`)
    for (const res of results) {
      assert.strictEqual(
        res.valid,
        true,
        `official config ${res.filePath} unexpectedly failed validation:\n${formatValidationReport(res)}`
      )
      assert.strictEqual(res.stats.errorCount, 0)
    }
    // 真实仓库中的重复规则和未注册 legacy checkerId 应被准确捕获为 warning
    const javaRes = results.find((r) => r.filePath?.endsWith('rule_config_java.json'))
    assert.ok(javaRes?.issues.some((i) => i.code === 'UNKNOWN_CHECKER_ID' && i.severity === 'warning'))

    const goRes = results.find((r) => r.filePath?.endsWith('rule_config_go.json'))
    assert.ok(goRes?.issues.some((i) => i.code === 'DUPLICATE_RULE_ITEM' && i.severity === 'warning'))
  })

  it('3. 应捕获非法 JSON 语法与不存在的文件路径', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ruleval-'))
    const brokenFile = path.join(tmpDir, 'broken.json')
    fs.writeFileSync(brokenFile, '{ "checkerIds": [', 'utf8')
    try {
      const brokenRes = validateRuleConfigFile(brokenFile)
      assert.strictEqual(brokenRes.valid, false)
      assert.strictEqual(brokenRes.issues[0].code, 'INVALID_JSON')

      const missingRes = validateRuleConfigFile(path.join(tmpDir, 'missing.json'))
      assert.strictEqual(missingRes.valid, false)
      assert.strictEqual(missingRes.issues[0].code, 'FILE_READ_ERROR')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('4. 应捕获非法顶层结构与缺失 checkerIds', () => {
    const nonArrayRes = validateRuleConfig({ sources: {} })
    assert.strictEqual(nonArrayRes.valid, false)
    assert.ok(nonArrayRes.issues.some((i) => i.code === 'INVALID_TOP_LEVEL'))

    const missingCheckerRes = validateRuleConfig([{ sources: {}, sinks: {} }])
    assert.strictEqual(missingCheckerRes.valid, false)
    assert.ok(missingCheckerRes.issues.some((i) => i.code === 'INVALID_CHECKER_IDS'))
  })

  it('5. 应区分全未知 checkerIds（error）与部分未知 checkerIds（默认 warning / strictCheckerIds 下 error）', () => {
    const allUnknown = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_typo_does_not_exist'],
        sinks: { FuncCallTaintSink: [{ fsig: 'exec.Command', args: ['*'], attribute: 'CMDI' }] },
      },
    ])
    assert.strictEqual(allUnknown.valid, false)
    assert.ok(allUnknown.issues.some((i) => i.code === 'NO_REGISTERED_CHECKER_ID' && i.severity === 'error'))

    const partialUnknown = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input', 'legacy_unknown_checker'],
        sinks: { FuncCallTaintSink: [{ fsig: 'exec.Command', args: ['*'], attribute: 'CMDI' }] },
      },
    ])
    assert.strictEqual(partialUnknown.valid, true)
    assert.ok(partialUnknown.issues.some((i) => i.code === 'UNKNOWN_CHECKER_ID' && i.severity === 'warning'))

    const strictPartial = validateRuleConfig(
      [
        {
          checkerIds: ['taint_flow_go_input', 'legacy_unknown_checker'],
          sinks: { FuncCallTaintSink: [{ fsig: 'exec.Command', args: ['*'], attribute: 'CMDI' }] },
        },
      ],
      { strictCheckerIds: true }
    )
    assert.strictEqual(strictPartial.valid, false)
    assert.ok(strictPartial.issues.some((i) => i.code === 'UNKNOWN_CHECKER_ID' && i.severity === 'error'))
  })

  it('6. 应捕获非法 fregex 正则表达式语法错误', () => {
    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input'],
        sinks: {
          FuncCallTaintSink: [
            {
              fregex: 'sql\\.Query([unclosed',
              args: [0],
              attribute: 'SQLI',
            },
          ],
        },
      },
    ])
    assert.strictEqual(res.valid, false)
    assert.ok(res.issues.some((i) => i.code === 'INVALID_REGEX' && i.severity === 'error'))
  })

  it('7. 应校验 fsig 括号平衡与合法字符集，放行 Go 指针接收者（(*sql.DB).Query / (*http.Request).PathValue）与合法通配 fsig', () => {
    const badFsig = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input'],
        sinks: {
          FuncCallTaintSink: [
            { fsig: 'db.Query[bad', args: [0], attribute: 'SQLI' },
            { fsig: '(*sql.DB.Query', args: [0], attribute: 'SQLI' },
            { fsig: 'db.Query\nDROP', args: [0], attribute: 'SQLI' },
          ],
        },
      },
    ])
    assert.strictEqual(badFsig.valid, false)
    assert.strictEqual(badFsig.issues.filter((i) => i.code === 'INVALID_FSIG').length, 3)

    const validPointerAndGlobFsig = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input', 'taint_flow_go_http_input'],
        sources: {
          FuncCallReturnValueTaintSource: [
            { fsig: '(*http.Request).PathValue', values: [0], kind: 'GO_INPUT' },
          ],
        },
        sinks: {
          FuncCallTaintSink: [
            { fsig: '(*sql.DB).Query', args: [0], attribute: 'SQLI' },
            { fsig: '**.Query', args: [0], attribute: 'SQLI' },
            { fsig: 'os/exec.Command*', args: ['*'], attribute: 'CMDI' },
          ],
        },
      },
    ])
    assert.strictEqual(validPointerAndGlobFsig.valid, true)
    assert.strictEqual(validPointerAndGlobFsig.stats.errorCount, 0)
    assert.strictEqual(validPointerAndGlobFsig.issues.length, 0)
  })

  it('8. 应精准检测指数级灾难性回溯正则（ReDoS），且不误报有界量词 {m,n} 与非指数分支 (foo|foobar)+', () => {
    // 真正指数回溯正例
    assert.ok(detectCatastrophicBacktracking('(a+)+$'))
    assert.ok(detectCatastrophicBacktracking('([a-z]+)*foo'))
    assert.ok(detectCatastrophicBacktracking('(\\w+\\s*)+'))
    assert.ok(detectCatastrophicBacktracking('(a|aa)+'))
    assert.ok(detectCatastrophicBacktracking('(\\w+|\\d+)+'))
    assert.ok(detectCatastrophicBacktracking('(a|a)+'))
    assert.ok(detectCatastrophicBacktracking('(a+){1,60}'))

    // 安全负例：有界量词、非指数分支、官方线性锚定链式正则应为 0 误报
    assert.strictEqual(detectCatastrophicBacktracking('(\\d{1,3}\\.){1,3}'), null)
    assert.strictEqual(detectCatastrophicBacktracking('([0-9a-f]{2}:){5}[0-9a-f]{2}'), null)
    assert.strictEqual(detectCatastrophicBacktracking('(foo|foobar)+'), null)
    assert.strictEqual(
      detectCatastrophicBacktracking('squirrel[\\s\\S]*?Select\\([^)]*\\)(?:\\.\\w+\\([^)]*\\))*\\s*\\.Where'),
      null
    )

    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_python_input'],
        sinks: {
          FuncCallTaintSink: [
            { fregex: '(a+)+\\.execute', args: [0], attribute: 'SQLI' },
            { fregex: '(\\d{1,3}\\.){1,3}exec', args: [0], attribute: 'CMDI' },
            { fregex: '(foo|foobar)+\\.run', args: [0], attribute: 'CMDI' },
          ],
        },
      },
    ])
    const redosIssues = res.issues.filter((i) => i.code === 'REDOS_RISK_REGEX' && i.severity === 'warning')
    assert.strictEqual(redosIssues.length, 1, `expected only 1 ReDoS warning, got ${redosIssues.length}`)
  })

  it('9. 应检测同一 rule entry 内完全重复的 Source / Sink / Sanitizer 条目', () => {
    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input'],
        sources: {
          TaintSource: [
            { path: 'req.Body', scopeFile: 'all', scopeFunc: 'all' },
            { scopeFunc: 'all', path: 'req.Body', scopeFile: 'all' },
          ],
        },
        sinks: {
          FuncCallTaintSink: [
            { fsig: 'exec.Command', args: ['*'], attribute: 'CMDI' },
            { attribute: 'CMDI', args: ['*'], fsig: 'exec.Command' },
          ],
        },
        sanitizers: [
          { id: 'SAN_1', sanitizerType: 'FunctionCallSanitizer', fsig: 'escapeSql', args: ['0'] },
          { id: 'SAN_1', sanitizerType: 'FunctionCallSanitizer', fsig: 'escapeSql', args: ['0'] },
        ],
      },
    ])
    const dupIssues = res.issues.filter((i) => i.code === 'DUPLICATE_RULE_ITEM')
    assert.strictEqual(dupIssues.length, 3, `expected 3 duplicate warnings, got ${dupIssues.length}`)
  })

  it('10. 应捕获非法 argNode / fclos / kind / args / values / attribute 字段类型', () => {
    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input'],
        sources: {
          FuncCallReturnValueTaintSource: [
            {
              fsig: 'r.FormValue',
              values: [-2],
              kind: 123,
              fclos: false,
            },
          ],
        },
        sinks: {
          FuncCallTaintSink: [
            {
              fsig: 'exec.Command',
              args: ['not-a-number'],
              argNode: -5,
              attribute: 42,
            },
          ],
        },
      },
    ])
    assert.strictEqual(res.valid, false)
    const codes = new Set(res.issues.map((i) => i.code))
    assert.ok(codes.has('INVALID_VALUES_FIELD'))
    assert.ok(codes.has('INVALID_KIND'))
    assert.ok(codes.has('INVALID_FCLOS'))
    assert.ok(codes.has('INVALID_ARGS_FIELD'))
    assert.ok(codes.has('INVALID_ARG_NODE'))
    assert.ok(codes.has('INVALID_ATTRIBUTE'))
  })

  it('11. 应检测悬空 sanitizerIds 引用（含未定义 sanitizers[] 场景与对象形态 sanitizers），对已定义引用零告警', () => {
    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_java_input'],
        sanitizers: [
          {
            id: 'SAN_SQL',
            sanitizerType: 'FunctionCallSanitizer',
            fsig: 'escapeSql',
            args: ['0'],
          },
        ],
        sinks: {
          FuncCallTaintSink: [
            {
              fsig: 'Statement.executeQuery',
              args: ['0'],
              attribute: 'SQLI',
              sanitizerIds: ['SAN_SQL', 'SAN_MISSING'],
            },
          ],
        },
      },
    ])
    assert.strictEqual(res.valid, true)
    assert.strictEqual(res.issues.filter((i) => i.code === 'UNKNOWN_SANITIZER_ID').length, 1)

    // 未定义任何 sanitizers[] 但 sink 引用了不存在的 sanitizerId 仍应告警
    const noSanitizersRes = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input'],
        sinks: {
          FuncCallTaintSink: [
            {
              fsig: '(*sql.DB).Query',
              args: ['0'],
              attribute: 'SQLI',
              sanitizerIds: ['NONEXISTENT'],
            },
          ],
        },
      },
    ])
    assert.strictEqual(noSanitizersRes.issues.filter((i) => i.code === 'UNKNOWN_SANITIZER_ID').length, 1)

    // 对象形态（如 PHP 分组）sanitizers 中定义的 id 应被识别不误报
    const objectSanitizersRes = validateRuleConfig([
      {
        checkerIds: ['taint_flow_php_input'],
        sanitizers: {
          FuncCallSanitizer: [
            {
              id: 'SAN_PHP_ESCAPE',
              fsig: 'htmlspecialchars',
              args: ['0'],
            },
          ],
        },
        sinks: {
          FuncCallTaintSink: [
            {
              fsig: 'echo',
              args: ['0'],
              attribute: 'XSS',
              sanitizerIds: ['SAN_PHP_ESCAPE', 'SAN_PHP_UNKNOWN'],
            },
          ],
        },
      },
    ])
    assert.strictEqual(objectSanitizersRes.issues.filter((i) => i.code === 'UNKNOWN_SANITIZER_ID').length, 1)
  })

  it('12. 复杂合法规则（含 sources/sinks/sanitizers/entrypoints/argNode/fclos/kind/fregex）应 0 error、0 warning', () => {
    const res = validateRuleConfig([
      {
        checkerIds: ['taint_flow_go_input', 'taint_flow_go_http_input'],
        entrypoints: [{ functionName: 'ServeHTTP', filePath: '/handler.go', attribute: 'HTTP' }],
        sanitizers: [
          {
            id: 'SAN_PATH',
            sanitizerType: 'FunctionCallSanitizer',
            fsig: 'filepath.Clean',
            args: ['0'],
          },
        ],
        sources: {
          TaintSource: [{ path: 'r.URL', className: '*http.Request', kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' }],
          FuncCallReturnValueTaintSource: [
            { fsig: 'PathValue', calleeType: '*http.Request', values: [0], kind: 'GO_INPUT', fclos: 'net/http.Request.PathValue' },
          ],
        },
        sinks: {
          FuncCallTaintSink: [
            {
              fregex: 'os\\.Open(?:File)?$',
              args: ['0'],
              argNode: '0',
              attribute: 'PATH_TRAVERSAL',
              sanitizerIds: ['SAN_PATH'],
            },
          ],
        },
      },
    ])
    assert.strictEqual(res.valid, true)
    assert.strictEqual(res.stats.errorCount, 0)
    assert.strictEqual(res.stats.warningCount, 0)
    assert.strictEqual(res.issues.length, 0)
  })

  it('13. CLI 入口 validate-rules.ts 在官方目录返回退出码 0，在损坏配置返回退出码 1 且支持 --json', () => {
    const cliPath = path.join(REPO_ROOT, 'src/cli/validate-rules.ts')
    const okRun = spawnSync('npx', ['tsx', cliPath, '--json', EXAMPLE_RULES_DIR], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    assert.strictEqual(okRun.status, 0, `expected exit 0, got ${okRun.status}: ${okRun.stderr}`)
    const parsedOk = JSON.parse(okRun.stdout)
    assert.strictEqual(parsedOk.valid, true)
    assert.strictEqual(parsedOk.totalErrors, 0)

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ruleval-cli-'))
    const badFile = path.join(tmpDir, 'invalid.json')
    fs.writeFileSync(
      badFile,
      JSON.stringify([
        {
          checkerIds: ['totally_unknown_checker'],
          sinks: { FuncCallTaintSink: [{ fregex: '[invalid', args: ['bad'] }] },
        },
      ]),
      'utf8'
    )
    try {
      const badRun = spawnSync('npx', ['tsx', cliPath, badFile], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
      })
      assert.strictEqual(badRun.status, 1, `expected exit 1 on invalid config, got ${badRun.status}`)
      assert.ok(badRun.stdout.includes('[FAIL]'))
      assert.ok(badRun.stdout.includes('INVALID_REGEX'))
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('14. CLI 应对未知 --flag、缺值 --checker-config 以及空目录给出明确错误提示并返回退出码 1', () => {
    const cliPath = path.join(REPO_ROOT, 'src/cli/validate-rules.ts')

    const unknownFlagRun = spawnSync('npx', ['tsx', cliPath, '--bogus-flag'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    assert.strictEqual(unknownFlagRun.status, 1)
    assert.ok(unknownFlagRun.stderr.includes('Unknown option: "--bogus-flag"'))

    const missingValRun = spawnSync('npx', ['tsx', cliPath, '--checker-config'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    assert.strictEqual(missingValRun.status, 1)
    assert.ok(missingValRun.stderr.includes('Option "--checker-config" requires'))

    const missingValBeforeFlagRun = spawnSync('npx', ['tsx', cliPath, '--checker-config', '--strict'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    assert.strictEqual(missingValBeforeFlagRun.status, 1)
    assert.ok(missingValBeforeFlagRun.stderr.includes('Option "--checker-config" requires'))

    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ruleval-empty-'))
    try {
      const emptyRun = spawnSync('npx', ['tsx', cliPath, emptyDir], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
      })
      assert.strictEqual(emptyRun.status, 1)
      assert.ok(
        emptyRun.stderr.includes('No .json rule config files found under'),
        `expected clear empty-dir message, got stderr=${emptyRun.stderr}`
      )
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true })
    }
  })
})

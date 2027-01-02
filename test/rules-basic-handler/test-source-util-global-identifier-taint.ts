/**
 * source-util.introduceTaintAtIdentifier / markTaintSource 及 Python 子 Checker 标签初始化回归测试
 *
 * 覆盖问题：
 * 1. DjangoTaintChecker（及其他 Python 子 Checker）缺少 sourceScope tag 绑定导致 rule_config 规则落入 __default__
 * 2. introduceTaintAtIdentifier 在多 Checker 场景下 clone(skipTagTraceMap: true) 清空既有 tag/trace
 * 3. isFuncParam 仅匹配 p.name 漏掉 UAST VariableDeclaration (p.id.name) 与嵌套块作用域
 * 4. 局部变量继承上游不同来源污点（如 filename = file.filename）时应保留原上游 SOURCE 链路
 * 5. 全局单例在独立行再次读取（如 request@L10 后在 L20 再读）仍应 clone 分配独立 SOURCE 位置
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SourceUtil = require('../../src/checker/taint/common-kit/source-util')
const { SymbolValue } = require('../../src/engine/analyzer/common/value/symbolic')
const DjangoTaintChecker = require('../../src/checker/taint/python/django-taint-checker')
const HttpServerTaintChecker = require('../../src/checker/taint/python/httpserver-taint-checker')
const TornadoTaintChecker = require('../../src/checker/taint/python/tornado-taint-checker')
const ScriptTaintChecker = require('../../src/checker/taint/python/script-taint-checker')
const AgentUniverseTaintChecker = require('../../src/checker/taint/python/agentuniverse-taint-checker')

const REPO_ROOT = path.resolve(__dirname, '../..')

function makeIdNode(name: string, file: string, line: number): any {
  return {
    type: 'Identifier',
    name,
    loc: {
      sourcefile: file,
      start: { line, column: 1 },
      end: { line, column: 1 + name.length },
    },
  }
}

function makeDummyAnalyzer(): any {
  const table = new Map<string, any>()
  return {
    symbolTable: {
      get: (k: string) => table.get(k),
      set: (k: string, v: any) => table.set(k, v),
      register: (v: any) => {
        if (v?.uuid) table.set(v.uuid, v)
      },
    },
  }
}

describe('introduceTaintAtIdentifier global source & multi-checker tag preservation', function () {
  const origPreprocessReady = BasicRuleHandler.getPreprocessReady()

  afterEach(function () {
    BasicRuleHandler.setPreprocessReady(origPreprocessReady)
  })

  it('preserves UAST function parameter (p.id.name) inside nested block scope without cloning', function () {
    BasicRuleHandler.setPreprocessReady(true)
    const file = '/app.py'
    const paramNode = makeIdNode('body', file, 5)
    const readNode = makeIdNode('body', file, 8)

    const sym = new SymbolValue('app.run.body', { sid: 'body', qid: 'app.run.body' })
    SourceUtil.markTaintSource(sym, { path: paramNode, kind: 'PYTHON_INPUT' })

    const funcScope = {
      ast: {
        fdef: {
          parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'body' } }],
        },
      },
      parent: null,
    }
    const tryBlockScope = { ast: {}, parent: funcScope }
    const globalRule = [{ path: 'body', kind: 'PYTHON_INPUT', scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' }]

    const out = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), tryBlockScope, readNode, sym, globalRule)
    assert.strictEqual(out, sym)
    assert.strictEqual(out.taint.containsTag('PYTHON_INPUT'), true)
    assert.strictEqual(out.taint.getTrace('PYTHON_INPUT')?.[0]?.line, 5)
  })

  it('does not clobber existing tag when an untagged or different-tag global rule matches in a second checker', function () {
    BasicRuleHandler.setPreprocessReady(true)
    const file = '/app.py'
    const node = makeIdNode('filename', file, 12)
    const sym = new SymbolValue('app.fn.filename', { sid: 'filename', qid: 'app.fn.filename' })
    SourceUtil.markTaintSource(sym, { path: node, kind: 'PYTHON_INPUT' })

    // 1. Untagged rule (kind: undefined) must not wipe PYTHON_INPUT into __default__
    const untaggedRule = [{ path: 'filename', kind: undefined, scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' }]
    const afterUntagged = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), { ast: {} }, node, sym, untaggedRule)
    assert.strictEqual(afterUntagged.taint.containsTag('PYTHON_INPUT'), true)
    assert.strictEqual(afterUntagged.taint.containsTag('__default__'), false)

    // 2. Second checker with a distinct tag (CUSTOM_TAG) must preserve PYTHON_INPUT and also add CUSTOM_TAG with trace
    const secondTagRule = [{ path: 'filename', kind: 'CUSTOM_TAG', scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' }]
    const afterSecond = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), { ast: {} }, node, afterUntagged, secondTagRule)
    assert.strictEqual(afterSecond.taint.containsTag('PYTHON_INPUT'), true)
    assert.strictEqual(afterSecond.taint.containsTag('CUSTOM_TAG'), true)
    assert.strictEqual(afterSecond.taint.getTrace('PYTHON_INPUT')?.[0]?.line, 12)
    assert.strictEqual(afterSecond.taint.getTrace('CUSTOM_TAG')?.[0]?.line, 12)
  })

  it('preserves upstream provenance when a local variable shadows a global bare source name', function () {
    BasicRuleHandler.setPreprocessReady(true)
    const file = '/rag/main.py'
    const upstreamParamNode = makeIdNode('file', file, 438)
    const readLocalNode = makeIdNode('filename', file, 446)

    const sym = new SymbolValue('main.store_doc.filename', { sid: 'filename', qid: 'main.store_doc.filename' })
    SourceUtil.markTaintSource(sym, { path: upstreamParamNode, kind: 'PYTHON_INPUT' })

    const globalRule = [{ path: 'filename', kind: 'PYTHON_INPUT', scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' }]
    const out = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), { ast: {} }, readLocalNode, sym, globalRule)
    assert.strictEqual(out, sym)
    assert.strictEqual(out.taint.containsTag('PYTHON_INPUT'), true)
    const trace = out.taint.getTrace('PYTHON_INPUT')
    assert.strictEqual(trace?.[0]?.affectedNodeName, 'file')
    assert.strictEqual(trace?.[0]?.line, 438)
  })

  it('still clones global singleton re-reads at distinct lines to keep independent SOURCE locations', function () {
    BasicRuleHandler.setPreprocessReady(true)
    const file = '/views.py'
    const readLine10 = makeIdNode('request', file, 10)
    const readLine20 = makeIdNode('request', file, 20)

    const sym = new SymbolValue('flask.request', { sid: 'request', qid: 'flask.request' })
    const globalRule = [{ path: 'request', kind: 'PYTHON_INPUT', scopeFile: 'all', scopeFunc: 'all', locStart: 'all', locEnd: 'all' }]

    const first = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), { ast: {} }, readLine10, sym, globalRule)
    assert.strictEqual(first.taint.getTrace('PYTHON_INPUT')?.[0]?.line, 10)

    const second = SourceUtil.introduceTaintAtIdentifier(makeDummyAnalyzer(), { ast: {} }, readLine20, first, globalRule)
    assert.notStrictEqual(second, first)
    assert.strictEqual(second.taint.getTrace('PYTHON_INPUT')?.[0]?.line, 20)
    // Original singleton trace remains intact at line 10
    assert.strictEqual(first.taint.getTrace('PYTHON_INPUT')?.[0]?.line, 10)
  })

  it('binds PYTHON_INPUT tag on sourceScope in Python sub-checkers during triggerAtStartOfAnalyze', function () {
    for (const CheckerCtor of [
      DjangoTaintChecker,
      HttpServerTaintChecker,
      TornadoTaintChecker,
      ScriptTaintChecker,
      AgentUniverseTaintChecker,
    ]) {
      const checker = new CheckerCtor({})
      checker.sourceScope.value.push({
        path: 'filename',
        scopeFile: 'all',
        scopeFunc: 'all',
        locStart: 'all',
        locEnd: 'all',
      })
      checker.triggerAtStartOfAnalyze({ fileManager: {}, entryPoints: [] }, {}, {}, {}, {})
      assert.deepStrictEqual(
        checker.sourceScope.value[checker.sourceScope.value.length - 1].kind,
        ['PYTHON_INPUT'],
        `${CheckerCtor.name} should bind PYTHON_INPUT to sourceScope entries`
      )
    }
  })

  it('end-to-end: detects FastAPI routes using filename/body/value under unmodified default rule_config_python.json', function () {
    this.timeout(60000)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fix62-'))
    const srcDir = path.join(tmpDir, 'src')
    const outDir = path.join(tmpDir, 'out')
    fs.mkdirSync(srcDir, { recursive: true })
    fs.mkdirSync(outDir, { recursive: true })

    try {
      fs.writeFileSync(
        path.join(srcDir, 'app.py'),
        [
          'import os',
          'from fastapi import FastAPI, UploadFile, File',
          'UPLOAD_DIR = "/tmp/uploads"',
          'app = FastAPI()',
          '',
          '@app.post("/doc")',
          'def store_doc(file: UploadFile = File(...)):',
          '    try:',
          '        filename = file.filename',
          '        file_path = f"{UPLOAD_DIR}/{filename}"',
          '        with open(file_path, "wb") as f:',
          '            f.write(b"ok")',
          '    except Exception:',
          '        pass',
          '',
          '@app.post("/exec-body")',
          'def exec_body(body: str):',
          '    os.system(body)',
          '',
          '@app.get("/exec-value")',
          'def exec_value(cmd: str):',
          '    value = cmd',
          '    os.system(value)',
          '',
          '@app.get("/safe")',
          'def safe_route(x: str):',
          '    return open("/etc/hostname", "r").read()',
          '',
        ].join('\n'),
        'utf8'
      )

      execFileSync(
        process.execPath,
        [
          '-r',
          'tsx/cjs',
          path.join(REPO_ROOT, 'src/main.ts'),
          '--sourcePath',
          srcDir,
          '--language',
          'python',
          '--checkerPackIds',
          'taint-flow-python-default',
          '--ruleConfigFile',
          path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python.json'),
          '--report',
          outDir,
          '--uastSDKPath',
          path.join(REPO_ROOT, 'deps'),
        ],
        { cwd: REPO_ROOT, stdio: 'pipe', timeout: 45000 }
      )

      const sarifPath = path.join(outDir, 'report.sarif')
      assert.strictEqual(fs.existsSync(sarifPath), true, 'report.sarif should be generated')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results: any[] = sarif.runs?.[0]?.results || []
      const hitLines = new Set(results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine))

      assert.strictEqual(hitLines.has(11), true, 'should detect open(file_path, "wb") at line 11 via filename = file.filename')
      assert.strictEqual(hitLines.has(18), true, 'should detect os.system(body) at line 18')
      assert.strictEqual(hitLines.has(23), true, 'should detect os.system(value) at line 23')
      assert.strictEqual(hitLines.has(27), false, 'should not report safe constant open at line 27')

      // Verify upstream provenance for store_doc (line 11): SOURCE should be file (line 7), not truncated at filename
      const docFinding = results.find((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine === 11)
      const firstStepText = docFinding?.codeFlows?.[0]?.threadFlows?.[0]?.locations?.[0]?.location?.physicalLocation?.region?.snippet?.text || ''
      assert.strictEqual(
        firstStepText.includes('AffectedNodeName: file'),
        true,
        `expected upstream SOURCE 'file', got: ${firstStepText}`
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

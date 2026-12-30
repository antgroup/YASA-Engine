/**
 * Python 同一入口函数的 finding 不再以 fullCallGraphMade 兜底入口重复输出。
 *
 * Python 默认 checker 先采框架入口（HTTP / MCPTool / FunctionTool …），再把调用图里
 * 没有调用者的函数追加为 fullCallGraphMade 入口。路由 handler 从不被代码调用，所以
 * 同一个函数会以两种属性各执行一次，同一条 source → sink 的流在 SARIF 里出现两遍
 * （实测 pgadmin 181 条里 90 条、mcp-atlassian 362 条里 109 条是这种重复）。
 *
 * 不能在入口层面去重：框架入口经装饰器 wrapper 执行时可能漏掉兜底入口能找到的流
 * （mcp-atlassian 的 create_issue 有 38 条流只有兜底入口能找到），所以只在输出阶段
 * 按「入口函数 + source 位置 + sink 位置」折叠兜底属性的结果。
 */
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, after } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const { dedupFullCallGraphMadeOfCollectedEntry } = TaintOutputStrategy

type SarifResult = {
  entrypoint?: { attribute?: string; functionName?: string; filePath?: string }
  sinkInfo?: { sinkRule?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

const F = '/api.py'

function loc(line: number, column: number): any {
  return { sourcefile: F, start: { line, column }, end: { line, column } }
}

function pythonFinding(attribute: string, functionName: string, source: any, sinkLine: number, passLines: number[] = []): any {
  return {
    type: 'taint_flow_python_input',
    line: sinkLine,
    sourcefile: F,
    node: { loc: loc(sinkLine, 5) },
    entrypoint: { type: 'functionCall', filePath: F, functionName, attribute },
    sinkInfo: { sinkRule: 'shutil.move', sinkAttribute: ['PythonPathTraversal'] },
    trace: [
      { file: F, line: source.start.line, tag: 'SOURCE: ', node: { loc: source } },
      ...passLines.map((line) => ({ file: F, line, tag: 'Var Pass: ', node: { loc: loc(line, 13) } })),
      { file: F, line: sinkLine, tag: 'SINK: ', node: { loc: loc(sinkLine, 5) } },
    ],
  }
}

describe('dedupFullCallGraphMadeOfCollectedEntry — 只折叠兜底属性的重复流', () => {
  const http = pythonFinding('HTTP', 'document_upload', loc(9, 27), 11, [10])
  const fallbackSameTrace = pythonFinding('fullCallGraphMade', 'document_upload', loc(9, 27), 11, [10])
  const fallbackOtherTrace = pythonFinding('fullCallGraphMade', 'document_upload', loc(9, 27), 11, [10, 10])

  it('同入口函数、同 source、同 sink：trace 是否一致都折叠', () => {
    const kept = dedupFullCallGraphMadeOfCollectedEntry([http, fallbackSameTrace, fallbackOtherTrace])
    assert.deepStrictEqual(kept, [http])
  })

  it('兜底入口先到、框架入口后到：同样只留框架属性那条', () => {
    const kept = dedupFullCallGraphMadeOfCollectedEntry([fallbackSameTrace, http])
    assert.deepStrictEqual(kept, [http])
  })

  it('框架入口没找到的 source / sink（兜底独有）原样保留', () => {
    const fallbackOtherSource = pythonFinding('fullCallGraphMade', 'document_upload', loc(9, 44), 11)
    const fallbackOtherSink = pythonFinding('fullCallGraphMade', 'document_upload', loc(9, 27), 12)
    const kept = dedupFullCallGraphMadeOfCollectedEntry([http, fallbackOtherSource, fallbackOtherSink])
    assert.deepStrictEqual(kept, [http, fallbackOtherSource, fallbackOtherSink])
  })

  it('同一行不同列的 source 是不同的流', () => {
    const fallbackOtherColumn = pythonFinding('fullCallGraphMade', 'document_upload', loc(9, 44), 11)
    assert.strictEqual(dedupFullCallGraphMadeOfCollectedEntry([http, fallbackOtherColumn]).length, 2)
  })

  it('source / sink 相同但入口函数不同：不折叠', () => {
    const fallbackOtherFunction = pythonFinding('fullCallGraphMade', 'upload_attachments', loc(9, 27), 11)
    assert.strictEqual(dedupFullCallGraphMadeOfCollectedEntry([http, fallbackOtherFunction]).length, 2)
  })

  it('两个框架属性之间的结果互不影响', () => {
    const mcpTool = pythonFinding('MCPTool', 'document_upload', loc(9, 27), 11, [10])
    assert.strictEqual(dedupFullCallGraphMadeOfCollectedEntry([http, mcpTool]).length, 2)
  })

  it('没有框架入口结果时不做任何过滤', () => {
    const onlyFallback = pythonFinding('fullCallGraphMade', 'cleanup', loc(19, 12), 20)
    assert.deepStrictEqual(dedupFullCallGraphMadeOfCollectedEntry([onlyFallback]), [onlyFallback])
  })

  it('其它语言的 finding 原样透传', () => {
    const javaFallback = { ...fallbackSameTrace, type: 'taint_flow_java_input' }
    const javaEntry = { ...http, type: 'taint_flow_java_input' }
    assert.deepStrictEqual(dedupFullCallGraphMadeOfCollectedEntry([javaEntry, javaFallback]), [javaEntry, javaFallback])
  })

  it('空输入 / 非数组原样返回', () => {
    const empty: any[] = []
    assert.deepStrictEqual(dedupFullCallGraphMadeOfCollectedEntry(empty), empty)
    assert.strictEqual(dedupFullCallGraphMadeOfCollectedEntry(undefined as any), undefined)
  })
})

describe('FastAPI 路由 handler 的流不再以 fullCallGraphMade 重复输出', function () {
  this.timeout(120000)
  const reportDirs: string[] = []
  after(() => {
    reportDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }))
  })

  const SOURCE = `import os
import shutil
from fastapi import APIRouter, UploadFile, File

router = APIRouter()


@router.post("/knowledge/{space_name}/document/upload")
async def document_upload(space_name: str, doc_file: UploadFile = File(...)):
    target = os.path.join("/data/upload", space_name, doc_file.filename)
    shutil.move("/tmp/x", target)


def cleanup():
    name = os.getenv("TMP_NAME")
    os.remove(name)
`

  it('路由的两个 source 各报一次（HTTP），不是路由的 cleanup 仍按兜底入口报出', async () => {
    const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-fullcallgraph-dedup-src-'))
    fs.writeFileSync(path.join(sourceDir, 'api.py'), SOURCE)
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-python-fullcallgraph-dedup-report-'))
    reportDirs.push(reportDir)

    await execute(
      null,
      [
        sourceDir,
        '--language',
        'python',
        '--checkerPackIds',
        'taint-flow-python-default',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json'),
        '--report',
        reportDir,
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
        '--workerCount',
        '1',
      ],
      () => {}
    )
    fs.rmSync(sourceDir, { recursive: true, force: true })

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    const summarize = (result: SarifResult): string =>
      `${result.sinkInfo?.sinkRule}@${result.locations?.[0]?.physicalLocation?.region?.startLine}:${result.entrypoint?.attribute}`
    assert.deepStrictEqual(
      results.map(summarize).sort(),
      ['os.remove@16:fullCallGraphMade', 'shutil.move@11:HTTP', 'shutil.move@11:HTTP'],
      '修复前是 5 条：shutil.move 的两条流各以 HTTP 和 fullCallGraphMade 报一次'
    )
    assert.strictEqual(results.filter((result) => result.entrypoint?.functionName === 'document_upload').length, 2)
  })
})

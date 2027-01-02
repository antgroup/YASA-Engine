/**
 * 分支值树（BVT）里 writeValueBVT 临时建出的 <BVT_create> 节点必须有唯一的 uuid。
 *
 * 节点的 uuid 由 qid 算出并在构造时注册进符号表，scope 的字段和 BVT 的子节点都按 uuid 解析。
 * 原来 <BVT_create> 节点用空 qid 构造，所有这类节点共用一个 uuid，后注册的覆盖先注册的：
 * 在嵌套 if 里给外层块的 let 重新赋值、且内层块又声明了新变量时，合并后按 uuid 解析到的是
 * 另一个变量的值，污点随之丢失。FUXA 的 CVE-2026-25895（/api/upload 的 destination）就是这样漏掉的。
 */
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, after } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')
const StateBVT = require('../../src/engine/analyzer/common/memStateBVT')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const { setGlobalSymbolTable, getGlobalSymbolTable } = require('../../src/util/global-registry')

type SarifResult = {
  entrypoint?: { attribute?: string }
  sinkInfo?: { sinkRule?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{ location?: { physicalLocation?: { region?: { startLine?: number; startColumn?: number } } } }>
    }>
  }>
}

describe('writeValueBVT 建出的 <BVT_create> 节点 uuid 互不相同', () => {
  it('两个字段在同一条分支路径上新建的节点 uuid 不同', () => {
    // Unit 构造时向全局符号表注册并得到 uuid，用例期间换成一张空表
    const previous = getGlobalSymbolTable()
    const symbolTable = new SymbolTableManager()
    setGlobalSymbolTable(symbolTable)
    try {
      const scope = { qid: '/app.js.<block_1_1_2_2>', value: {}, getSymbolTable: () => symbolTable }
      const fields: Record<string, any> = {}
      const value: any = {
        vtype: 'symbol',
        qid: '/app.js.x',
        ast: { node: { loc: { sourcefile: '/app.js', start: { line: 3, column: 1 }, end: { line: 3, column: 2 } } } },
      }
      // 第一次写入（brs=T）只建根节点；第二次写入（brs=TT）要在已有的非 BVT 子节点上新建一层
      for (const index of ['a', 'b']) {
        StateBVT.writeValue(fields, index, value, 'T', 0, scope)
        StateBVT.writeValue(fields, index, value, 'TT', 0, scope)
      }
      const createdA = fields.a.getChild('T')
      const createdB = fields.b.getChild('T')
      assert.strictEqual(createdA.vtype, 'BVT')
      assert.strictEqual(createdB.vtype, 'BVT')
      assert.notStrictEqual(createdA, createdB)
      assert.ok(createdA.uuid && createdB.uuid, '节点应注册进符号表并得到 uuid')
      assert.notStrictEqual(createdA.uuid, createdB.uuid, '不同字段的 <BVT_create> 节点 uuid 不能相同')
      assert.strictEqual(symbolTable.get(createdA.uuid), createdA, '按 uuid 解析回来的必须是自己')
      assert.strictEqual(symbolTable.get(createdB.uuid), createdB, '按 uuid 解析回来的必须是自己')
    } finally {
      setGlobalSymbolTable(previous)
    }
  })
})

describe('嵌套 if 里给外层块的 let 重新赋值后污点不丢失', function () {
  this.timeout(120000)
  const reportDirs: string[] = []
  after(() => {
    reportDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }))
  })

  const SOURCE = `const fs = require('fs');
const os = require('os');
const express = require('express');

const prjApp = express.Router();

prjApp.post('/api/upload', function (req, res) {
    const destination = req.body.destination;
    let filePath = "/upload/y";
    if (destination) {
        let destinationDir = \`_\${destination}\`;
        if (process.versions.electron) {
            const userDataDir = os.homedir();
            destinationDir = userDataDir + destinationDir;
        }
        filePath = destinationDir + "/y";
    }
    fs.writeFileSync(filePath, "x");
});

module.exports = { init: function () { return prjApp; } };
`

  it('req.body.destination 经 destinationDir / filePath 到达 fs.writeFileSync', async () => {
    const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-bvt-create-uuid-src-'))
    fs.writeFileSync(path.join(sourceDir, 'projects.js'), SOURCE)
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-bvt-create-uuid-report-'))
    reportDirs.push(reportDir)

    await execute(
      null,
      [
        sourceDir,
        '--language',
        'javascript',
        '--checkerPackIds',
        'taint-flow-javascript-default',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_js.json'),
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
    const results = (sarif.runs?.flatMap((run) => run.results ?? []) ?? []).filter(
      (result) => result.entrypoint?.attribute !== 'fullfileManagerMade'
    )
    assert.strictEqual(results.length, 1, '期望恰好一条 finding：req.body.destination → fs.writeFileSync')
    assert.strictEqual(results[0].sinkInfo?.sinkRule, 'fs.writeFileSync')
    assert.strictEqual(results[0].locations?.[0]?.physicalLocation?.region?.startLine, 18)
    const steps =
      results[0].codeFlows?.flatMap((flow) => flow.threadFlows ?? []).flatMap((thread) => thread.locations ?? []) ?? []
    assert.deepStrictEqual(
      steps.map((step) => step.location?.physicalLocation?.region?.startLine),
      [8, 8, 11, 14, 16, 18],
      'destination → destinationDir → 重新赋值 → filePath → sink'
    )
  })
})

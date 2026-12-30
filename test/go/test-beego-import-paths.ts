/**
 * beego 入口采集要覆盖三代导入路径。
 *
 * beego v1.12.x 把导入路径从 github.com/astaxie/beego 迁到了 github.com/beego/beego，
 * 路由注册 / 控制器 API 完全相同；采集器只认 astaxie 和 v2 两个路径时，这个版本区间的
 * 项目一个路由都采集不到，只剩 main 一个入口、0 finding。
 *
 * Go UAST 解析器（uast4go 外部二进制）从磁盘读取文件，用例先写入临时目录再扫描。
 */
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, after } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')
const BeegoEntrypointCollectChecker = require('../../src/checker/taint/go/beego-entrypoint-collect-checker')
const { isBeegoImportQid } = BeegoEntrypointCollectChecker

const BEEGO_SOURCE = (pkg: string, alias: string): string => `package main

import (
	"os"

	${alias} "${pkg}"
)

type MainController struct {
	${alias}.Controller
}

func (c *MainController) Get() {
	name := c.GetString("name")
	os.Remove("/tmp/" + name)
}

func main() {
	${alias}.Router("/", &MainController{})
	${alias}.Run()
}
`

type SarifResult = {
  entrypoint?: { functionName?: string; attribute?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

async function scanGoProject(source: string, reportDir: string): Promise<SarifResult[]> {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-beego-import-path-'))
  fs.writeFileSync(path.join(projectDir, 'go.mod'), 'module example.com/beegoimportpath\n\ngo 1.18\n')
  fs.writeFileSync(path.join(projectDir, 'main.go'), source)
  await execute(
    null,
    [
      projectDir,
      '--language',
      'golang',
      '--checkerPackIds',
      'taint-flow-golang-default',
      '--ruleConfigFile',
      path.join(__dirname, '../../resource/example-rule-config/rule_config_go.json'),
      '--report',
      reportDir,
      '--uastSDKPath',
      path.join(__dirname, '../../deps'),
      '--workerCount',
      '1',
    ],
    () => {}
  )
  const sarifPath = path.join(reportDir, 'report.sarif')
  if (!fs.existsSync(sarifPath)) return []
  const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
  return sarif.runs?.flatMap((run) => run.results ?? []) ?? []
}

describe('isBeegoImportQid — beego 三代导入路径', () => {
  it('qid 带 <global>.packageManager. 前缀时也按包路径匹配', () => {
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/astaxie/beego.Router'), true)
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/beego/beego.Router'), true)
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/beego/beego/v2/server/web.Router'), true)
  })

  it('带 suffix 时只匹配该包级标识符（v2 的 BConfig 不属于 v1.12 单包）', () => {
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/beego/beego.BConfig', 'BConfig'), true)
    assert.strictEqual(
      isBeegoImportQid('<global>.packageManager.github.com/beego/beego/v2/server/web.BConfig', 'BConfig'),
      true
    )
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/beego/beego.Run', 'BConfig'), false)
  })

  it('负样本：同名前缀的其它包、未导入的包、空 qid 都不匹配', () => {
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/beego/beego-extra.Router'), false)
    assert.strictEqual(isBeegoImportQid('<global>.packageManager.github.com/gin-gonic/gin.Default'), false)
    assert.strictEqual(isBeegoImportQid(undefined), false)
    assert.strictEqual(isBeegoImportQid(''), false)
  })
})

describe('beego 入口采集 —三代导入路径都能采到控制器方法', function () {
  this.timeout(120000)
  const reportDirs: string[] = []
  after(() => {
    reportDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }))
  })

  const cases: Array<{ label: string; pkg: string; alias: string }> = [
    { label: 'github.com/astaxie/beego（v1.11 及之前）', pkg: 'github.com/astaxie/beego', alias: 'beego' },
    { label: 'github.com/beego/beego（v1.12.x）', pkg: 'github.com/beego/beego', alias: 'beego' },
    { label: 'github.com/beego/beego/v2/server/web（v2）', pkg: 'github.com/beego/beego/v2/server/web', alias: 'web' },
  ]
  cases.forEach(({ label, pkg, alias }) => {
    it(label, async () => {
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-beego-import-path-report-'))
      reportDirs.push(reportDir)
      const results = await scanGoProject(BEEGO_SOURCE(pkg, alias), reportDir)
      assert.strictEqual(results.length, 1, '期望恰好一条 finding：控制器 Get → os.Remove')
      assert.strictEqual(results[0].entrypoint?.functionName, 'Get')
      assert.strictEqual(results[0].entrypoint?.attribute, 'HTTP')
      assert.strictEqual(results[0].locations?.[0]?.physicalLocation?.region?.startLine, 15)
    })
  })
})

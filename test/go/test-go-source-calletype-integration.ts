/**
 * Go source 规则 calleeType 端到端回归测试（依赖 deps/uast4go）。
 *
 * 同包裸函数调用不能命中带接收者类型或包路径的 source 规则；
 * 真实 receiver 方法调用（db.Save）仍需命中对应规则。
 * 本地未安装 uast4go 时自动跳过。
 */
import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')

const FINDING_KEY = 'taintflow'
const UAST4GO_PATH = path.join(__dirname, '../../deps/uast4go/uast4go')
const HAS_UAST4GO = fs.existsSync(UAST4GO_PATH)

type Findings = Record<string, any[]>

const createdFiles: string[] = []

function makeRuleConfig(sources: Record<string, any[]>): any[] {
  return [
    {
      checkerIds: ['taint_flow_go_input'],
      sources,
      sinks: {
        FuncCallTaintSink: [{ fsig: 'sink', calleeType: '*', args: [0] }],
      },
    },
  ]
}

async function analyzeGoCode(code: string, ruleConfig: any[]): Promise<Findings> {
  const stamp = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`
  const file = path.join(os.tmpdir(), `test-go-source-calletype-${stamp}.go`)
  const ruleFile = path.join(os.tmpdir(), `test-go-source-calletype-${stamp}-rule.json`)
  fs.writeFileSync(file, code)
  fs.writeFileSync(ruleFile, JSON.stringify(ruleConfig, null, 2))
  createdFiles.push(file, ruleFile)

  config.ruleConfigFile = ruleFile
  config.checkerIds = ['taint_flow_go_input']
  config.uastSDKPath = path.join(__dirname, '../../deps')
  config.language = 'golang'
  config.maindirPrefix = os.tmpdir()

  const analyzer = new Analyzer({
    language: 'golang',
    examineIssues: true,
    checkers: { taint_flow_go_input: true },
    ...config,
    mode: { intra: true },
    sanity: true,
  })
  return await analyzer.analyzeSingleFile(code, file)
}

function countFindings(findings: Findings): number {
  return findings[FINDING_KEY]?.length ?? 0
}

describe('Go source calleeType 端到端回归（依赖 uast4go）', function () {
  this.timeout(120000)

  beforeEach(function () {
    if (!HAS_UAST4GO) this.skip()
  })

  afterEach(() => {
    while (createdFiles.length > 0) {
      const file = createdFiles.pop()
      if (!file) continue
      try {
        fs.unlinkSync(file)
      } catch {
        // 忽略清理失败
      }
    }
  })

  it('同包裸函数 Save(dataDir, &Config{}) 不命中 *gorm.DB Save source 规则', async function () {
    const code = `
package main

type Config struct {
    Name string
}

func Save(dataDir string, cfg *Config) error {
    return nil
}

func handle(dataDir string) {
    Save(dataDir, &Config{})
    sink(dataDir)
}

func main() {
    handle("placeholder")
}
`
    const ruleConfig = makeRuleConfig({
      FuncCallArgTaintSource: [
        { fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' },
      ],
    })
    const findings = await analyzeGoCode(code, ruleConfig)
    assert.strictEqual(countFindings(findings), 0)
  })

  it('同包裸函数 Unmarshal(data) 不命中 encoding/json Unmarshal source 规则', async function () {
    const code = `
package main

func Unmarshal(data []byte) {
}

func handle(data []byte) {
    Unmarshal(data)
    sink(string(data))
}

func main() {
    handle([]byte("placeholder"))
}
`
    const ruleConfig = makeRuleConfig({
      FuncCallArgTaintSource: [
        { fsig: 'Unmarshal', calleeType: 'encoding/json', args: ['0'], kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' },
      ],
    })
    const findings = await analyzeGoCode(code, ruleConfig)
    assert.strictEqual(countFindings(findings), 0)
  })

  it('同包裸函数 ReadFile(path) 不命中 *gorm.DB ReadFile 返回 source 规则', async function () {
    const code = `
package main

func ReadFile(path string) string {
    return ""
}

func handle(path string) {
    content := ReadFile(path)
    sink(content)
}

func main() {
    handle("placeholder")
}
`
    const ruleConfig = makeRuleConfig({
      FuncCallReturnValueTaintSource: [
        { fsig: 'ReadFile', calleeType: '*gorm.DB', values: ['0'], kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' },
      ],
    })
    const findings = await analyzeGoCode(code, ruleConfig)
    assert.strictEqual(countFindings(findings), 0)
  })

  it('db.Save(input) 的 MemberAccess 调用仍命中 *gorm.DB Save source 规则', async function () {
    const code = `
package main

import "gorm.io/gorm"

var db *gorm.DB

func handle(db *gorm.DB, input string) {
    db.Save(input)
    sink(input)
}

func main() {
    handle(db, "placeholder")
}
`
    const ruleConfig = makeRuleConfig({
      FuncCallArgTaintSource: [
        { fsig: 'Save', calleeType: '*gorm.DB', args: ['0'], kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' },
      ],
    })
    const findings = await analyzeGoCode(code, ruleConfig)
    assert.ok(countFindings(findings) > 0, `expected >=1 finding, got ${countFindings(findings)}`)
  })

  it('db.Save(input) 的返回值仍命中 *gorm.DB Save 返回 source 规则', async function () {
    const code = `
package main

import "gorm.io/gorm"

var db *gorm.DB

func handle(db *gorm.DB, input string) {
    ret := db.Save(input)
    sink(ret)
}

func main() {
    handle(db, "placeholder")
}
`
    const ruleConfig = makeRuleConfig({
      FuncCallReturnValueTaintSource: [
        { fsig: 'Save', calleeType: '*gorm.DB', values: ['0'], kind: 'GO_INPUT', scopeFile: 'all', scopeFunc: 'all' },
      ],
    })
    const findings = await analyzeGoCode(code, ruleConfig)
    assert.ok(countFindings(findings) > 0, `expected >=1 finding, got ${countFindings(findings)}`)
  })
})

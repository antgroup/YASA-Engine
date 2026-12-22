import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const starter = require('../../src/interface/starter')

describe('TypeScript ESM .js 扩展名跨文件导入解析', () => {
  it('import "./helper.js" 在源码为 helper.ts 时应正确跨文件传播污点', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ts-esm-'))
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'helper.ts'),
        `import { exec } from 'child_process';\nexport function runCmd(input: string) {\n  exec(input);\n}\n`,
        'utf8'
      )
      fs.writeFileSync(
        path.join(tmpDir, 'index.ts'),
        `import { runCmd } from './helper.js';\nexport function handle(req: any) {\n  runCmd(req.query);\n}\n`,
        'utf8'
      )

      const res = await starter.execute(null, [
        '--sourcePath',
        tmpDir,
        '--language',
        'javascript',
        '--analyzer',
        'JavaScriptAnalyzer',
        '--checkerPackIds',
        'taint-flow-javascript-default',
        '--ruleConfigFile',
        path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json'),
        '--report',
        path.join(tmpDir, 'report'),
      ])

      const findings = res?.taintflow || []
      assert.ok(
        findings.some((f: any) => String(f.ruleName).includes('exec')),
        `Expected cross-file taint finding via ./helper.js -> helper.ts, got ${findings.length}`
      )
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

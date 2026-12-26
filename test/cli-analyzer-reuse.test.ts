import * as assert from 'assert'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import { describe, it } from 'mocha'
import * as os from 'os'
import * as path from 'path'

type Step = { ext: string; args: string[]; config?: { analyzer: string }; tegg?: boolean }

// Each scenario starts with a clean Config, shared by every call in that scenario.
async function initialize(steps: Step[]) {
  const { initAnalyzer } = require('../src/interface/starter')
  const config = require('../src/config')
  const results = []
  for (const [index, step] of steps.entries()) {
    const dir = path.resolve('project ' + index)
    fs.mkdirSync(dir)
    fs.writeFileSync(path.join(dir, 'example.' + step.ext), '')
    if (step.tegg) {
      fs.mkdirSync(path.join(dir, 'src'))
      fs.writeFileSync(path.join(dir, 'module.yml'), '')
      fs.writeFileSync(path.join(dir, 'package.json'), '{"dependencies":{"eggjs":"1"}}')
    }
    if (step.config) fs.writeFileSync('choice.json', JSON.stringify(step.config))
    const analyzer = await initAnalyzer(dir, [
      '--report',
      path.resolve('report' + index),
      '--checkerIds',
      'callgraph',
      ...step.args,
    ])
    results.push([config.language, config.analyzer, analyzer.constructor.name])
  }
  fs.writeFileSync('results.json', JSON.stringify(results))
}

function run(steps: Step[]) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'analyzer-reuse-'))
  try {
    const child = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, JSON.stringify(steps)], {
      cwd,
      encoding: 'utf8',
      timeout: 60000,
    })
    if (child.error) throw child.error
    assert.strictEqual(child.status, 0, child.stdout + child.stderr)
    return JSON.parse(fs.readFileSync(path.join(cwd, 'results.json'), 'utf8'))
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true })
  }
}

if (require.main === module) {
  initialize(JSON.parse(process.argv[2])).catch(error => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  describe('CLI analyzer reuse', function () {
    this.timeout(65000)
    const ts = { ext: 'ts', args: ['--language=ts'] }
    const go = { ext: 'go', args: ['--language', 'go'] }
    const python = { ext: 'py', args: ['--language', 'python'] }
    const jsResult = ['javascript', 'JavaScriptAnalyzer', 'JsAnalyzer']
    const goResult = ['golang', 'GoAnalyzer', 'GoAnalyzer']

    it('switches from TypeScript to Go and Python', () => {
      const rows = run([ts, go, python])
      assert.deepStrictEqual(rows[0], jsResult)
      assert.deepStrictEqual(rows[1], goResult, 'expected GoAnalyzer after TypeScript, got ' + rows[1])
      assert.deepStrictEqual(rows[2], ['python', 'PythonAnalyzer', 'PythonAnalyzer'])
    })

    it('switches from Go to TypeScript after repeated Go calls', () => {
      const rows = run([go, go, ts])
      assert.deepStrictEqual(rows.slice(0, 2), [goResult, goResult])
      assert.deepStrictEqual(rows[2], jsResult, 'expected JavaScriptAnalyzer after Go, got ' + rows[2])
    })

    it('resumes switching after a call without a language', () => {
      const rows = run([go, { ext: 'go', args: [] }, ts, python])
      assert.deepStrictEqual(rows.slice(0, 2), [goResult, goResult])
      assert.deepStrictEqual(rows[3], ['python', 'PythonAnalyzer', 'PythonAnalyzer'], 'expected Python, got ' + rows[3])
    })

    it('redetects a plain project after an intervening Go request', () => {
      const rows = run([{ ...ts, tegg: true }, { ext: 'js', args: [] }, go, ts])
      assert.deepStrictEqual(rows[0], ['javascript', 'EggAnalyzer', 'EggAnalyzer'])
      assert.deepStrictEqual(rows[3], jsResult, 'expected plain TypeScript, got ' + rows[3])
    })

    it('honors an explicit analyzer matching the previous selection', () => {
      const explicit = { ...ts, args: ['--analyzer=GoAnalyzer', ...ts.args] }
      assert.deepStrictEqual(run([go, explicit]), [goResult, goResult])
    })

    it('honors a configured analyzer matching the previous selection', () => {
      const configured = {
        ...go,
        args: [...go.args, '--configFilePath', 'choice.json'],
        config: { analyzer: 'JavaScriptAnalyzer' },
      }
      assert.deepStrictEqual(run([ts, configured]), [jsResult, jsResult])
    })
  })
}

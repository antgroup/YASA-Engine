import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const { parseSingleFile: parseSingleFilePython } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => unknown
}
const { findAgentUniverseEntryPointAndSource } =
  require('../../src/engine/analyzer/python/agentuniverse/entrypoint-collector/agentuniverse-entrypoint') as {
    findAgentUniverseEntryPointAndSource: (
      filenameAstObj: Record<string, unknown>,
      dir: string
    ) => {
      agentUniverseEntryPointArray: Array<{
        filePath?: string
        functionName?: string
        attribute?: string
        framework?: string
      }>
      agentUniverseEntryPointSourceArray: unknown[]
    }
  }
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const Config = require('../../src/config') as Record<string, unknown>
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => {
    clearResult: () => void
    printAndAppend: (...args: unknown[]) => void
    getResult?: () => string
  }
}

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

const AU_AGENT_SOURCE = [
  'from agentuniverse.agent.agent_template import AgentTemplate',
  '',
  'class MyAgent(AgentTemplate):',
  '    def execute(self):',
  '        return "ok"',
  '',
].join('\n')

const AU_CONFIG_YAML = ['module: my_agent', 'class: MyAgent', ''].join('\n')

const FLASK_SINGLE_FILE_SOURCE = [
  'import os',
  'from flask import Flask, request',
  '',
  'app = Flask(__name__)',
  '',
  '@app.route("/run")',
  'def run():',
  '    cmd = request.args.get("cmd")',
  '    os.system(cmd)',
  '',
].join('\n')

type SarifResult = {
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
  }
  sinkInfo?: {
    sinkRule?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
}

/**
 * Create a temporary AgentUniverse fixture directory containing a dependency file,
 * a YAML config binding, and a Python agent module.
 *
 * @returns Paths to the created temporary directory and Python file.
 */
function createAuFixture(): { projectDir: string; agentFile: string } {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-au-fixture-'))
  const agentFile = path.join(projectDir, 'my_agent.py')
  fs.writeFileSync(path.join(projectDir, 'pyproject.toml'), '[project]\nname = "demo"\ndependencies = ["agentuniverse"]\n')
  fs.writeFileSync(path.join(projectDir, 'agent.yaml'), AU_CONFIG_YAML)
  fs.writeFileSync(agentFile, AU_AGENT_SOURCE)
  return { projectDir, agentFile }
}

/**
 * Check whether an error message or captured output mentions ENOTDIR.
 *
 * @param value - Value to inspect.
 * @returns True if ENOTDIR is present.
 */
function containsEnotdir(value: unknown): boolean {
  return String(value ?? '').includes('ENOTDIR')
}

describe('AgentUniverse entrypoint collector single-file path handling', function () {
  it('handles a single Python file without AgentUniverse config without throwing ENOTDIR', function () {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-au-plain-file-'))
    const singleFile = path.join(tempDir, 'server.py')
    try {
      fs.writeFileSync(singleFile, 'x = 1\n')
      const result = findAgentUniverseEntryPointAndSource({ [singleFile]: { body: [] } }, singleFile)
      assert.strictEqual(result.agentUniverseEntryPointArray.length, 0)
      assert.strictEqual(result.agentUniverseEntryPointSourceArray.length, 0)
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  })

  it('resolves the parent directory when scanning a single file inside an AgentUniverse project', function () {
    this.timeout(30000)
    const { projectDir, agentFile } = createAuFixture()
    try {
      const ast = parseSingleFilePython(AU_AGENT_SOURCE, { uastSDKPath: UAST4PY_PATH })
      const result = findAgentUniverseEntryPointAndSource({ [agentFile]: ast }, agentFile)
      assert.strictEqual(result.agentUniverseEntryPointArray.length, 1)
      assert.strictEqual(result.agentUniverseEntryPointArray[0].functionName, 'execute')
      assert.strictEqual(result.agentUniverseEntryPointArray[0].attribute, 'AgentUniverse')
      assert.strictEqual(result.agentUniverseEntryPointArray[0].framework, 'agentuniverse')
    } finally {
      fs.rmSync(projectDir, { recursive: true, force: true })
    }
  })

  it('returns empty results without throwing for a nonexistent path even with AgentUniverse imports', function () {
    this.timeout(30000)
    const missingDir = path.join(os.tmpdir(), `yasa-au-missing-${Date.now()}-${Math.random().toString(16).slice(2)}`)
    const fakeFile = path.join(missingDir, 'my_agent.py')
    const ast = parseSingleFilePython(AU_AGENT_SOURCE, { uastSDKPath: UAST4PY_PATH })
    const result = findAgentUniverseEntryPointAndSource({ [fakeFile]: ast }, missingDir)
    assert.strictEqual(result.agentUniverseEntryPointArray.length, 0)
    assert.strictEqual(result.agentUniverseEntryPointSourceArray.length, 0)
  })

  it('returns empty results without throwing for an empty directory string', function () {
    this.timeout(30000)
    const ast = parseSingleFilePython(AU_AGENT_SOURCE, { uastSDKPath: UAST4PY_PATH })
    const result = findAgentUniverseEntryPointAndSource({ 'my_agent.py': ast }, '')
    assert.strictEqual(result.agentUniverseEntryPointArray.length, 0)
    assert.strictEqual(result.agentUniverseEntryPointSourceArray.length, 0)
  })

  it('preserves normal directory scanning for an AgentUniverse project', function () {
    this.timeout(30000)
    const { projectDir, agentFile } = createAuFixture()
    try {
      const ast = parseSingleFilePython(AU_AGENT_SOURCE, { uastSDKPath: UAST4PY_PATH })
      const result = findAgentUniverseEntryPointAndSource({ [agentFile]: ast }, projectDir)
      assert.strictEqual(result.agentUniverseEntryPointArray.length, 1)
      assert.strictEqual(result.agentUniverseEntryPointArray[0].functionName, 'execute')
      assert.strictEqual(result.agentUniverseEntryPointArray[0].attribute, 'AgentUniverse')
      assert.strictEqual(result.agentUniverseEntryPointArray[0].framework, 'agentuniverse')
      assert.ok(result.agentUniverseEntryPointArray[0].filePath?.endsWith('my_agent.py'))
    } finally {
      fs.rmSync(projectDir, { recursive: true, force: true })
    }
  })

  it('completes an end-to-end single-file Flask scan with taint_flow_python_input without ENOTDIR', async function () {
    this.timeout(60000)
    const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-au-e2e-single-'))
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-au-e2e-report-'))
    const singleFile = path.join(sourceDir, 'app.py')
    const savedConfig = {
      single: Config.single,
      maindir: Config.maindir,
      maindirPrefix: Config.maindirPrefix,
      reportDir: Config.reportDir,
      language: Config.language,
    }
    const capturedLogs: string[] = []
    const origError = console.error
    const origWarn = console.warn
    const origLog = console.log
    console.error = (...args: unknown[]): void => {
      capturedLogs.push(args.map((arg) => String(arg)).join(' '))
      origError(...args)
    }
    console.warn = (...args: unknown[]): void => {
      capturedLogs.push(args.map((arg) => String(arg)).join(' '))
      origWarn(...args)
    }
    console.log = (...args: unknown[]): void => {
      capturedLogs.push(args.map((arg) => String(arg)).join(' '))
      origLog(...args)
    }
    try {
      fs.writeFileSync(singleFile, FLASK_SINGLE_FILE_SOURCE)
      const recorder = recordFindingStr()
      recorder.clearResult()
      await execute(
        null,
        [
          singleFile,
          '--ruleConfigFile',
          path.join(REPO_ROOT, 'resource/python/python-default-rule.json'),
          '--report',
          reportDir,
          '--analyzer',
          'PythonAnalyzer',
          '--checkerIds',
          'taint_flow_python_input',
          '--uastSDKPath',
          UAST4PY_PATH,
        ],
        (...args: unknown[]): void => {
          capturedLogs.push(args.map((arg) => String(arg)).join(' '))
          recorder.printAndAppend(...args)
        }
      )

      const enotdirLines = capturedLogs.filter((line) => containsEnotdir(line))
      assert.strictEqual(enotdirLines.length, 0, `Unexpected ENOTDIR output: ${enotdirLines.join('\n')}`)

      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.strictEqual(fs.existsSync(sarifPath), true, 'Expected report.sarif to be generated')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
      const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
      assert.strictEqual(results.length, 2, `Expected 2 taint findings (HTTP + fullCallGraphMade), got ${results.length}`)
      const httpFinding = results.find((item) => item.entrypoint?.attribute === 'HTTP')
      assert.ok(httpFinding, 'Expected an HTTP entrypoint finding from taint_flow_python_input')
      assert.strictEqual(httpFinding.entrypoint?.functionName, 'run')
      assert.strictEqual(httpFinding.sinkInfo?.sinkRule, 'os.system')
      assert.ok(httpFinding.locations?.[0]?.physicalLocation?.artifactLocation?.uri?.endsWith('app.py'))
      assert.strictEqual(httpFinding.locations?.[0]?.physicalLocation?.region?.startLine, 9)
    } finally {
      console.error = origError
      console.warn = origWarn
      console.log = origLog
      Object.assign(Config, savedConfig)
      fs.rmSync(sourceDir, { recursive: true, force: true })
      fs.rmSync(reportDir, { recursive: true, force: true })
    }
  })
})

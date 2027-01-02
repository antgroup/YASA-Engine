import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const Parser = require('../../src/engine/parser/parser')
const { findSourceOfFuncParam } = require('../../src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint-source')
const {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
} = require('../../src/engine/analyzer/python/inference/entrypoint-collector/inference-default-entrypoint')

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface EntryPointInfo {
  filePath?: string
  functionName?: string
  attribute?: string
  funcLocStart?: number
  funcLocEnd?: number
}

interface SourceInfo {
  path?: string
  scopeFunc?: string
  scopeFile?: string
  kind?: string
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

interface CollectorResult {
  inferenceAiStudioTplEntryPointArray?: EntryPointInfo[]
  inferenceAiStudioTplEntryPointSourceArray?: SourceInfo[]
  inferenceTritonEntryPointArray?: EntryPointInfo[]
  inferenceTritonEntryPointSourceArray?: SourceInfo[]
}

interface SarifFlowLocation {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: {
        startLine?: number
        snippet?: { text?: string; affectedNodeName?: string }
      }
    }
  }
}

interface SarifResult {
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
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLocation[]
    }>
  }>
}

interface ScanOutcome {
  sarifExists: boolean
  results: SarifResult[]
  summaryText: string
}

function parsePythonFiles(files: Record<string, string>): { dir: string; filenameAstObj: Record<string, any> } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-inference-test-'))
  const filenameAstObj: Record<string, any> = {}
  for (const [rel, source] of Object.entries(files)) {
    const filePath = path.join(dir, rel)
    fs.mkdirSync(path.dirname(filePath), { recursive: true })
    fs.writeFileSync(filePath, source)
    filenameAstObj[filePath] = Parser.parseSingleFile(filePath, {
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
    })
  }
  return { dir, filenameAstObj }
}

function runE2EScan(files: Record<string, string>, expectSarif = true): ScanOutcome {
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-inference-e2e-src-'))
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-inference-e2e-rep-'))
  const ruleDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-inference-e2e-rule-'))
  const ruleFile = path.join(ruleDir, 'rule.json')
  const runnerFile = path.join(ruleDir, 'runner.ts')
  try {
    for (const [rel, content] of Object.entries(files)) {
      const fullPath = path.join(srcDir, rel)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content)
    }
    fs.writeFileSync(
      ruleFile,
      JSON.stringify([
        {
          checkerIds: ['taint_flow_python_input'],
          sources: { TaintSource: [] },
          sinks: {
            FuncCallTaintSink: [{ fsig: 'os.system', args: [0] }],
          },
        },
      ])
    )
    const starterPath = path.join(REPO_ROOT, 'src/interface/starter').replace(/\\/g, '/')
    const testUtilsPath = path.join(REPO_ROOT, 'test/test-utils').replace(/\\/g, '/')
    fs.writeFileSync(
      runnerFile,
      [
        `const { execute } = require(${JSON.stringify(starterPath)})`,
        `const { recordFindingStr } = require(${JSON.stringify(testUtilsPath)})`,
        'async function main() {',
        '  const recorder = recordFindingStr()',
        '  recorder.clearResult()',
        `  await execute(null, [${JSON.stringify(srcDir)}, '--ruleConfigFile', ${JSON.stringify(ruleFile)}, '--report', ${JSON.stringify(reportDir)}, '--analyzer', 'PythonAnalyzer', '--checkerIds', 'taint_flow_python_input', '--uastSDKPath', ${JSON.stringify(UAST4PY_PATH)}], recorder.printAndAppend)`,
        '}',
        'main().catch((err) => { console.error(err); process.exit(1) })',
      ].join('\n')
    )
    const tsxCli = path.join(REPO_ROOT, 'node_modules/tsx/dist/cli.mjs')
    execFileSync(process.execPath, [tsxCli, runnerFile], {
      cwd: REPO_ROOT,
      env: process.env,
      stdio: 'pipe',
    })
    const sarifPath = path.join(reportDir, 'report.sarif')
    const summaryPath = path.join(reportDir, 'scan_summary.json')
    const summaryText = fs.existsSync(summaryPath) ? fs.readFileSync(summaryPath, 'utf8') : ''
    const sarifExists = fs.existsSync(sarifPath)
    if (expectSarif) {
      assert.strictEqual(sarifExists, true, `expected report.sarif to exist; summary=${summaryText}`)
    }
    if (!sarifExists) {
      return { sarifExists: false, results: [], summaryText }
    }
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
    return {
      sarifExists: true,
      results: sarif.runs?.flatMap((run) => run.results ?? []) ?? [],
      summaryText,
    }
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
    fs.rmSync(ruleDir, { recursive: true, force: true })
  }
}

function assertFindingTrace(
  result: SarifResult,
  expectedFileName: string,
  expectedFuncName: string,
  expectedSourceLine: number,
  expectedSinkLine: number,
  expectedParamName: string
): void {
  assert.strictEqual(result.entrypoint?.functionName, expectedFuncName)
  assert.strictEqual(result.sinkInfo?.sinkRule, 'os.system')
  const sinkLoc = result.locations?.[0]?.physicalLocation
  assert.strictEqual(sinkLoc?.artifactLocation?.uri?.endsWith(expectedFileName), true)
  assert.strictEqual(sinkLoc?.region?.startLine, expectedSinkLine)

  const flowLocs = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(flowLocs.length >= 2, `expected at least 2 codeFlow nodes, got ${flowLocs.length}`)
  const first = flowLocs[0]?.location?.physicalLocation
  const last = flowLocs[flowLocs.length - 1]?.location?.physicalLocation
  assert.strictEqual(first?.artifactLocation?.uri?.endsWith(expectedFileName), true)
  assert.strictEqual(first?.region?.startLine, expectedSourceLine)
  assert.ok(
    first?.region?.snippet?.text?.includes('SOURCE:'),
    `expected SOURCE: in first trace snippet, got ${first?.region?.snippet?.text}`
  )
  assert.strictEqual(first?.region?.snippet?.affectedNodeName, expectedParamName)
  assert.strictEqual(last?.artifactLocation?.uri?.endsWith(expectedFileName), true)
  assert.strictEqual(last?.region?.startLine, expectedSinkLine)
  assert.ok(
    last?.region?.snippet?.text?.includes('SINK:'),
    `expected SINK: in last trace snippet, got ${last?.region?.snippet?.text}`
  )
}

describe('python-entrypoint-source guards', () => {
  it('filters malformed parameters, non-array parameters, empty filter, and partial loc', () => {
    const nonArrayResult = findSourceOfFuncParam('demo.py', 'f', { parameters: { 0: 'bad' } }, undefined) as SourceInfo[]
    assert.strictEqual(nonArrayResult.length, 0)

    const funcAst = {
      parameters: [
        null,
        undefined,
        { type: 'VariableDeclaration', id: null },
        { type: 'VariableDeclaration', id: { type: 'TuplePattern' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: '' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: '   ' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 123 } },
        { type: 'Identifier', id: { type: 'Identifier', name: 'wrongOuterType' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'first_valid' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'second_valid' } },
      ],
      loc: {
        start: { line: 10, column: 5 },
        end: { line: 12, column: 20 },
      },
    }

    const emptyFilter = findSourceOfFuncParam('demo.py', 'predict_np', funcAst, []) as SourceInfo[]
    assert.strictEqual(emptyFilter.length, 0)

    const undefinedFilter = findSourceOfFuncParam('demo.py', 'predict_np', funcAst, undefined) as SourceInfo[]
    assert.deepStrictEqual(
      undefinedFilter.map((s) => s.path),
      ['first_valid', 'second_valid']
    )
    assert.strictEqual(undefinedFilter[0].kind, 'PYTHON_INPUT')
    assert.strictEqual(undefinedFilter[0].locStart, 10)
    assert.strictEqual(undefinedFilter[0].locColumnStart, 5)
    assert.strictEqual(undefinedFilter[0].locEnd, 12)
    assert.strictEqual(undefinedFilter[0].locColumnEnd, 20)

    const nullFilter = findSourceOfFuncParam('demo.py', 'predict_np', funcAst, null) as SourceInfo[]
    assert.deepStrictEqual(
      nullFilter.map((s) => s.path),
      ['first_valid', 'second_valid']
    )

    const indexed = findSourceOfFuncParam('demo.py', 'predict_np', funcAst, [9]) as SourceInfo[]
    assert.deepStrictEqual(
      indexed.map((s) => s.path),
      ['second_valid']
    )

    for (const loc of [undefined, {}, { start: { line: 3, column: 1 } }, { end: { line: 4, column: 2 } }]) {
      const partial = findSourceOfFuncParam(
        'demo.py',
        'predict_np',
        { parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'x' } }], loc },
        [0]
      ) as SourceInfo[]
      assert.strictEqual(partial.length, 1)
      assert.strictEqual(partial[0].path, 'x')
    }
  })
})

describe('inference-default-entrypoint unit guards', () => {
  it('skips preserved self parameter on synthetic AST and avoids marking sole self', () => {
    const filenameAstObj = {
      '/proj/model.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { name: 'TritonPythonModel' },
            body: [
              {
                type: 'FunctionDefinition',
                id: { name: 'execute' },
                _meta: { decorators: [] },
                parameters: [
                  { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } },
                  { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'requests' } },
                ],
                loc: { start: { line: 2, column: 5 }, end: { line: 3, column: 20 } },
              },
            ],
          },
        ],
      },
      '/proj/empty.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { name: 'TritonPythonModel' },
            body: [
              {
                type: 'FunctionDefinition',
                id: { name: 'execute' },
                _meta: { decorators: [] },
                parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } }],
                loc: { start: { line: 2, column: 5 }, end: { line: 3, column: 12 } },
              },
            ],
          },
        ],
      },
      '/proj/malformed.py': {
        body: {},
      },
    }

    const result = findInferenceTritonEntryPointAndSource(filenameAstObj, '/proj') as CollectorResult
    assert.strictEqual(result.inferenceTritonEntryPointArray?.length, 2)
    assert.strictEqual(result.inferenceTritonEntryPointSourceArray?.length, 1)
    assert.strictEqual(result.inferenceTritonEntryPointSourceArray?.[0].path, 'requests')
    assert.strictEqual(result.inferenceTritonEntryPointSourceArray?.[0].scopeFunc, 'execute')
  })

  it('guards against circular MemberAccess and deep nested Sequence/destructuring ASTs', () => {
    const cyclicSuper: any = {
      type: 'MemberAccess',
      computed: false,
      property: { type: 'Identifier', name: 'MayaBaseHandler' },
    }
    cyclicSuper.object = cyclicSuper

    let deepSuper: any = { type: 'Identifier', name: 'maya' }
    for (let i = 0; i < 80; i++) {
      deepSuper = {
        type: 'MemberAccess',
        computed: false,
        object: deepSuper,
        property: { type: 'Identifier', name: i === 79 ? 'MayaBaseHandler' : `m${i}` },
      }
    }

    let deepSequence: any = {
      type: 'AssignmentExpression',
      left: { type: 'Identifier', name: 'm' },
      right: { type: 'Identifier', name: 'Local' },
    }
    for (let i = 0; i < 80; i++) {
      deepSequence = { type: 'Sequence', expressions: [deepSequence] }
    }

    let deepTarget: any = { type: 'Identifier', name: 'm' }
    for (let i = 0; i < 80; i++) {
      deepTarget = { type: 'TupleExpression', elements: [deepTarget] }
    }

    const filenameAstObj = {
      '/proj/cycle.py': {
        body: [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 'maya' },
            init: {
              type: 'ImportExpression',
              from: null,
              imported: { type: 'Literal', value: 'maya' },
            },
          },
          {
            type: 'ClassDefinition',
            id: { name: 'CyclicHandler' },
            supers: [cyclicSuper],
            body: [
              {
                type: 'FunctionDefinition',
                id: { name: 'predict_np' },
                parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'inputs' } }],
              },
            ],
          },
          {
            type: 'ClassDefinition',
            id: { name: 'DeepSuperHandler' },
            supers: [deepSuper],
            body: [
              {
                type: 'FunctionDefinition',
                id: { name: 'predict_np' },
                parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'inputs' } }],
              },
            ],
          },
          deepSequence,
          {
            type: 'AssignmentExpression',
            left: deepTarget,
            right: { type: 'Identifier', name: 'Local' },
          },
        ],
      },
    }

    const result = findInferenceAiStudioTplEntryPointAndSource(filenameAstObj, '/proj') as CollectorResult
    assert.strictEqual(result.inferenceAiStudioTplEntryPointArray?.length, 0)
    assert.strictEqual(result.inferenceAiStudioTplEntryPointSourceArray?.length, 0)
  })
})

describe('inference-default-entrypoint with real uast4py', () => {
  it('matches trusted MayaBaseHandler forms in source order and rejects untrusted, shadowed, and cross-file bindings', function () {
    this.timeout(30000)
    const trustedAndOrderSource = [
      'class EarlyBeforeImport(maya.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'import maya',
      'import aistudio.maya',
      'import maya as m',
      'import aistudio.maya as am',
      'from aistudio import maya as fm',
      'from maya import MayaBaseHandler as MBH',
      'from aistudio.maya import MayaBaseHandler as AMBH',
      'from other import MayaBaseHandler as OMBH',
      '',
      'class UserHandler:',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class DirectHandler(MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class QualifiedHandler(maya.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class DeepQualifiedHandler(aistudio.maya.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class AliasedModHandler(m.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class AliasedDottedModHandler(am.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class FromModAliasHandler(fm.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class AliasedBaseHandler(MBH):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class AiStudioAliasedBaseHandler(AMBH):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class UntrustedAliasHandler(OMBH):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class LocalObjHandler(local_obj.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class OtherModHandler(other.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'm = local_obj',
      'class ReassignedModHandler(m.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'def maya():',
      '    pass',
      'class DefShadowedModHandler(maya.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'from other import MayaBaseHandler',
      'class ShadowedBareHandler(MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
    ].join('\n')

    const isolatedFileSource = [
      'class UnimportedAliasHandler(m.MayaBaseHandler):',
      '    def predict_np(self, inputs):',
      '        return inputs',
      '',
      'class UnimportedBaseAliasHandler(MBH):',
      '    def predict_np(self, inputs):',
      '        return inputs',
    ].join('\n')

    const parsed = parsePythonFiles({
      'handlers.py': trustedAndOrderSource,
      'isolated.py': isolatedFileSource,
    })
    try {
      const result = findInferenceAiStudioTplEntryPointAndSource(parsed.filenameAstObj, parsed.dir) as CollectorResult
      const eps = result.inferenceAiStudioTplEntryPointArray ?? []
      const sources = result.inferenceAiStudioTplEntryPointSourceArray ?? []
      assert.strictEqual(eps.length, 9)
      assert.deepStrictEqual(
        eps.map((ep) => ep.funcLocStart),
        [15, 19, 23, 27, 31, 35, 39, 43, 47]
      )
      assert.ok(eps.every((ep) => ep.filePath?.endsWith('handlers.py')))
      assert.strictEqual(sources.length, 9)
      assert.ok(sources.every((s) => s.path === 'inputs' && s.scopeFunc === 'predict_np'))
    } finally {
      fs.rmSync(parsed.dir, { recursive: true, force: true })
    }
  })

  it('handles Triton instance, staticmethod, classmethod, and builtins.classmethod in separate files', function () {
    this.timeout(30000)
    const parsed = parsePythonFiles({
      'triton_instance.py': [
        'class TritonPythonModel:',
        '    def execute(self, requests):',
        '        return requests',
      ].join('\n'),
      'triton_staticmethod.py': [
        'class TritonPythonModel:',
        '    @staticmethod',
        '    def execute(static_requests):',
        '        return static_requests',
      ].join('\n'),
      'triton_classmethod.py': [
        'class TritonPythonModel:',
        '    @classmethod',
        '    def execute(cls, class_requests):',
        '        return class_requests',
      ].join('\n'),
      'triton_builtins_classmethod.py': [
        'import builtins',
        '',
        'class TritonPythonModel:',
        '    @builtins.classmethod',
        '    def execute(kls, qualified_class_requests):',
        '        return qualified_class_requests',
      ].join('\n'),
      'other_class.py': [
        'class OtherClass:',
        '    def execute(self, ignored):',
        '        return ignored',
      ].join('\n'),
    })
    try {
      const result = findInferenceTritonEntryPointAndSource(parsed.filenameAstObj, parsed.dir) as CollectorResult
      const eps = result.inferenceTritonEntryPointArray ?? []
      const sources = result.inferenceTritonEntryPointSourceArray ?? []
      assert.strictEqual(eps.length, 4)
      assert.deepStrictEqual(
        sources.map((s) => s.path),
        ['requests', 'static_requests', 'class_requests', 'qualified_class_requests']
      )
    } finally {
      fs.rmSync(parsed.dir, { recursive: true, force: true })
    }
  })

  it('tracks builtins decorator aliases and ignores shadowed, untrusted, or call-form decorators', function () {
    this.timeout(30000)
    const parsed = parsePythonFiles({
      'aliased_builtins_mod.py': [
        'import builtins as b',
        'class TritonPythonModel:',
        '    @b.classmethod',
        '    def execute(kls, aliased_mod_requests):',
        '        return aliased_mod_requests',
      ].join('\n'),
      'aliased_cm.py': [
        'from builtins import classmethod as cm',
        'class TritonPythonModel:',
        '    @cm',
        '    def execute(kls, aliased_cm_requests):',
        '        return aliased_cm_requests',
      ].join('\n'),
      'aliased_sm.py': [
        'from builtins import staticmethod as sm',
        'class TritonPythonModel:',
        '    @sm',
        '    def execute(aliased_sm_requests):',
        '        return aliased_sm_requests',
      ].join('\n'),
      'untrusted_mod_dec.py': [
        'import other',
        'class TritonPythonModel:',
        '    @other.classmethod',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
      'call_form_dec.py': [
        'class TritonPythonModel:',
        '    @classmethod()',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
      'top_level_shadow.py': [
        'def classmethod(fn):',
        '    return fn',
        'class TritonPythonModel:',
        '    @classmethod',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
      'class_body_shadow.py': [
        'class TritonPythonModel:',
        '    def classmethod(fn):',
        '        return fn',
        '    @classmethod',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
      'shadowed_builtins_alias.py': [
        'import builtins as b',
        'b = other_obj',
        'class TritonPythonModel:',
        '    @b.classmethod',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
    })
    try {
      const result = findInferenceTritonEntryPointAndSource(parsed.filenameAstObj, parsed.dir) as CollectorResult
      const sources = result.inferenceTritonEntryPointSourceArray ?? []
      assert.deepStrictEqual(
        sources.map((s) => s.path),
        [
          'aliased_mod_requests',
          'aliased_cm_requests',
          'aliased_sm_requests',
          'first_arg',
          'first_arg',
          'first_arg',
          'first_arg',
          'first_arg',
        ]
      )
    } finally {
      fs.rmSync(parsed.dir, { recursive: true, force: true })
    }
  })

  it('tracks Sequence chained/tuple assignments and preserves bindings across bare type annotations', function () {
    this.timeout(30000)
    const parsedAi = parsePythonFiles({
      'chained_mod.py': [
        'import maya as m',
        'm = another = Local',
        'class H(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'chained_symbol.py': [
        'from maya import MayaBaseHandler as MBH',
        'MBH = other_alias = Local',
        'class H(MBH):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'tuple_unpack.py': [
        'import maya as m',
        'm, n = Local, Local',
        'class H(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'reimport_after_chain.py': [
        'import maya as m',
        'm = another = Local',
        'import maya as m',
        'class RestoredHandler(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'bare_ann_mod.py': [
        'import maya as m',
        'm: object',
        'class KeptMod(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
        'm: object = Local',
        'class DroppedModAfterInit(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'assign_none_mod.py': [
        'import maya as m',
        'm = None',
        'class DroppedModAfterNone(m.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
      'bare_ann_symbol.py': [
        'from maya import MayaBaseHandler as MBH',
        'MBH: object',
        'class KeptSym(MBH):',
        '    def predict_np(self, inputs):',
        '        return inputs',
        'MBH: object = Local',
        'class DroppedSymAfterInit(MBH):',
        '    def predict_np(self, inputs):',
        '        return inputs',
      ].join('\n'),
    })
    const parsedTriton = parsePythonFiles({
      'chained_cm.py': [
        'from builtins import classmethod as cm',
        'class TritonPythonModel:',
        '    cm = alias = identity',
        '    @cm',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
      'bare_ann_cm.py': [
        'from builtins import classmethod as cm',
        'class TritonPythonModel:',
        '    cm: object',
        '    @cm',
        '    def execute(cls, kept_cm_requests):',
        '        return kept_cm_requests',
      ].join('\n'),
      'ann_init_cm.py': [
        'from builtins import classmethod as cm',
        'class TritonPythonModel:',
        '    cm: object = identity',
        '    @cm',
        '    def execute(first_arg, second_arg):',
        '        return first_arg',
      ].join('\n'),
    })
    try {
      const aiResult = findInferenceAiStudioTplEntryPointAndSource(
        parsedAi.filenameAstObj,
        parsedAi.dir
      ) as CollectorResult
      const aiEps = aiResult.inferenceAiStudioTplEntryPointArray ?? []
      assert.strictEqual(aiEps.length, 3)
      assert.deepStrictEqual(
        aiEps.map((ep) => `${path.basename(ep.filePath ?? '')}:${ep.funcLocStart}`),
        ['reimport_after_chain.py:5', 'bare_ann_mod.py:4', 'bare_ann_symbol.py:4']
      )

      const tritonResult = findInferenceTritonEntryPointAndSource(
        parsedTriton.filenameAstObj,
        parsedTriton.dir
      ) as CollectorResult
      const tritonSources = tritonResult.inferenceTritonEntryPointSourceArray ?? []
      assert.deepStrictEqual(
        tritonSources.map((s) => s.path),
        ['first_arg', 'kept_cm_requests', 'first_arg']
      )
    } finally {
      fs.rmSync(parsedAi.dir, { recursive: true, force: true })
      fs.rmSync(parsedTriton.dir, { recursive: true, force: true })
    }
  })
})

describe('inference taint flow end-to-end with real uast4py', () => {
  it('detects taint flow for Triton instance execute across both phases and excludes decoy sink', function () {
    this.timeout(30000)
    const outcome = runE2EScan({
      'model.py': [
        'import os',
        '',
        'class OtherHelper:',
        '    def execute(self, requests):',
        '        os.system(requests)',
        '        return requests',
        '',
        'class TritonPythonModel:',
        '    def execute(self, requests):',
        '        os.system(requests)',
        '        return requests',
      ].join('\n'),
    })
    assert.strictEqual(outcome.results.length, 2)
    const inferenceResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'inference')
    const fcgResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'fullCallGraphMade')
    assert.strictEqual(inferenceResults.length, 1)
    assert.strictEqual(fcgResults.length, 1)
    assertFindingTrace(inferenceResults[0], 'model.py', 'execute', 9, 10, 'requests')
    assertFindingTrace(fcgResults[0], 'model.py', 'execute', 9, 10, 'requests')
    assert.ok(outcome.results.every((r) => r.locations?.[0]?.physicalLocation?.region?.startLine !== 5))
  })

  it('detects taint flow for Triton @classmethod execute(cls, requests) across both phases', function () {
    this.timeout(30000)
    const outcome = runE2EScan({
      'model.py': [
        'import os',
        '',
        'class TritonPythonModel:',
        '    @classmethod',
        '    def execute(cls, requests):',
        '        os.system(requests)',
        '        return requests',
      ].join('\n'),
    })
    assert.strictEqual(outcome.results.length, 2)
    const inferenceResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'inference')
    const fcgResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'fullCallGraphMade')
    assert.strictEqual(inferenceResults.length, 1)
    assert.strictEqual(fcgResults.length, 1)
    assertFindingTrace(inferenceResults[0], 'model.py', 'execute', 5, 6, 'requests')
    assertFindingTrace(fcgResults[0], 'model.py', 'execute', 5, 6, 'requests')
  })

  it('detects taint flow for qualified maya.MayaBaseHandler subclass predict_np across both phases', function () {
    this.timeout(30000)
    const outcome = runE2EScan({
      'handler.py': [
        'import os',
        'import maya',
        '',
        'class MyHandler(maya.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        os.system(inputs)',
        '        return inputs',
      ].join('\n'),
    })
    assert.strictEqual(outcome.results.length, 2)
    const inferenceResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'inference')
    const fcgResults = outcome.results.filter((r) => r.entrypoint?.attribute === 'fullCallGraphMade')
    assert.strictEqual(inferenceResults.length, 1)
    assert.strictEqual(fcgResults.length, 1)
    assertFindingTrace(inferenceResults[0], 'handler.py', 'predict_np', 5, 6, 'inputs')
    assertFindingTrace(fcgResults[0], 'handler.py', 'predict_np', 5, 6, 'inputs')
  })

  it('produces zero inference entrypoints and zero findings for untrusted local_obj/other MayaBaseHandler bases', function () {
    this.timeout(30000)
    const negativeFiles = {
      'other.py': ['class MayaBaseHandler:', '    pass'].join('\n'),
      'handler.py': [
        'import os',
        'import other',
        '',
        'class local_obj:',
        '    class MayaBaseHandler:',
        '        pass',
        '',
        'class LocalHandler(local_obj.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        os.system(inputs)',
        '        return inputs',
        '',
        'class OtherHandler(other.MayaBaseHandler):',
        '    def predict_np(self, inputs):',
        '        os.system(inputs)',
        '        return inputs',
      ].join('\n'),
    }
    const parsed = parsePythonFiles(negativeFiles)
    try {
      const collected = findInferenceAiStudioTplEntryPointAndSource(
        parsed.filenameAstObj,
        parsed.dir
      ) as CollectorResult
      assert.strictEqual(collected.inferenceAiStudioTplEntryPointArray?.length, 0)
      assert.strictEqual(collected.inferenceAiStudioTplEntryPointSourceArray?.length, 0)
    } finally {
      fs.rmSync(parsed.dir, { recursive: true, force: true })
    }
    const outcome = runE2EScan(negativeFiles, false)
    assert.strictEqual(outcome.sarifExists, false)
    assert.strictEqual(outcome.results.length, 0)
    assert.ok(outcome.summaryText.length > 0, 'expected scan_summary.json to be written')
  })
})

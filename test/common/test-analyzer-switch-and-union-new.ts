import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { afterEach, before, beforeEach, describe, it } from 'mocha'

const Analyzer = require('../../src/engine/analyzer/common/analyzer')
const { ObjectValue, PrimitiveValue, Scoped, UndefinedValue, UnionValue } =
  require('../../src/engine/util/value-util').ValueUtil
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const { getGlobalSymbolTable, setGlobalSymbolTable } = require('../../src/util/global-registry')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

function literal(value: unknown): any {
  return { type: 'Literal', value }
}

function primitive(value: unknown): any {
  return new PrimitiveValue('<pr67>', String(value), value)
}

function switchRun(discriminant: any, tests: any[], evaluated = new Map<any, any>()): any {
  const bodies = tests.map((_, index) => ({ type: 'BlockStatement', label: index }))
  const seen: number[] = []
  const evaluatedTests: any[] = []
  const states: any[] = []
  const scope = new Scoped('', { sid: '<switch>' })
  const state = { brs: '', br_index: 0, pcond: [], callstack: [], einfo: {} }
  const node = {
    discriminant: { type: 'Identifier', name: 'selection' },
    cases: tests.map((test, index) => ({ test, body: bodies[index] })),
  }
  const analyzer = {
    processInstruction(_scope: any, instruction: any, branchState: any) {
      if (instruction === node.discriminant) return discriminant
      if (bodies.includes(instruction)) {
        seen.push(instruction.label)
        states.push(branchState)
        return new UndefinedValue()
      }
      evaluatedTests.push(instruction)
      return evaluated.has(instruction) ? evaluated.get(instruction) : instruction
    },
  }
  const result = Analyzer.prototype.processSwitchStatement.call(analyzer, scope, node, state)
  return { seen, states, state, evaluatedTests, result }
}

describe('Analyzer switch selection', function () {
  it('selects a matching case after an earlier default', function () {
    assert.deepStrictEqual(switchRun(literal(2), [null, literal(1), literal(2)]).seen, [2])
  })

  it('selects the first explicit match regardless of default position', function () {
    assert.deepStrictEqual(switchRun(primitive(2), [literal(2), null, literal(2)]).seen, [0])
  })

  it('runs a leading default only when every explicit case is disproved', function () {
    assert.deepStrictEqual(switchRun(primitive(9), [null, literal(1), literal(2)]).seen, [0])
  })

  it('recognizes the Java parser Noop default marker', function () {
    const fallback = { type: 'Noop' }
    assert.deepStrictEqual(switchRun(primitive('2'), [fallback, literal('2')]).seen, [1])
    assert.deepStrictEqual(switchRun(primitive('9'), [fallback, literal('2')]).seen, [0])
  })

  it('returns undefined when no case matches and there is no default', function () {
    const result = switchRun(primitive(9), [literal(1), literal(2)])
    assert.deepStrictEqual(result.seen, [])
    assert.strictEqual(result.result.vtype, 'undefine')
  })

  for (const value of [0, false, '', null]) {
    it(`recognizes the primitive constant ${String(value)}`, function () {
      assert.deepStrictEqual(switchRun(primitive(value), [null, literal(value)]).seen, [1])
    })
  }

  it('recognizes raw_value primitives without a Literal type', function () {
    assert.deepStrictEqual(switchRun({ vtype: 'primitive', raw_value: 2 }, [null, literal(2)]).seen, [1])
  })

  it('recognizes an explicit undefined scalar while leaving unresolved primitives conservative', function () {
    assert.deepStrictEqual(switchRun(literal(undefined), [null, literal(undefined)]).seen, [1])
    assert.deepStrictEqual(switchRun(primitive(undefined), [null, literal(2)]).seen, [0, 1])
  })

  it('uses strict scalar equality for constant cases', function () {
    assert.deepStrictEqual(switchRun(primitive(2), [literal('2'), null, literal(2)]).seen, [2])
  })

  it('evaluates a constant case expression once', function () {
    const identifier = { type: 'Identifier', name: 'KNOWN_CASE' }
    const result = switchRun(primitive(2), [null, identifier], new Map([[identifier, primitive(2)]]))
    assert.deepStrictEqual(result.seen, [1])
    assert.deepStrictEqual(result.evaluatedTests, [identifier])
  })

  it('preserves all forks for a dynamic discriminant', function () {
    const result = switchRun({ vtype: 'symbol' }, [null, literal(1), literal(2)])
    assert.deepStrictEqual(result.seen, [0, 1, 2])
    assert.strictEqual(new Set(result.states).size, 3)
    assert.ok(result.states.every((state: any) => state.parent === result.state))
  })

  it('does not select default or a later match ahead of an unknown case', function () {
    const unknown = { type: 'CallExpression' }
    assert.deepStrictEqual(switchRun(primitive(2), [null, unknown, literal(2)]).seen, [0, 1, 2])
  })

  it('does not evaluate unreachable cases after a definite match', function () {
    const unreachable = { type: 'CallExpression' }
    const result = switchRun(primitive(2), [literal(2), unreachable, null])
    assert.deepStrictEqual(result.seen, [0])
    assert.ok(!result.evaluatedTests.includes(unreachable))
  })

  it('keeps tainted primitive placeholders conservative', function () {
    const source = primitive(2)
    source.taint.addTag('TEST')
    source.taint.markSource()
    assert.deepStrictEqual(switchRun(source, [null, literal(2)]).seen, [0, 1])
  })

  it('does not treat object-valued Literal wrappers as scalar constants', function () {
    assert.deepStrictEqual(switchRun(literal({}), [null, literal(2)]).seen, [0, 1])
  })

  it('handles an empty dynamic switch without trying to merge absent states', function () {
    assert.strictEqual(switchRun({ vtype: 'symbol' }, []).result.vtype, 'undefine')
  })
})

function constructorCandidate(name: string): any {
  return { vtype: 'fclos', sid: name, ast: { fdef: { type: 'FunctionDefinition', name } } }
}

function newRun(callee: any): any {
  const input = primitive('input')
  input.taint.addTag('TEST')
  input.taint.markSource()
  const argument = { type: 'Identifier', name: '__taint_src' }
  const node = { type: 'NewExpression', callee: { type: 'Identifier', name: 'Ctor' }, arguments: [argument] }
  const built: any[] = []
  const branchStates: any[] = []
  const hooks: any[] = []
  const bindings: any[] = []
  let evaluations = 0
  const analyzer = {
    processInstruction(_scope: any, instruction: any) {
      if (instruction === node.callee) return callee
      assert.strictEqual(instruction, argument)
      evaluations++
      return input
    },
    buildCallArgs(_node: any, values: any[], candidate: any) {
      bindings.push(candidate)
      return { args: values.map((value, index) => ({ value, index, kind: 'positional' })) }
    },
    buildNewObject(fdef: any, candidate: any, _state: any, _node: any, _scope: any, info: any) {
      assert.strictEqual(fdef, candidate.ast.fdef)
      built.push(candidate)
      branchStates.push(_state)
      const obj = new ObjectValue('<pr67>', { sid: candidate.sid })
      if (candidate.sid === 'VulnCtor') obj.setMemberValue('payload', info.callArgs.args[0].value)
      return obj
    },
    checkerManager: {
      checkAtNewExprAfter(_analyzer: any, _scope: any, _node: any, _state: any, info: any) {
        hooks.push(info)
      },
    },
    formatScope() {
      return '<test>'
    },
  }
  const scope = new Scoped('', { sid: '<new>' })
  const state = { brs: '', br_index: 0, pcond: [], callstack: [], einfo: {} }
  const result = Analyzer.prototype.processNewObject.call(analyzer, scope, node, state)
  return { result, built, hooks, bindings, evaluations, input, branchStates }
}

describe('Analyzer union constructor dispatch', function () {
  let previousSymbolTable: any
  let previousPreprocessReady: boolean
  beforeEach(function () {
    previousSymbolTable = getGlobalSymbolTable()
    previousPreprocessReady = BasicRuleHandler.getPreprocessReady()
    setGlobalSymbolTable(new SymbolTableManager())
    BasicRuleHandler.setPreprocessReady(true)
  })
  afterEach(function () {
    setGlobalSymbolTable(previousSymbolTable)
    BasicRuleHandler.setPreprocessReady(previousPreprocessReady)
  })
  for (const order of [
    ['SafeCtor', 'VulnCtor'],
    ['VulnCtor', 'SafeCtor'],
  ]) {
    it(`preserves constructors, hooks and object taint for ${order.join(', ')}`, function () {
      const candidates = order.map(constructorCandidate)
      const run = newRun(new UnionValue(candidates))
      assert.deepStrictEqual(run.built, candidates)
      assert.deepStrictEqual(run.bindings, candidates)
      assert.deepStrictEqual(
        run.hooks.map((info: any) => info.fclos),
        candidates
      )
      assert.strictEqual(run.evaluations, 1)
      assert.notStrictEqual(run.branchStates[0], run.branchStates[1])
      assert.strictEqual(run.result.vtype, 'union')
      assert.strictEqual(run.result.value.length, 2)
      assert.ok(run.result.taint.isTaintedRec)
      assert.strictEqual(run.result.value.find((obj: any) => obj.sid === 'VulnCtor').value.payload, run.input)
      assert.ok(run.hooks.every((info: any, index: number) => info.ret === run.result.value[index]))
      assert.notStrictEqual(run.hooks[0].callInfo, run.hooks[1].callInfo)
    })
  }

  it('returns a single object for one valid candidate', function () {
    const candidate = constructorCandidate('VulnCtor')
    const run = newRun(new UnionValue([candidate]))
    assert.strictEqual(run.result.vtype, 'object')
    assert.deepStrictEqual(run.built, [candidate])
  })

  for (const [name, value] of [
    ['undefined', undefined],
    ['null', null],
    ['no ast', { vtype: 'fclos' }],
    ['empty union', new UnionValue([])],
    ['undefined value', new UndefinedValue()],
    ['malformed union', { vtype: 'union', value: null }],
  ]) {
    it(`handles a ${name} callee and still evaluates arguments once`, function () {
      const run = newRun(value)
      assert.strictEqual(run.result.vtype, 'undefine')
      assert.deepStrictEqual(run.built, [])
      assert.deepStrictEqual(run.hooks, [])
      assert.strictEqual(run.evaluations, 1)
    })
  }

  it('flattens nested unions and skips cyclic, duplicate and empty entries', function () {
    const safe = constructorCandidate('SafeCtor')
    const vuln = constructorCandidate('VulnCtor')
    const cycle: any = { vtype: 'union', value: [] }
    cycle.value = [cycle, safe, null, { vtype: 'union', value: [vuln, safe, undefined] }]
    const run = newRun(cycle)
    assert.deepStrictEqual(run.built, [safe, vuln])
    assert.strictEqual(run.result.value.length, 2)
    assert.strictEqual(run.evaluations, 1)
  })

  it('preserves library constructors with an ast binding but no fdef', function () {
    const run = newRun({ vtype: 'symbol', sid: 'LibraryCtor', ast: {} })
    assert.strictEqual(run.result.vtype, 'object')
    assert.strictEqual(run.hooks.length, 1)
  })
})

const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr67-validation-artifacts')
const SINKS = [
  'sinkMatching',
  'sinkUnexecutedDefault',
  'sinkFallback',
  'sinkUnmatched',
  'sinkDynamicDefault',
  'sinkDynamicCase',
  'sinkUnionSafeFirst',
  'sinkUnionVulnFirst',
  'sinkObjectSafeFirst',
  'sinkObjectVulnFirst',
  'sinkAfterMissing',
  'sinkEvaluatedCase',
  'sinkEffectSafeFirst',
  'sinkEffectVulnFirst',
  'sinkClassSafeFirst',
  'sinkClassVulnFirst',
  'sinkClassObjectSafeFirst',
  'sinkClassObjectVulnFirst',
]

function cliSource(language: string): string {
  const java = language === 'java'
  const sourceType = java ? 'String ' : ''
  const start = (name: string, dynamic = false): string =>
    java
      ? `static void ${name}(String __taint_src${dynamic ? ', int selection' : ''}) {`
      : `function ${name}(__taint_src${dynamic ? ', selection' : ''}) {`
  const blocks = [
    `${start('matching')} switch (2) { default: sinkUnexecutedDefault(__taint_src); break; case 2: sinkMatching(__taint_src); break; } }`,
    `${start('fallback')} switch (9) { default: sinkFallback(__taint_src); break; case 2: sinkUnmatched(__taint_src); break; } }`,
    `${start('dynamic', true)} switch (selection) { default: sinkDynamicDefault(__taint_src); break; case 2: sinkDynamicCase(__taint_src); break; } }`,
  ]
  const definitions = SINKS.map((sink) =>
    java ? `static void ${sink}(${sourceType}value) {}` : `function ${sink}(value) {}`
  ).join('\n')
  if (java) return `class Pr67Switch {\n${definitions}\n${blocks.join('\n')}\n}`
  blocks.push(
    `${start('evaluatedCase')} const known = 2; switch (2) { default: sinkUnexecutedDefault(__taint_src); break; case known: sinkEvaluatedCase(__taint_src); break; } }`
  )
  for (const order of ['SafeFirst', 'VulnFirst']) {
    const branches = order === 'SafeFirst' ? 'SafeCtor : VulnCtor' : 'VulnCtor : SafeCtor'
    blocks.push(`${start(`union${order}`, true)}
      let effect = 'safe';
      function recordEffect(value) { effect = value; }
      function SafeCtor(value) { this.payload = 'safe'; effect = 'safe'; }
      function VulnCtor(value) { sinkUnion${order}(value); this.payload = value; recordEffect(value); }
      const Ctor = selection ? ${branches};
      const instance = new Ctor(__taint_src);
      sinkObject${order}(instance.payload);
      sinkEffect${order}(effect);
      class SafeClass { constructor(value) { this.payload = 'safe'; } }
      class VulnClass { constructor(value) { sinkClass${order}(value); this.payload = value; } }
      const ClassCtor = selection ? ${branches.replace(/Ctor/g, 'Class')};
      const classInstance = new ClassCtor(__taint_src);
      sinkClassObject${order}(classInstance.payload);
    }`)
  }
  blocks.push(`${start('missing')} new missingCtor(__taint_src); sinkAfterMissing(__taint_src); }`)
  return `${definitions}\n${blocks.join('\n')}\n`
}

describe('YASA CLI switch and union construction regressions', function () {
  this.timeout(180000)
  for (const language of ['javascript', 'typescript', 'java']) {
    describe(language, function () {
      let findings: string
      before(function () {
        fs.mkdirSync(ARTIFACTS, { recursive: true })
        const project = fs.mkdtempSync(path.join(ARTIFACTS + path.sep, `${language}-`))
        const input = path.join(project, 'input')
        const report = path.join(project, 'report')
        fs.mkdirSync(input)
        const extension = language === 'java' ? 'java' : language === 'typescript' ? 'ts' : 'js'
        fs.writeFileSync(path.join(input, `Pr67Switch.${extension}`), cliSource(language))
        const rules = path.join(project, 'rules.json')
        fs.writeFileSync(
          rules,
          JSON.stringify([
            {
              checkerIds: ['taint_flow_test'],
              sources: { TaintSource: [{ path: '__taint_src' }] },
              sinks: { FuncCallTaintSink: SINKS.map((fsig) => ({ fsig, args: [0] })) },
            },
          ])
        )
        const args = [
          '--require',
          'tsx/cjs',
          'src/main.ts',
          input,
          '--language',
          language === 'typescript' ? 'javascript' : language,
          '--checkerIds',
          'taint_flow_test',
          '--ruleConfigFile',
          rules,
          '--report',
          report,
        ]
        const run = spawnSync(process.execPath, args, {
          cwd: ROOT,
          encoding: 'utf8',
          timeout: 150000,
          maxBuffer: 20 * 1024 * 1024,
          windowsHide: true,
        })
        fs.writeFileSync(
          path.join(project, 'cli.log'),
          `${JSON.stringify([process.execPath, ...args])}\n${run.stdout || ''}${run.stderr || ''}\nExit: ${run.status}\n`
        )
        assert.ifError(run.error)
        assert.strictEqual(run.status, 0, `CLI failed; see ${project}/cli.log`)
        const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
        assert.ok(summary.fileCount >= 1, 'CLI must parse a real source file')
        const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
        const results = sarif.runs.flatMap((run: any) => run.results || [])
        findings = JSON.stringify(results.map((result: any) => result.sinkInfo?.sinkRule))
        assert.ok(results.length > 0, `No findings; see ${project}/cli.log`)
      })

      it('detects the matching case and excludes an unexecuted leading default', function () {
        assert.ok(findings.includes('sinkMatching'))
        assert.ok(!findings.includes('sinkUnexecutedDefault'))
      })

      it('executes default when no explicit case matches', function () {
        assert.ok(findings.includes('sinkFallback'))
        assert.ok(!findings.includes('sinkUnmatched'))
      })

      it('preserves both dynamic switch branches', function () {
        assert.ok(findings.includes('sinkDynamicDefault'))
        assert.ok(findings.includes('sinkDynamicCase'))
      })

      if (language !== 'java') {
        it('matches an evaluated constant case', function () {
          assert.ok(findings.includes('sinkEvaluatedCase'))
        })
        for (const order of ['SafeFirst', 'VulnFirst']) {
          it(`preserves constructor side effects and returned object taint for ${order}`, function () {
            assert.ok(findings.includes(`sinkUnion${order}`))
            assert.ok(findings.includes(`sinkObject${order}`))
            assert.ok(findings.includes(`sinkEffect${order}`))
            assert.ok(findings.includes(`sinkClass${order}`))
            assert.ok(findings.includes(`sinkClassObject${order}`))
          })
        }
        it('continues scanning after an unresolved constructor', function () {
          assert.ok(findings.includes('sinkAfterMissing'))
        })
      }
    })
  }
})

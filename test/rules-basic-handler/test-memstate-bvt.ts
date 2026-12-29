import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const memState = require('../../src/engine/analyzer/common/memState')
const memStateBVT = require('../../src/engine/analyzer/common/memStateBVT')
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const JavaScriptAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const { getGlobalSymbolTable, setGlobalSymbolTable } = require('../../src/util/global-registry')
const {
  ValueUtil: { Scoped, SymbolValue, PrimitiveValue, ObjectValue },
} = require('../../src/engine/util/value-util')

function makeTaintedSymbol(scopeQid: string, name: string, tag = 'JAVA_INPUT') {
  const sym = new SymbolValue(scopeQid, { sid: name, qid: `${scopeQid}.${name}` })
  sym.taint.addTag(tag)
  return sym
}

function makeLiteral(scopeQid: string, val: string) {
  return new PrimitiveValue(scopeQid, val, val, null, 'Literal')
}

function collectUnionLeaves(val: any): any[] {
  if (!val) return []
  if (val.vtype === 'union' && Array.isArray(val.value)) {
    return val.value.flatMap((item: any) => collectUnionLeaves(item))
  }
  return [val]
}

describe('memStateBVT branch isolation and nested merge', function () {
  this.timeout(30000)

  const tempDirs: string[] = []

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true })
      }
    }
  })

  describe('unit: StateBVT write/read/merge invariants', () => {
    let prevSymbolTable: any

    beforeEach(() => {
      prevSymbolTable = getGlobalSymbolTable()
      setGlobalSymbolTable(new SymbolTableManager())
    })

    afterEach(() => {
      setGlobalSymbolTable(prevSymbolTable)
    })

    it('preserves pre-branch taint across multiple writes in a single-branch if', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const taintedCmd = makeTaintedSymbol('fn', 'cmd')
      scope.value.cmd = taintedCmd

      const state = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const substates = memState.forkStates(state, 1)
      const lstate = substates[0]

      const safe1 = makeLiteral('fn', 'safe1')
      const safe2 = makeLiteral('fn', 'safe2')

      memState.writeValue(scope.value, 'cmd', safe1, lstate, scope)
      assert.strictEqual(memState.loadForkedValue(scope.value.cmd, lstate), safe1)

      memState.writeValue(scope.value, 'cmd', safe2, lstate, scope)
      assert.strictEqual(memState.loadForkedValue(scope.value.cmd, lstate), safe2)

      memState.unionValues([scope, scope], substates, state.brs)

      assert.strictEqual(scope.value.cmd.vtype, 'union')
      assert.strictEqual(scope.value.cmd.taint.containsTag('JAVA_INPUT'), true)
      const leaves = collectUnionLeaves(scope.value.cmd)
      assert.ok(leaves.includes(safe2), 'merged union should contain final branch value')
      assert.ok(leaves.includes(taintedCmd), 'merged union should retain pre-branch tainted value')
      assert.ok(!leaves.includes(safe1), 'overwritten intermediate write should not remain in final branch value')
    })

    it('isolates else branch reads from then branch writes (no sibling leak)', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const safeInit = makeLiteral('fn', 'safe_init')
      const tainted = makeTaintedSymbol('fn', 'cmd')
      scope.value.x = safeInit

      const state = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const substates = memState.forkStates(state, 2)
      const [lstate, rstate] = substates

      memState.writeValue(scope.value, 'x', tainted, lstate, scope)

      const inThen = memState.loadForkedValue(scope.value.x, lstate)
      const inElse = memState.loadForkedValue(scope.value.x, rstate)
      assert.strictEqual(inThen, tainted)
      assert.strictEqual(inElse, safeInit)
      assert.strictEqual(inElse.taint.containsTag('JAVA_INPUT'), false)

      memState.unionValues([scope, scope], substates, state.brs)
      assert.strictEqual(scope.value.x.vtype, 'union')
      assert.strictEqual(scope.value.x.taint.containsTag('JAVA_INPUT'), true)
    })

    it('recovers pre-branch taint in else even after multiple writes in then', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const tainted = makeTaintedSymbol('fn', 'cmd')
      scope.value.cmd = tainted

      const state = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const substates = memState.forkStates(state, 2)
      const [lstate, rstate] = substates

      memState.writeValue(scope.value, 'cmd', makeLiteral('fn', 'safe1'), lstate, scope)
      memState.writeValue(scope.value, 'cmd', makeLiteral('fn', 'safe2'), lstate, scope)

      const inElse = memState.loadForkedValue(scope.value.cmd, rstate)
      assert.strictEqual(inElse, tainted)
      assert.strictEqual(inElse.taint.containsTag('JAVA_INPUT'), true)
    })

    it('drops pre-branch taint when both then and else overwrite the variable', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const tainted = makeTaintedSymbol('fn', 'cmd')
      scope.value.cmd = tainted

      const state = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const substates = memState.forkStates(state, 2)
      const [lstate, rstate] = substates

      const safe1 = makeLiteral('fn', 'safe1')
      const safe2 = makeLiteral('fn', 'safe2')
      memState.writeValue(scope.value, 'cmd', safe1, lstate, scope)
      memState.writeValue(scope.value, 'cmd', safe2, rstate, scope)

      memState.unionValues([scope, scope], substates, state.brs)

      assert.strictEqual(scope.value.cmd.taint.containsTag('JAVA_INPUT'), false)
      const leaves = collectUnionLeaves(scope.value.cmd)
      assert.deepStrictEqual(leaves, [safe1, safe2])
    })

    it('does not leak variables newly introduced only in then to else', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const tainted = makeTaintedSymbol('fn', 'fresh')

      const state = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const substates = memState.forkStates(state, 2)
      const [lstate, rstate] = substates

      memState.writeValue(scope.value, 'fresh', tainted, lstate, scope)
      assert.strictEqual(memState.loadForkedValue(scope.value.fresh, rstate), undefined)

      memState.unionValues([scope, scope], substates, state.brs)
      assert.strictEqual(scope.value.fresh, tainted)
    })

    it('collapses only inner BVT during nested if merge without collapsing outer BVT', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const safeInit = makeLiteral('fn', 'safe_init')
      const outerOnly = makeTaintedSymbol('fn', 'outerOnly')
      const tainted1 = makeTaintedSymbol('fn', 't1')
      const tainted2 = makeTaintedSymbol('fn', 't2')
      scope.value.x = safeInit
      scope.value.y = safeInit

      const rootState = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const outerSubstates = memState.forkStates(rootState, 2)
      const [outerL, outerR] = outerSubstates

      // Outer then writes both x and y
      memState.writeValue(scope.value, 'x', tainted1, outerL, scope)
      memState.writeValue(scope.value, 'y', outerOnly, outerL, scope)

      // Inner single-branch if inside outer then writes only x
      const innerSubstates = memState.forkStates(outerL, 1)
      const innerL = innerSubstates[0]
      memState.writeValue(scope.value, 'x', tainted2, innerL, scope)

      // Inner single-branch merge
      memState.unionValues([scope, scope], innerSubstates, outerL.brs)

      // Outer BVT must still exist for both x and y
      assert.strictEqual(scope.value.x.vtype, 'BVT')
      assert.strictEqual(scope.value.y.vtype, 'BVT')

      // Inside outer then after inner if, x is Union(tainted2, tainted1)
      const xAfterInner = memState.loadForkedValue(scope.value.x, outerL)
      assert.strictEqual(xAfterInner.vtype, 'union')
      assert.ok(collectUnionLeaves(xAfterInner).includes(tainted1))
      assert.ok(collectUnionLeaves(xAfterInner).includes(tainted2))

      // Outer else must STILL see clean safeInit for both x and y
      assert.strictEqual(memState.loadForkedValue(scope.value.x, outerR), safeInit)
      assert.strictEqual(memState.loadForkedValue(scope.value.y, outerR), safeInit)

      // Outer merge collapses outer BVT
      memState.unionValues([scope, scope], outerSubstates, rootState.brs)
      assert.strictEqual(scope.value.x.vtype, 'union')
      assert.strictEqual(scope.value.y.vtype, 'union')
      assert.ok(collectUnionLeaves(scope.value.x).includes(safeInit))
      assert.ok(collectUnionLeaves(scope.value.x).includes(tainted1))
      assert.ok(collectUnionLeaves(scope.value.x).includes(tainted2))
    })

    it('merges inner field BVT on an object reassigned in outer branch without collapsing outer object BVT', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const oldObj = new ObjectValue('fn', { sid: 'oldObj', qid: 'fn.oldObj', field: {} })
      const newObj = new ObjectValue('fn', { sid: 'newObj', qid: 'fn.newObj', field: {} })
      const propInit = makeLiteral('fn', 'prop_init')
      const propTainted = makeTaintedSymbol('fn', 'prop_tainted')
      newObj.value.prop = propInit
      scope.value.obj = oldObj

      const rootState = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const outerSubstates = memState.forkStates(rootState, 2)
      const [outerL, outerR] = outerSubstates

      memState.writeValue(scope.value, 'obj', newObj, outerL, scope)

      const innerSubstates = memState.forkStates(outerL, 1)
      const innerL = innerSubstates[0]
      const resolvedObj = memState.loadForkedValue(scope.value.obj, innerL)
      assert.strictEqual(resolvedObj, newObj)

      memState.writeValue(resolvedObj.value, 'prop', propTainted, innerL, resolvedObj)
      memState.unionValues([scope, scope], innerSubstates, outerL.brs)

      // Outer obj BVT remains intact; outer else still reads oldObj
      assert.strictEqual(scope.value.obj.vtype, 'BVT')
      assert.strictEqual(memState.loadForkedValue(scope.value.obj, outerR), oldObj)

      // Inner prop BVT on newObj has been merged into outer-level BVT (or union) without losing propInit/propTainted
      const propAfterInner = memState.loadForkedValue(newObj.value.prop, outerL)
      assert.strictEqual(propAfterInner.vtype, 'union')
      assert.ok(collectUnionLeaves(propAfterInner).includes(propInit))
      assert.ok(collectUnionLeaves(propAfterInner).includes(propTainted))
    })

    it('is a no-op when unionValuesBVT receives an empty lstate.brs (e.g. 0-case switch)', () => {
      const scope = new Scoped('', { sid: 'fn', qid: 'fn', field: {} })
      const safeInit = makeLiteral('fn', 'safe')
      const tainted = makeTaintedSymbol('fn', 'tainted')
      scope.value.x = safeInit

      const rootState = { brs: '', br_index: 0, pcond: [], binfo: {} }
      const [outerL, outerR] = memState.forkStates(rootState, 2)
      memState.writeValue(scope.value, 'x', tainted, outerL, scope)

      memStateBVT.unionValues(scope, undefined, outerL.brs)
      assert.strictEqual(scope.value.x.vtype, 'BVT')
      assert.strictEqual(memState.loadForkedValue(scope.value.x, outerR), safeInit)
    })
  })

  describe('e2e: Java Spring taint flow across single/two-branch/nested if', () => {
    it('eliminates false negatives and false positives across 8 adversarial if patterns', async () => {
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-bvt-java-'))
      tempDirs.push(tmpRoot)

      const srcDir = path.join(tmpRoot, 'project')
      const reportDir = path.join(tmpRoot, 'report')
      const pkgDir = path.join(srcDir, 'src', 'main', 'java', 'com', 'demo')
      fs.mkdirSync(pkgDir, { recursive: true })
      fs.mkdirSync(reportDir, { recursive: true })

      // Minimal pom.xml so SpringAnalyzer is selected
      fs.writeFileSync(
        path.join(srcDir, 'pom.xml'),
        `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>`,
        'utf8'
      )

      const javaSource = `package com.demo;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class BvtBranchController {

    // TP-1: Single-branch if with two reassignments must preserve pre-if taint
    @PostMapping("/tp1")
    public void tp1_doubleAssignSingleIf(@RequestParam("cmd") String cmd, @RequestParam("flag") boolean flag) throws Exception {
        if (flag) {
            cmd = "safe1";
            cmd = "safe2";
        }
        Runtime.getRuntime().exec(cmd);
    }

    // TP-2: Two-branch if/else where then reassigns twice and else uses pre-if taint
    @PostMapping("/tp2")
    public void tp2_elseReadsPreIfTaint(@RequestParam("cmd") String cmd, @RequestParam("flag") boolean flag) throws Exception {
        if (flag) {
            cmd = "safe1";
            cmd = "safe2";
        } else {
            Runtime.getRuntime().exec(cmd);
        }
    }

    // TP-3: Deeply nested if inside outer then; taint flows after inner if
    @PostMapping("/tp3")
    public void tp3_nestedIfTaintPreserved(@RequestParam("cmd") String cmd, @RequestParam("a") boolean a, @RequestParam("b") boolean b) throws Exception {
        String x = "safe";
        if (a) {
            if (b) {
                x = cmd;
            }
            Runtime.getRuntime().exec(x);
        }
    }

    // FP-1: Simple if/else where taint is assigned only in then must NOT leak to else
    @PostMapping("/fp1")
    public void fp1_thenTaintMustNotLeakToElse(@RequestParam("cmd") String cmd, @RequestParam("flag") boolean flag) throws Exception {
        String x = "safe";
        if (flag) {
            x = cmd;
        } else {
            Runtime.getRuntime().exec(x);
        }
    }

    // FP-2: Nested single-branch if inside outer then must NOT collapse outer BVT before else
    @PostMapping("/fp2")
    public void fp2_nestedSingleIfMustNotLeakToElse(@RequestParam("cmd") String cmd, @RequestParam("a") boolean a, @RequestParam("b") boolean b) throws Exception {
        String x = "safe_init";
        if (a) {
            x = cmd;
            if (b) {
                x = cmd + "_extra";
            }
        } else {
            Runtime.getRuntime().exec(x);
        }
    }

    // FP-3: Nested two-branch if/else inside outer then must NOT collapse outer BVT before else
    @PostMapping("/fp3")
    public void fp3_nestedTwoBranchMustNotLeakToElse(@RequestParam("cmd") String cmd, @RequestParam("a") boolean a, @RequestParam("b") boolean b) throws Exception {
        String x = "safe_init";
        if (a) {
            if (b) {
                x = cmd;
            } else {
                x = "safe_inner";
            }
        } else {
            Runtime.getRuntime().exec(x);
        }
    }

    // FP-4: Both branches overwrite cmd with safe literals -> must be sanitized after merge
    @PostMapping("/fp4")
    public void fp4_bothBranchesOverwriteSafe(@RequestParam("cmd") String cmd, @RequestParam("flag") boolean flag) throws Exception {
        if (flag) {
            cmd = "safe1";
        } else {
            cmd = "safe2";
        }
        Runtime.getRuntime().exec(cmd);
    }

    // FP-5: Strong update inside then branch before sink in same branch
    @PostMapping("/fp5")
    public void fp5_intraBranchStrongUpdate(@RequestParam("cmd") String cmd, @RequestParam("flag") boolean flag) throws Exception {
        if (flag) {
            cmd = "safe";
            Runtime.getRuntime().exec(cmd);
        }
    }
}
`
      fs.writeFileSync(path.join(pkgDir, 'BvtBranchController.java'), javaSource, 'utf8')

      const ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java.json')
      const findings: any[] = []
      await execute(
        null,
        [
          '--sourcePath',
          srcDir,
          '--checkerPackIds',
          'taint-flow-java-default',
          '--ruleConfigFile',
          ruleConfigFile,
          '--language',
          'java',
          '--report',
          reportDir,
        ],
        (finding: any) => {
          findings.push(finding)
        }
      )

      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(fs.existsSync(sarifPath), 'report.sarif should be generated')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results = sarif.runs?.[0]?.results || []
      const hitLines = new Set<number>(
        results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine).filter((l: any) => typeof l === 'number')
      )

      // Helper to find line number of exec call inside a named method
      const lines = javaSource.split('\n')
      const findExecLineInMethod = (methodName: string): number => {
        const startIdx = lines.findIndex((l) => l.includes(`void ${methodName}(`))
        assert.ok(startIdx >= 0, `Method ${methodName} not found`)
        for (let i = startIdx; i < lines.length; i++) {
          if (lines[i].includes('Runtime.getRuntime().exec(')) return i + 1
        }
        throw new Error(`No exec() call found in ${methodName}`)
      }

      const tpMethods = ['tp1_doubleAssignSingleIf', 'tp2_elseReadsPreIfTaint', 'tp3_nestedIfTaintPreserved']
      const fpMethods = [
        'fp1_thenTaintMustNotLeakToElse',
        'fp2_nestedSingleIfMustNotLeakToElse',
        'fp3_nestedTwoBranchMustNotLeakToElse',
        'fp4_bothBranchesOverwriteSafe',
        'fp5_intraBranchStrongUpdate',
      ]

      for (const m of tpMethods) {
        const line = findExecLineInMethod(m)
        assert.ok(hitLines.has(line), `Expected finding for ${m} at line ${line}, actual hit lines: ${Array.from(hitLines)}`)
      }
      for (const m of fpMethods) {
        const line = findExecLineInMethod(m)
        assert.ok(!hitLines.has(line), `Unexpected false positive for ${m} at line ${line}, actual hit lines: ${Array.from(hitLines)}`)
      }
      assert.strictEqual(hitLines.size, tpMethods.length)
    })
  })

  describe('e2e: JavaScript taint flow across single/two-branch/nested if', () => {
    it('preserves pre-if taint on double write and isolates else branch in JavaScript', async () => {
      const ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_test.json')
      const prevLanguage = Config.language
      const prevRuleConfigFile = Config.ruleConfigFile
      const prevAnalyzer = Config.analyzer
      const prevCheckerIds = Config.checkerIds
      const prevCheckerPackIds = Config.checkerPackIds
      const prevEntryPointMode = Config.entryPointMode

      const runJsCase = async (code: string, name: string): Promise<number> => {
        Config.language = 'javascript'
        Config.ruleConfigFile = ruleConfigFile
        Config.analyzer = ''
        Config.checkerIds = ['taint_flow_test']
        Config.checkerPackIds = []
        const analyzer = new JavaScriptAnalyzer({
          ...Config,
          language: 'javascript',
          checkers: {
            taint_flow_test: true,
          },
          mode: { intra: true },
          sanity: true,
          ruleConfigFile,
        })
        await analyzer.analyzeSingleFile(code, `/${name}.js`)
        const allFindings = analyzer.getCheckerManager().resultManager.getFindings()
        return Array.isArray(allFindings?.taintflow) ? allFindings.taintflow.length : 0
      }

      try {
        // TP-1: Single-branch if with two reassignments preserves pre-if taint
        assert.ok(
          (await runJsCase(
            `function test(flag) { let cmd = __taint_src; if (flag) { cmd = 'safe1'; cmd = 'safe2'; } __taint_sink(cmd); } test(cond);`,
            'js_tp1'
          )) > 0,
          'JS TP-1 should detect taint after double reassignment in single-branch if'
        )

        // TP-2: Two-branch if/else with two reassignments in then; else reads pre-if taint
        assert.ok(
          (await runJsCase(
            `function test(flag) { let cmd = __taint_src; if (flag) { cmd = 'safe1'; cmd = 'safe2'; } else { __taint_sink(cmd); } } test(cond);`,
            'js_tp2'
          )) > 0,
          'JS TP-2 should detect pre-if taint read in else branch'
        )

        // FP-1: Taint assigned only in then must NOT leak to else
        assert.strictEqual(
          await runJsCase(
            `function test(flag) { let x = 'safe'; if (flag) { x = __taint_src; } else { __taint_sink(x); } } test(cond);`,
            'js_fp1'
          ),
          0,
          'JS FP-1 must not leak then taint into else branch'
        )

        // FP-2: Nested single-branch if inside outer then must NOT collapse outer BVT before else
        assert.strictEqual(
          await runJsCase(
            `function test(a, b) { let x = 'safe'; if (a) { x = __taint_src; if (b) { x = __taint_src + '_2'; } } else { __taint_sink(x); } } test(c1, c2);`,
            'js_fp2'
          ),
          0,
          'JS FP-2 must not leak nested if taint into outer else branch'
        )

        // FP-3: Both branches overwrite with safe constants
        assert.strictEqual(
          await runJsCase(
            `function test(flag) { let cmd = __taint_src; if (flag) { cmd = 'safe1'; } else { cmd = 'safe2'; } __taint_sink(cmd); } test(cond);`,
            'js_fp3'
          ),
          0,
          'JS FP-3 must clear taint when both branches overwrite with safe literals'
        )
      } finally {
        Config.language = prevLanguage
        Config.ruleConfigFile = prevRuleConfigFile
        Config.analyzer = prevAnalyzer
        Config.checkerIds = prevCheckerIds
        Config.checkerPackIds = prevCheckerPackIds
        Config.entryPointMode = prevEntryPointMode
      }
    })
  })

  describe('e2e: PHP taint flow across single/two-branch/nested if', () => {
    it('preserves pre-if taint and prevents nested single-branch if collapse in PHP', async () => {
      const ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_test.json')
      const prevLanguage = Config.language
      const prevRuleConfigFile = Config.ruleConfigFile
      const prevAnalyzer = Config.analyzer
      const prevCheckerIds = Config.checkerIds
      const prevCheckerPackIds = Config.checkerPackIds

      const runPhpCase = async (code: string, name: string): Promise<number> => {
        Config.language = 'php'
        Config.ruleConfigFile = ruleConfigFile
        Config.analyzer = ''
        Config.checkerIds = ['taint_flow_test']
        Config.checkerPackIds = []
        const analyzer = new PhpAnalyzer({
          ...Config,
          language: 'php',
          examineIssues: true,
          checkers: {
            taint_flow_test: true,
          },
          mode: { intra: true },
          sanity: true,
          ruleConfigFile,
        })
        await analyzer.analyzeSingleFile(code, `/${name}.php`)
        const allFindings = analyzer.getCheckerManager().resultManager.getFindings()
        return Array.isArray(allFindings?.taintflow) ? allFindings.taintflow.length : 0
      }

      try {
        // TP-1: Single-branch if with two reassignments preserves pre-if taint
        assert.ok(
          (await runPhpCase(
            `<?php function test($flag, $__taint_src) { $cmd = $__taint_src; if ($flag) { $cmd = 'safe1'; $cmd = 'safe2'; } __taint_sink($cmd); } test($c, $__taint_src);`,
            'php_tp1'
          )) > 0,
          'PHP TP-1 should detect taint after double reassignment in single-branch if'
        )

        // TP-2: Two-branch if/else with two reassignments in then; else reads pre-if taint
        assert.ok(
          (await runPhpCase(
            `<?php function test($flag, $__taint_src) { $cmd = $__taint_src; if ($flag) { $cmd = 'safe1'; $cmd = 'safe2'; } else { __taint_sink($cmd); } } test($c, $__taint_src);`,
            'php_tp2'
          )) > 0,
          'PHP TP-2 should detect pre-if taint read in else branch'
        )

        // FP-1: Taint assigned only in then must NOT leak to else
        assert.strictEqual(
          await runPhpCase(
            `<?php function test($flag, $__taint_src) { $x = 'safe'; if ($flag) { $x = $__taint_src; } else { __taint_sink($x); } } test($c, $__taint_src);`,
            'php_fp1'
          ),
          0,
          'PHP FP-1 must not leak then taint into else branch'
        )

        // FP-2: Nested single-branch if inside outer then must NOT collapse outer BVT before else
        assert.strictEqual(
          await runPhpCase(
            `<?php function test($a, $b, $__taint_src) { $x = 'safe'; if ($a) { $x = $__taint_src; if ($b) { $x = $__taint_src . '_2'; } } else { __taint_sink($x); } } test($c1, $c2, $__taint_src);`,
            'php_fp2'
          ),
          0,
          'PHP FP-2 must not leak nested single-branch if taint into outer else branch'
        )

        // FP-3: Both branches overwrite with safe constants
        assert.strictEqual(
          await runPhpCase(
            `<?php function test($flag, $__taint_src) { $cmd = $__taint_src; if ($flag) { $cmd = 'safe1'; } else { $cmd = 'safe2'; } __taint_sink($cmd); } test($c, $__taint_src);`,
            'php_fp3'
          ),
          0,
          'PHP FP-3 must clear taint when both branches overwrite with safe literals'
        )
      } finally {
        Config.language = prevLanguage
        Config.ruleConfigFile = prevRuleConfigFile
        Config.analyzer = prevAnalyzer
        Config.checkerIds = prevCheckerIds
        Config.checkerPackIds = prevCheckerPackIds
      }
    })
  })
})

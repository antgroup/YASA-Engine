import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'

const {
  getJavaMainEntryPointAndSource,
} = require('../../src/engine/analyzer/java/common/entrypoint-collector/java-default-entrypoint')
const Config = require('../../src/config')

type TestSymbol = {
  vtype: string
  qid?: string
  sid?: string
  filePath?: string
  functionName?: string
  attribute?: string
  members?: Map<string, TestSymbol | undefined>
  ast?: { node: Record<string, unknown> }
}

function container(vtype = 'class', qid = 'demo.Tool'): TestSymbol {
  return { vtype, qid, members: new Map() }
}

function mainMethod(name = 'main'): TestSymbol {
  return {
    vtype: 'fclos',
    sid: name,
    ast: {
      node: {
        type: 'FunctionDefinition',
        id: { type: 'Identifier', name },
        loc: { sourcefile: '/project/Main.java' },
        parameters: [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 'args', loc: { start: { line: 3 }, end: { line: 3 } } },
          },
        ],
      },
    },
  }
}

// Fail promptly on the baseline instead of letting an unguarded traversal hang Mocha.
function boundTraversal(symbol: TestSymbol): void {
  const members = symbol.members!
  const keys = members.keys.bind(members)
  let visits = 0
  members.keys = () => {
    assert.ok(++visits <= 1, 'the same symbol was expanded more than once')
    return keys()
  }
}

describe('Java main entrypoint traversal with enum cycles', function () {
  it('terminates on an inherited enum constant self-cycle and still finds main', function () {
    const root = container('package', 'demo')
    const tool = container()
    const info = container('class', 'demo.Tool.INFO')
    const main = mainMethod()
    root.members!.set('Tool', tool)
    root.members!.set('Main', main)
    tool.members!.set('INFO', info)
    info.members!.set('INFO', info)
    boundTraversal(info)

    assert.deepStrictEqual(getJavaMainEntryPointAndSource(root).selfCollectMainEntryPoints, [main])
  })

  it('terminates on a cycle between distinct classes without losing reachable methods', function () {
    const first = container()
    const second = container('class', 'demo.Other')
    const main = mainMethod()
    first.members!.set('other', second)
    second.members!.set('back', first)
    second.members!.set('main', main)
    boundTraversal(first)
    boundTraversal(second)

    assert.deepStrictEqual(getJavaMainEntryPointAndSource(first).selfCollectMainEntryPoints, [main])
  })

  it('collects a shared main closure and its taint source only once', function () {
    const root = container('package')
    const main = mainMethod()
    root.members!.set('main', main)
    root.members!.set('alias', main)

    const { selfCollectMainEntryPoints, selfCollectMainTaintSource } = getJavaMainEntryPointAndSource(root)
    assert.deepStrictEqual(selfCollectMainEntryPoints, [main])
    assert.strictEqual(selfCollectMainTaintSource.length, 1)
    assert.strictEqual(selfCollectMainTaintSource[0].path, 'args')
    assert.strictEqual(selfCollectMainTaintSource[0].scopeFile, '/project/Main.java')
  })

  it('visits distinct symbols with the same qualified name', function () {
    const root = container('package')
    const first = container()
    const second = container()
    const main = mainMethod()
    root.members!.set('first', first)
    root.members!.set('second', second)
    second.members!.set('main', main)

    assert.deepStrictEqual(getJavaMainEntryPointAndSource(root).selfCollectMainEntryPoints, [main])
  })

  it('keeps the visited set local to each collection', function () {
    const root = container('package')
    const main = mainMethod()
    root.members!.set('main', main)

    for (let attempt = 0; attempt < 2; attempt++) {
      assert.deepStrictEqual(getJavaMainEntryPointAndSource(root).selfCollectMainEntryPoints, [main])
    }
  })

  it('skips missing members and ignores non-main functions', function () {
    const root = container('package')
    root.members!.set('missing', undefined)
    root.members!.set('helper', mainMethod('helper'))
    root.members!.set('empty', container())

    assert.deepStrictEqual(getJavaMainEntryPointAndSource(root), {
      selfCollectMainEntryPoints: [],
      selfCollectMainTaintSource: [],
    })
    assert.deepStrictEqual(getJavaMainEntryPointAndSource(undefined).selfCollectMainEntryPoints, [])
  })

  it('preserves main metadata and parameter source locations', function () {
    const previousPrefix = Config.maindirPrefix
    Config.maindirPrefix = '/project'
    try {
      const main = mainMethod()
      const result = getJavaMainEntryPointAndSource(main)
      assert.strictEqual(main.filePath, '/Main.java')
      assert.strictEqual(main.functionName, 'main')
      assert.strictEqual(main.attribute, 'HTTP')
      assert.deepStrictEqual(result.selfCollectMainTaintSource, [
        {
          introPoint: 4,
          path: 'args',
          scopeFunc: 'main',
          scopeFile: '/project/Main.java',
          locStart: 3,
          locEnd: 3,
          locColumnStart: undefined,
          locColumnEnd: undefined,
        },
      ])
    } finally {
      Config.maindirPrefix = previousPrefix
    }
  })
})

type EnumFixture = { name: string; taint?: boolean; files: Record<string, string> }

const fixtures: EnumFixture[] = [
  {
    name: 'top-level',
    files: {
      'Tool.java': 'public enum Tool { INFO, STATUS }',
      'UseTool.java': `public class UseTool {
  public Tool current() { return Tool.INFO; }
  public static void main(String[] args) { System.out.println(Tool.INFO.name()); }
}`,
    },
  },
  {
    name: 'nested-static',
    files: {
      'Controller.java': `public class Controller {
  public static enum Tool { INFO, STATUS }
  private static final Tool DEFAULT = Tool.INFO;
  static { System.out.println(DEFAULT); }
  @GetMapping("/tool") public String tool(String input) { return Tool.STATUS.name() + input; }
}`,
    },
  },
  {
    name: 'fields-and-constructor',
    files: {
      'Role.java': `public enum Role {
  ADMIN("admin"), USER("user");
  private final String label;
  Role(String label) { this.label = label; }
  public String label() { return label; }
}`,
      'UseRole.java':
        'public class UseRole { public String role() { return Role.ADMIN.label() + Role.USER.ordinal(); } }',
    },
  },
  {
    name: 'constant-overrides',
    files: {
      'Op.java': `public enum Op {
  ADD { public int apply(int a, int b) { return a + b; } },
  SUB { public int apply(int a, int b) { return a - b; } };
  public abstract int apply(int a, int b);
}`,
      'UseOp.java': 'public class UseOp { public int calculate() { return Op.ADD.apply(1, 2) + Op.SUB.apply(3, 1); } }',
    },
  },
  {
    name: 'interacting-enums',
    files: {
      'Level.java': 'public enum Level { LOW, HIGH }',
      'Mode.java': `public enum Mode {
  QUICK(Level.LOW), FULL(Level.HIGH);
  private final Level level;
  Mode(Level level) { this.level = level; }
  public Level level() { return level; }
}`,
      'UseMode.java': 'public class UseMode { public String mode() { return Mode.FULL.level().name(); } }',
    },
  },
  {
    name: 'switch-valueof-taint',
    taint: true,
    files: {
      'Tool.java': 'public enum Tool { INFO, STATUS }',
      'Controller.java': `public class Controller {
  @GetMapping("/unsafe")
  public void unsafe(String input) throws Exception {
    Tool tool = Tool.valueOf("INFO");
    Tool other = Enum.valueOf(Tool.class, "STATUS");
    switch (tool) {
      case INFO: System.out.println(other.name()); break;
      default: System.out.println(tool.ordinal()); break;
    }
    relay(input);
  }
  public void relay(String input) throws Exception {
    Runtime.getRuntime().exec(input);
  }
  @GetMapping("/safe")
  public void safe(String ignored) throws Exception {
    relay("fixed-command");
  }
}`,
    },
  },
]

type SarifTraceLocation = {
  location?: {
    physicalLocation?: {
      region?: { snippet?: { text?: string } }
    }
  }
}

type SarifResult = {
  sinkInfo?: { sinkRule?: string }
  entrypoint?: { functionName?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifTraceLocation[]
    }>
  }>
}

describe('Java enum CLI regression', function () {
  const repoRoot = path.resolve(__dirname, '../..')
  const artifacts = path.join(repoRoot, 'logs/pr46-validation-artifacts/enum-regression')

  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    for (const fixture of fixtures) {
      // Exercise the type resolver's CHA path as well as the default call graph path.
      for (const algorithm of fixture.taint ? ['DEFAULT', 'CHA'] : ['DEFAULT']) {
        it(`${analyzer} completes ${fixture.name} (${algorithm})`, function () {
          this.timeout(65000)
          fs.mkdirSync(artifacts, { recursive: true })
          const caseRoot = fs.mkdtempSync(path.join(artifacts, 'scan-'))
          const sourceRoot = path.join(caseRoot, 'source')
          const reportRoot = path.join(caseRoot, 'report')
          fs.mkdirSync(sourceRoot)
          for (const [filename, content] of Object.entries(fixture.files)) {
            fs.writeFileSync(path.join(sourceRoot, filename), content)
          }
          const args = [
            '--require',
            'tsx/cjs',
            path.join(repoRoot, 'src/main.ts'),
            sourceRoot,
            '--analyzer',
            analyzer,
            '--checkerIds',
            'taint_flow_java_input',
            '--workerCount',
            '1',
            '--report',
            reportRoot,
            '--cgAlgo',
            algorithm,
          ]
          if (fixture.taint) args.push('--ruleConfigFile', path.join(__dirname, 'rule_config_xast_java.json'))
          const started = Date.now()
          const result = spawnSync(process.execPath, args, {
            cwd: repoRoot,
            encoding: 'utf8',
            timeout: 60000,
            maxBuffer: 8 * 1024 * 1024,
          })
          const output = `${result.stdout || ''}\n${result.stderr || ''}`
          fs.writeFileSync(path.join(caseRoot, 'scan.log'), output)
          fs.writeFileSync(
            path.join(caseRoot, 'result.json'),
            JSON.stringify(
              {
                analyzer,
                fixture: fixture.name,
                algorithm,
                elapsedMs: Date.now() - started,
                status: result.status,
                signal: result.signal,
                error: result.error?.message,
              },
              null,
              2
            )
          )
          assert.ifError(result.error)
          assert.strictEqual(result.status, 0, output)
          assert.match(output, /Execution completed/)
          assert.match(output, new RegExp(`Files analyzed\\s+:\\s+${Object.keys(fixture.files).length}\\b`))
          assert.match(output, /Valid entrypoints\s+:\s+[1-9]/)
          assert.doesNotMatch(output, /Error occured|RangeError|Maximum call stack|parse failed|timeout is over/i)
          const reportFile = path.join(reportRoot, 'report.sarif')
          // Empty scans need not emit SARIF; positive scans must produce a report.
          if (fixture.taint) assert.ok(fs.existsSync(reportFile), output)
          else assert.match(output, /Findings\s+:\s+0\b/)
          const sarif = fs.existsSync(reportFile) ? JSON.parse(fs.readFileSync(reportFile, 'utf8')) : { runs: [] }
          const findings: SarifResult[] = sarif.runs.flatMap((run: { results?: SarifResult[] }) => run.results || [])
          assert.strictEqual(findings.length, fixture.taint ? 1 : 0, output)
          if (fixture.taint) {
            assert.strictEqual(findings[0].sinkInfo?.sinkRule, 'Runtime.getRuntime().exec')
            assert.strictEqual(findings[0].entrypoint?.functionName, 'unsafe')
            assert.strictEqual(findings[0].locations?.[0]?.physicalLocation?.region?.startLine, 13)
            const trace =
              findings[0].codeFlows
                ?.flatMap((flow) => flow.threadFlows || [])
                .flatMap((thread) => thread.locations || [])
                .map((location) => location.location?.physicalLocation?.region?.snippet?.text || '')
                .join('\n') || ''
            assert.match(trace, /relay\(input\)/)
            assert.match(trace, /Runtime.getRuntime\(\).exec\(input\)/)
          }
        })
      }
    }
  }
})

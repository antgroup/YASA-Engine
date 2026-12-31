import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')

interface CmdFindingLike {
  sinkRule?: string
  sinkAttribute?: string[]
  node?: { loc?: { start?: { line?: number } } }
}

async function analyzeCmdSnippet(code: string, virtualPath = '/tmp/cmd-option-case.ts'): Promise<CmdFindingLike[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_js_cmd_option']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(
    path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_cmd_option.json')
  )
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_js_cmd_option: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return (findings.taintflow || []) as CmdFindingLike[]
}

describe('js-cmd-option-taint-checker (CWE-78 / CWE-88) end-to-end verification', () => {
  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('TP 1 (CWE-78): detects direct shell command injection in child_process.exec', async () => {
    const findings = await analyzeCmdSnippet(`
      import { exec } from 'child_process';
      export function runStatusHandler(req: any, res: any) {
        const targetDir = req.query.targetDir;
        exec('ls -la ' + targetDir);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'exec')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 2 (CWE-78): detects shell string execution in execaCommand', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execaCommand } from 'execa';
      export async function searchLogsHandler(req: any, res: any) {
        await execaCommand(\`rg \${req.query.filterPattern} /var/log/app\`);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'execaCommand')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 3 (CWE-78): detects tainted executable binary in spawn(req.body.command, args)', async () => {
    const findings = await analyzeCmdSnippet(`
      import { spawn } from 'child_process';
      export function launchToolHandler(req: any, res: any) {
        const commandName = req.body.command;
        spawn(commandName, ['--version']);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'spawn')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 4 (CWE-78): detects spawn with { shell: true } and tainted arguments', async () => {
    const findings = await analyzeCmdSnippet(`
      import { spawn } from 'child_process';
      export function gitLogShellHandler(req: any, res: any) {
        const branchRef = req.query.branchRef;
        spawn('git', ['log', branchRef], { shell: true });
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'spawn')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 5 (CWE-78): detects spawnSync with explicit shell binary path { shell: "/bin/bash" }', async () => {
    const findings = await analyzeCmdSnippet(`
      import { spawnSync } from 'child_process';
      export function syncTaskHandler(req: any, res: any) {
        spawnSync('git', ['status', req.query.cliArg], { shell: '/bin/bash' });
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'spawnSync')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 6 (CWE-78): detects shell binary invoked with inline -c / /c execution flag', async () => {
    const findings = await analyzeCmdSnippet(`
      import { spawn } from 'child_process';
      export function bashInlineHandler(req: any, res: any) {
        const scriptText = req.body.scriptText;
        spawn('bash', ['-c', scriptText]);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'spawn')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 7 (CWE-78): detects interpreter runtime invoked with inline evaluation flag (-e / -Command)', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile } from 'child_process';
      export function evalNodeSnippetHandler(req: any, res: any) {
        execFile('node', ['-e', req.body.expression]);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'execFile')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-78'))
  })

  it('TP 8 (CWE-88): detects CLI option injection in execFile("git", ["clone", taintedRepo]) without "--"', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile } from 'child_process';
      export function cloneRepoHandler(req: any, res: any) {
        const untrustedRepo = req.body.repoUrl;
        execFile('git', ['clone', untrustedRepo]);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'execFile')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-88'))
  })

  it('TP 9 (CWE-88): detects CLI flag injection when tainted argument precedes no end-of-options delimiter', async () => {
    const findings = await analyzeCmdSnippet(`
      import { spawn } from 'child_process';
      export function searchDocsHandler(req: any, res: any) {
        const cliArg = req.query.pattern;
        spawn('rg', [cliArg, './docs']);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'spawn')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-88'))
  })

  it('TN 1 (FP suppression): suppresses CWE-88 when literal "--" precedes tainted positional arguments', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile } from 'child_process';
      export function safeGitLogHandler(req: any, res: any) {
        const targetPath = req.query.filePath;
        execFile('git', ['log', '--', targetPath]);
        execFile('git', ['grep', '--', req.query.keyword]);
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 2 (FP suppression): suppresses CWE-88 on early-throw guard if (cliArg.startsWith("-")) throw', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile } from 'child_process';
      export function guardedCheckoutHandler(req: any, res: any) {
        const cliArg = req.query.branchName;
        if (cliArg.startsWith('-')) {
          throw new Error('Option flags are not permitted');
        }
        execFile('git', ['checkout', cliArg]);
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 3 (FP suppression): suppresses CWE-88 on positive !arg.startsWith("-") and arg.startsWith("https://") guards', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile } from 'child_process';
      export function safeCloneHandler(req: any, res: any) {
        const repoUrl = req.body.repoUrl;
        if (repoUrl.startsWith('https://')) {
          execFile('git', ['clone', repoUrl]);
        }
        const tagRef = req.query.tagRef;
        if (!tagRef.startsWith('-')) {
          execFile('git', ['show', tagRef]);
        }
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 4 (FP suppression): suppresses findings when untrusted values are sanitized by parseInt() / Number()', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execSync, execFile } from 'child_process';
      export function tailLinesHandler(req: any, res: any) {
        const lineCount = parseInt(req.query.lines, 10);
        execSync('head -n ' + lineCount + ' ./service.log');
        execFile('git', ['log', '-n', String(Number(req.query.maxCommits))]);
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 5 (FP suppression): ignores constant binary & constant args or strict allowlist equality guards', async () => {
    const findings = await analyzeCmdSnippet(`
      import { execFile, execSync } from 'child_process';
      const ALLOWED_SUBCOMMANDS = new Set(['status', 'branch']);
      export function inspectWorkspaceHandler(req: any, res: any) {
        execFile('git', ['status', '--short'], { cwd: '/srv/workspace', timeout: 5000 });
        const subcmd = req.query.subcmd;
        if (ALLOWED_SUBCOMMANDS.has(subcmd)) {
          execSync('git ' + subcmd);
        }
      }
    `)
    assert.strictEqual(findings.length, 0)
  })
})

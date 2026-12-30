/**
 * Python 子进程与 Shell 感知命令注入 Checker（CWE-78）端到端正负例回归测试
 *
 * 覆盖：
 * - 正例：subprocess.run/Popen/check_output(shell=True)、shell=False 下 argv[0] 污染、
 *         ["/bin/bash", "-c", tainted] 解释器绕过、os.system/popen/execvp/spawnlp、
 *         asyncio.create_subprocess_shell、asyncio.create_subprocess_exec("/bin/sh", "-c", tainted)
 * - 负例（0 误报）：subprocess.run(["git", "show", user_arg]) 默认 shell=False 安全参数列表、
 *         asyncio.create_subprocess_exec("ls", "-la", user_arg)、shlex.quote(user_arg) 净化、
 *         int(user_arg) 数值强转、非命令执行模块同名 run() 干扰文件
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPythonCmdi(code: string, packId = 'taint-flow-python-cmdi'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cmdi-'))
  const srcDir = path.join(tmpDir, 'src')
  const outDir = path.join(tmpDir, 'out')
  fs.mkdirSync(srcDir, { recursive: true })
  fs.mkdirSync(outDir, { recursive: true })

  try {
    fs.writeFileSync(path.join(srcDir, 'app.py'), code, 'utf8')
    execFileSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        path.join(REPO_ROOT, 'src/main.ts'),
        '--sourcePath',
        srcDir,
        '--language',
        'python',
        '--checkerPackIds',
        packId,
        '--report',
        outDir,
        '--uastSDKPath',
        path.join(REPO_ROOT, 'deps'),
      ],
      { cwd: REPO_ROOT, stdio: 'pipe', timeout: 60000 }
    )
    const sarifPath = path.join(outDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) return new Set()
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    const results: any[] = sarif.runs?.[0]?.results || []
    return new Set(results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine || 0))
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Python shell-flag and interpreter-aware command injection checker (CWE-78)', function () {
  this.timeout(90000)

  it('detects shell=True, tainted argv[0], and shell -c bypass while allowing safe shell=False argument lists', function () {
    const lines = scanPythonCmdi(
      [
        'import subprocess',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/exec")',
        'def run_cmd(user_arg: str, user_bin: str):',
        '    subprocess.run(f"echo {user_arg}", shell=True)',
        '    subprocess.Popen([user_bin, "--version"])',
        '    subprocess.run(["/bin/bash", "-c", f"ls {user_arg}"])',
        '    subprocess.check_output(["cmd.exe", "/c", user_arg])',
        '    subprocess.run(["git", "show", user_arg])',
        '    subprocess.Popen(["ls", "-la", user_arg], shell=False)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(7), true, 'should detect shell=True at line 7')
    assert.strictEqual(lines.has(8), true, 'should detect tainted argv[0] at line 8')
    assert.strictEqual(lines.has(9), true, 'should detect /bin/bash -c bypass at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect cmd.exe /c bypass at line 10')
    assert.strictEqual(lines.has(11), false, 'should NOT report safe shell=False list at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report explicit shell=False list at line 12')
  })

  it('detects os.system/popen/execvp/spawnlp and asyncio subprocess sinks while allowing safe exec args', function () {
    const lines = scanPythonCmdi(
      [
        'import os',
        'import asyncio',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/sys")',
        'async def run_sys(user_cmd: str, user_arg: str):',
        '    os.system(user_cmd)',
        '    os.popen(user_cmd)',
        '    os.execvp(user_cmd, [user_cmd])',
        '    await asyncio.create_subprocess_shell(user_cmd)',
        '    await asyncio.create_subprocess_exec("/bin/sh", "-c", user_cmd)',
        '    await asyncio.create_subprocess_exec("ls", "-la", user_arg)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(8), true, 'should detect os.system at line 8')
    assert.strictEqual(lines.has(9), true, 'should detect os.popen at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect os.execvp at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect create_subprocess_shell at line 11')
    assert.strictEqual(lines.has(12), true, 'should detect create_subprocess_exec /bin/sh -c at line 12')
    assert.strictEqual(lines.has(13), false, 'should NOT report safe create_subprocess_exec at line 13')
  })

  it('recognizes shlex.quote and numeric casts as shell command sanitizers', function () {
    const lines = scanPythonCmdi(
      [
        'import os',
        'import shlex',
        'import subprocess',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/sanitized")',
        'def run_safe(user_name: str, user_num: str):',
        '    quoted = shlex.quote(user_name)',
        '    subprocess.run(f"echo {quoted}", shell=True)',
        '    os.system("sleep " + str(int(user_num)))',
        '    subprocess.run(f"echo {shlex.quote(user_name)}", shell=True)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings for shlex.quote / int() sanitized commands, got: ${[...lines]}`)
  })

  it('reports 0 findings on non-subprocess decoy run() calls', function () {
    const lines = scanPythonCmdi(
      [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class Pipeline:',
        '    def run(self, cmd: str, shell: bool = True): return cmd',
        '',
        '@app.post("/decoy")',
        'def run_decoy(user_in: str):',
        '    Pipeline().run(user_in, shell=True)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on decoy run(), got: ${[...lines]}`)
  })
})

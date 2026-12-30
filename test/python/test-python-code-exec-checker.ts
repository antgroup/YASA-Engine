/**
 * Python 动态代码执行与导入注入检查器（CWE-94 / CWE-95）端到端正负例回归测试
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPythonCodeExec(code: string, packId = 'taint-flow-python-code-exec'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-codeexec-'))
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

describe('Python dynamic code execution and unsafe import checker (CWE-94 / CWE-95)', function () {
  this.timeout(90000)

  it('detects builtin eval/exec/compile/__import__ and builtins alias while ignoring static code with tainted locals', function () {
    const lines = scanPythonCodeExec(
      [
        'import builtins as bi',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/run")',
        'def run_expr(expr: str, mod: str, user_val: str):',
        '    eval(expr)',
        '    exec(expr)',
        '    compile(expr, "<user>", "exec")',
        '    __import__(mod)',
        '    bi.eval(expr)',
        '    eval("1 + 2", {}, {"x": user_val})',
        '    compile("x = 1", user_val, "exec")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(7), true, 'should detect eval(expr) at line 7')
    assert.strictEqual(lines.has(8), true, 'should detect exec(expr) at line 8')
    assert.strictEqual(lines.has(9), true, 'should detect compile(expr, ...) at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect __import__(mod) at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect bi.eval(expr) at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report static eval with tainted locals at line 12')
    assert.strictEqual(lines.has(13), false, 'should NOT report static compile with tainted filename at line 13')
  })

  it('detects importlib.import_module, runpy, and code.InteractiveInterpreter sinks', function () {
    const lines = scanPythonCodeExec(
      [
        'import importlib as il',
        'import runpy',
        'import code',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/plugin")',
        'def load_plugin(plugin_name: str, script_path: str, snippet: str):',
        '    il.import_module(plugin_name)',
        '    runpy.run_module(plugin_name)',
        '    runpy.run_path(script_path)',
        '    interp = code.InteractiveInterpreter()',
        '    interp.runsource(snippet)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect importlib.import_module at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect runpy.run_module at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect runpy.run_path at line 11')
    assert.strictEqual(lines.has(13), true, 'should detect InteractiveInterpreter.runsource at line 13')
  })

  it('allows ast.literal_eval, numeric casts, and allowlist-guarded dynamic imports', function () {
    const lines = scanPythonCodeExec(
      [
        'import ast',
        'import importlib',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        'ALLOWED_MODULES = {"json", "math"}',
        '',
        '@app.get("/safe")',
        'def safe_handlers(raw: str, num: str):',
        '    ast.literal_eval(raw)',
        '    eval(str(int(num)))',
        '',
        '@app.get("/safe-plugin")',
        'def safe_plugin(mod_name: str):',
        '    if mod_name not in ALLOWED_MODULES:',
        '        raise ValueError("blocked")',
        '    return importlib.import_module(mod_name)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on safe cases, got: ${[...lines]}`)
  })

  it('reports 0 findings on non-builtin decoys such as model.eval(), re.compile(), and custom .exec()', function () {
    const lines = scanPythonCodeExec(
      [
        'import re',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class TorchLikeModel:',
        '    def eval(self, cfg=None):',
        '        return cfg',
        '',
        'class CustomRunner:',
        '    def exec(self, payload):',
        '        return payload',
        '',
        '@app.post("/decoy")',
        'def decoy_route(pattern: str, cfg: str):',
        '    re.compile(pattern)',
        '    model = TorchLikeModel()',
        '    model.eval(cfg)',
        '    runner = CustomRunner()',
        '    runner.exec(cfg)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on non-builtin decoys, got: ${[...lines]}`)
  })
})

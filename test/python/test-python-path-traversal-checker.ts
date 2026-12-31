/**
 * Python 边界校验与前缀绕过感知路径遍历 Checker（CWE-22 / CWE-73）端到端正负例回归测试
 *
 * 覆盖：
 * - 正例：open / io.open / pathlib.Path.read_text & write_text / os.remove / shutil.rmtree /
 *   flask.send_file / FastAPI FileResponse 路径遍历
 * - 反绕过正例：缺失尾部分隔符 os.sep 的 startswith(os.path.abspath(BASE)) 弱校验（同级目录绕过）、
 *   仅做 filename.replace("../", "") 的弱替换
 * - 负例（0 误报）：os.path.basename / werkzeug.utils.secure_filename（含跨变量 + os.path.join）、
 *   os.path.commonpath / Path.is_relative_to / 带 + os.sep 的严格 startswith、
 *   静态基目录的 flask.send_from_directory、静态文件写入污点内容、非文件系统类同名 open()/remove() 干扰文件
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPathTraversal(code: string, packId = 'taint-flow-python-path-traversal'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-pathtrav-'))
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

describe('Python guard-aware file path traversal & prefix-bypass checker (CWE-22/73)', function () {
  this.timeout(90000)

  it('detects unguarded open/Path/os.remove/shutil.rmtree/send_file/FileResponse path traversal', function () {
    const lines = scanPathTraversal(
      [
        'import os',
        'import shutil',
        'from pathlib import Path',
        'from flask import send_file',
        'from fastapi import FastAPI',
        'from fastapi.responses import FileResponse',
        'app = FastAPI()',
        '',
        '@app.get("/files")',
        'def handle_files(filename: str, dir_name: str, body: str):',
        '    with open(f"/data/uploads/{filename}", "r") as f:',
        '        f.read()',
        '    p = Path(filename)',
        '    p.read_text()',
        '    os.remove(os.path.join("/data/tmp", filename))',
        '    shutil.rmtree(f"{dir_name}_app")',
        '    send_file(filename)',
        '    FileResponse(filename)',
        '    with open("/data/static.log", "w") as wf:',
        '        wf.write(body)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(11), true, 'should detect open(f-string) at line 11')
    assert.strictEqual(lines.has(14), true, 'should detect Path(filename).read_text() at line 14')
    assert.strictEqual(lines.has(15), true, 'should detect os.remove(os.path.join(...)) at line 15')
    assert.strictEqual(lines.has(16), true, 'should detect shutil.rmtree(f"{dir_name}_app") at line 16')
    assert.strictEqual(lines.has(17), true, 'should detect flask.send_file(filename) at line 17')
    assert.strictEqual(lines.has(18), true, 'should detect FileResponse(filename) at line 18')
    assert.strictEqual(lines.has(19), false, 'should NOT report static open path at line 19')
  })

  it('STILL detects bypassable prefix-startswith without trailing os.sep and naive "../" replace', function () {
    const lines = scanPathTraversal(
      [
        'import os',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        'BASE_DIR = "/app/workspace"',
        '',
        '@app.post("/weak-prefix")',
        'def weak_prefix_check(filename: str):',
        '    full_path = os.path.abspath(os.path.join(BASE_DIR, filename))',
        '    if not full_path.startswith(os.path.abspath(BASE_DIR)):',
        '        raise ValueError("denied")',
        '    return open(full_path, "w")',
        '',
        '@app.get("/weak-replace")',
        'def weak_replace(filename: str):',
        '    cleaned = filename.replace("../", "")',
        '    return open(os.path.join(BASE_DIR, cleaned), "r")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(11), true, 'should STILL detect missing-separator startswith prefix bypass at line 11')
    assert.strictEqual(lines.has(16), true, 'should STILL detect naive replace("../", "") bypass at line 16')
  })

  it('ignores strict commonpath, is_relative_to, and trailing-separator startswith guards', function () {
    const lines = scanPathTraversal(
      [
        'import os',
        'from pathlib import Path',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        'BASE_DIR = "/app/workspace"',
        '',
        '@app.get("/commonpath")',
        'def safe_commonpath(filename: str):',
        '    base = os.path.realpath(BASE_DIR)',
        '    target = os.path.realpath(os.path.join(base, filename))',
        '    if os.path.commonpath([base, target]) != base:',
        '        raise ValueError("escape")',
        '    return open(target, "r")',
        '',
        '@app.get("/relative-to")',
        'def safe_relative_to(filename: str):',
        '    base = Path(BASE_DIR).resolve()',
        '    target = (base / filename).resolve()',
        '    if not target.is_relative_to(base):',
        '        raise ValueError("escape")',
        '    return target.read_text()',
        '',
        '@app.get("/sep-prefix")',
        'def safe_sep_prefix(filename: str):',
        '    target = os.path.abspath(os.path.join(BASE_DIR, filename))',
        '    safe_root = os.path.abspath(BASE_DIR) + os.sep',
        '    if not target.startswith(safe_root):',
        '        raise ValueError("escape")',
        '    return open(target, "r")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on strict containment guards, got: ${[...lines]}`)
  })

  it('ignores basename, secure_filename (including os.path.join), and static-base send_from_directory', function () {
    const lines = scanPathTraversal(
      [
        'import os',
        'from flask import send_from_directory',
        'from werkzeug.utils import secure_filename',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/safe-names")',
        'def safe_names(filename: str, uid: str):',
        '    base_name = os.path.basename(filename)',
        '    sec_name = secure_filename(filename)',
        '    open(os.path.join("/data/uploads", base_name), "r")',
        '    open(os.path.join("/data/uploads", sec_name), "wb")',
        '    open(f"/data/users/{int(uid)}.json", "r")',
        '    send_from_directory("/var/www/static", filename)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on basename/secure_filename/send_from_directory, got: ${[...lines]}`)
  })

  it('reports 0 findings on non-filesystem decoy open()/remove()/rmtree() methods', function () {
    const lines = scanPathTraversal(
      [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class MemoryBuffer:',
        '    def open(self, key: str): return key',
        '    def remove(self, key: str): return key',
        '    def read_text(self): return ""',
        '',
        '@app.get("/decoy")',
        'def run_decoy(raw: str):',
        '    buf = MemoryBuffer()',
        '    buf.open(raw)',
        '    buf.remove(raw)',
        '    buf.read_text()',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on decoy MemoryBuffer, got: ${[...lines]}`)
  })
})

/**
 * Python 校验感知开放重定向与 HTTP 响应头/CRLF 注入 Checker（CWE-601 / CWE-113）端到端正负例回归测试
 *
 * 覆盖：
 * - 正例（Open Redirect）：Flask redirect、FastAPI/Starlette RedirectResponse、Django HttpResponseRedirect、
 *   以及仅做 startswith("/") 但未拦 //evil.com 协议相对路径的绕过反例
 * - 负例（Open Redirect 0 误报）：固定站内路径、url_for、固定相对前缀 + quote()/int()、
 *   url_has_allowed_host_and_scheme / is_safe_url / urlparse(netloc+scheme) 前置校验
 * - 正例（Header/CRLF Injection）：Response(headers=...)、make_response().set_cookie/headers.add
 * - 负例（Header/CRLF 0 误报）：仅响应体污点但 headers 为静态、经 replace("\r"/"\n") 或 re.sub 剥离 CRLF、
 *   前置 if "\r" in val 拒绝分支、非 Web 类同名 redirect()/set_header() 干扰文件
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanRedirectHeader(code: string, packId = 'taint-flow-python-redirect-header'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-redir-'))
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

describe('Python guard-aware Open Redirect & HTTP Header/CRLF Injection checker (CWE-601/113)', function () {
  this.timeout(90000)

  it('detects unguarded Flask/FastAPI/Django open redirects and naive startswith("/") protocol-relative bypass', function () {
    const lines = scanRedirectHeader(
      [
        'from flask import redirect',
        'from fastapi import FastAPI',
        'from fastapi.responses import RedirectResponse',
        'from django.http import HttpResponseRedirect',
        'app = FastAPI()',
        '',
        '@app.get("/go")',
        'def go(next_url: str):',
        '    redirect(next_url)',
        '    RedirectResponse(url=next_url, status_code=302)',
        '    HttpResponseRedirect(next_url)',
        '',
        '@app.get("/bypass")',
        'def naive_startswith(next_url: str):',
        '    if next_url.startswith("/"):',
        '        return RedirectResponse(next_url)',
        '    return RedirectResponse("/home")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect flask.redirect(next_url) at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect RedirectResponse(url=next_url) at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect HttpResponseRedirect(next_url) at line 11')
    assert.strictEqual(lines.has(16), true, 'should STILL detect naive startswith("/") bypass at line 16')
    assert.strictEqual(lines.has(17), false, 'should NOT report static "/home" redirect at line 17')
  })

  it('ignores safe relative paths, url_for, variable-bound quote(), and explicit redirect guards', function () {
    const lines = scanRedirectHeader(
      [
        'from urllib.parse import urlparse, quote',
        'from flask import redirect, url_for',
        'from fastapi import FastAPI',
        'from fastapi.responses import RedirectResponse',
        'from django.utils.http import url_has_allowed_host_and_scheme',
        'app = FastAPI()',
        '',
        'def is_safe_url(target: str) -> bool:',
        '    p = urlparse(target)',
        '    return not p.netloc and not p.scheme',
        '',
        '@app.get("/safe-rel")',
        'def safe_rel(uid: str, slug: str):',
        '    safe_slug = quote(slug)',
        '    redirect("/dashboard")',
        '    redirect(url_for("index", item=slug))',
        '    RedirectResponse(f"/users/{int(uid)}")',
        '    RedirectResponse(f"/items/{safe_slug}")',
        '',
        '@app.get("/guarded-helper")',
        'def guarded_helper(next_url: str):',
        '    if not is_safe_url(next_url):',
        '        return RedirectResponse("/")',
        '    return RedirectResponse(next_url)',
        '',
        '@app.get("/guarded-django")',
        'def guarded_django(next_url: str):',
        '    if url_has_allowed_host_and_scheme(next_url, allowed_hosts={"example.com"}):',
        '        return redirect(next_url)',
        '    return redirect("/")',
        '',
        '@app.get("/guarded-urlparse")',
        'def guarded_urlparse(next_url: str):',
        '    parsed = urlparse(next_url)',
        '    if parsed.netloc or parsed.scheme:',
        '        raise ValueError("external redirect")',
        '    return RedirectResponse(next_url)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on guarded/safe redirects, got: ${[...lines]}`)
  })

  it('detects HTTP response header/cookie CRLF injection and ignores body-only taint', function () {
    const lines = scanRedirectHeader(
      [
        'from flask import make_response',
        'from fastapi import FastAPI',
        'from fastapi.responses import Response',
        'app = FastAPI()',
        '',
        '@app.get("/hdr")',
        'def hdr(user_val: str, user_body: str):',
        '    resp = make_response("ok")',
        '    resp.headers.add("X-Trace", user_val)',
        '    resp.set_cookie("session_tag", user_val)',
        '    Response(content="ok", headers={"X-Custom": user_val})',
        '    Response(content=user_body, headers={"X-Static": "safe"})',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect resp.headers.add with tainted value at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect resp.set_cookie with tainted value at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect Response(headers=...) with tainted value at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report Response with tainted content but static headers at line 12')
  })

  it('ignores CRLF-stripped header values and explicit CR/LF validation guards', function () {
    const lines = scanRedirectHeader(
      [
        'import re',
        'from flask import make_response',
        'from fastapi import FastAPI',
        'from fastapi.responses import Response',
        'app = FastAPI()',
        '',
        '@app.get("/hdr-clean")',
        'def hdr_clean(user_val: str):',
        '    cleaned = user_val.replace("\\r", "").replace("\\n", "")',
        '    re_cleaned = re.sub(r"[\\r\\n]+", "", user_val)',
        '    resp = make_response("ok")',
        '    resp.headers.add("X-Clean", cleaned)',
        '    Response(content="ok", headers={"X-Regex": re_cleaned})',
        '',
        '@app.get("/hdr-guard")',
        'def hdr_guard(user_val: str):',
        '    if "\\r" in user_val or "\\n" in user_val:',
        '        raise ValueError("invalid header")',
        '    return Response(content="ok", headers={"X-Guarded": user_val})',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on CRLF-sanitized/guarded headers, got: ${[...lines]}`)
  })

  it('reports 0 findings on non-web decoy redirect()/set_header() methods', function () {
    const lines = scanRedirectHeader(
      [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class StreamRouter:',
        '    def redirect(self, target: str): return target',
        '    def set_header(self, k: str, v: str): return (k, v)',
        '',
        '@app.get("/decoy")',
        'def run_decoy(raw: str):',
        '    r = StreamRouter()',
        '    r.redirect(raw)',
        '    r.set_header("X-Test", raw)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on decoy StreamRouter, got: ${[...lines]}`)
  })
})

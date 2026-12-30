/**
 * Python URL 参数与主机校验感知 SSRF Checker（CWE-918）端到端正负例回归测试
 *
 * 覆盖：
 * - 正例：requests.get/post/request、requests.Session().get、httpx.get/Client().post、
 *         aiohttp.ClientSession().get、urllib.request.urlopen、urllib3.PoolManager().request、
 *         http.client.HTTPConnection(tainted_host)、主机可控 URL 拼接
 * - 负例（0 误报）：固定可信域名 + 污点 params/headers/json/data、固定源 + urllib.parse.quote/int() 路径段、
 *         同函数前置 urlparse + ALLOWED_HOSTS 白名单 / ipaddress.is_private 内网防护、
 *         非 HTTP 客户端同名 get()/request() 干扰文件
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPythonSsrf(code: string, packId = 'taint-flow-python-ssrf'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ssrf-'))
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

describe('Python URL-argument and host-guard aware SSRF checker (CWE-918)', function () {
  this.timeout(90000)

  it('detects requests/Session/httpx/aiohttp SSRF on URL arg and ignores tainted params/headers/json to static URLs', function () {
    const lines = scanPythonSsrf(
      [
        'import requests',
        'import httpx',
        'import aiohttp',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/proxy")',
        'async def proxy(target_url: str, user_q: str):',
        '    requests.get(target_url)',
        '    requests.request("GET", target_url)',
        '    sess = requests.Session()',
        '    sess.post(target_url, json={"a": 1})',
        '    client = httpx.Client()',
        '    client.get(target_url)',
        '    aio = aiohttp.ClientSession()',
        '    await aio.get(target_url)',
        '    requests.get("https://api.example.com/search", params={"q": user_q}, headers={"X-Q": user_q})',
        '    requests.post("https://api.example.com/items", json={"q": user_q})',
        '    sess.request("POST", "https://api.example.com/items", data=user_q)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect requests.get(target_url) at line 9')
    assert.strictEqual(lines.has(10), true, 'should detect requests.request("GET", target_url) at line 10')
    assert.strictEqual(lines.has(12), true, 'should detect Session.post(target_url) at line 12')
    assert.strictEqual(lines.has(14), true, 'should detect httpx.Client.get(target_url) at line 14')
    assert.strictEqual(lines.has(16), true, 'should detect aiohttp.ClientSession.get(target_url) at line 16')
    assert.strictEqual(lines.has(17), false, 'should NOT report static URL with tainted params/headers at line 17')
    assert.strictEqual(lines.has(18), false, 'should NOT report static URL with tainted json at line 18')
    assert.strictEqual(lines.has(19), false, 'should NOT report static URL with tainted data at line 19')
  })

  it('detects urllib.request, urllib3.PoolManager, and http.client.HTTPConnection SSRF', function () {
    const lines = scanPythonSsrf(
      [
        'import urllib.request',
        'import urllib3',
        'import http.client',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/low")',
        'def fetch_low(target_url: str, target_host: str, body_bytes: bytes):',
        '    urllib.request.urlopen(target_url)',
        '    pool = urllib3.PoolManager()',
        '    pool.request("GET", target_url)',
        '    http.client.HTTPConnection(target_host)',
        '    urllib.request.urlopen("https://api.example.com/hook", data=body_bytes)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(9), true, 'should detect urllib.request.urlopen at line 9')
    assert.strictEqual(lines.has(11), true, 'should detect urllib3.PoolManager.request at line 11')
    assert.strictEqual(lines.has(12), true, 'should detect http.client.HTTPConnection(target_host) at line 12')
    assert.strictEqual(lines.has(13), false, 'should NOT report static urlopen with tainted data at line 13')
  })

  it('ignores fixed-origin quoted/numeric URLs and functions with preceding urlparse allowlist/private-IP guards', function () {
    const lines = scanPythonSsrf(
      [
        'import ipaddress',
        'import requests',
        'from urllib.parse import urlparse, quote',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        'ALLOWED_HOSTS = {"api.github.com"}',
        '',
        '@app.get("/safe-origin")',
        'def safe_origin(uid: str, slug: str):',
        '    requests.get(f"https://api.github.com/users/{int(uid)}")',
        '    requests.get("https://api.github.com/repos/" + quote(slug))',
        '',
        '@app.get("/guarded-allowlist")',
        'def guarded_allowlist(target_url: str):',
        '    parsed = urlparse(target_url)',
        '    if parsed.hostname not in ALLOWED_HOSTS:',
        '        raise ValueError("blocked")',
        '    return requests.get(target_url)',
        '',
        '@app.get("/guarded-ip")',
        'def guarded_ip(target_url: str):',
        '    parsed = urlparse(target_url)',
        '    ip = ipaddress.ip_address(parsed.hostname)',
        '    if ip.is_private or ip.is_loopback:',
        '        raise ValueError("private")',
        '    return requests.get(target_url)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on safe-origin & guarded routes, got: ${[...lines]}`)
  })

  it('reports 0 findings on non-HTTP decoy get()/request() methods', function () {
    const lines = scanPythonSsrf(
      [
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class CacheStore:',
        '    def get(self, key: str): return key',
        '    def request(self, m: str, key: str): return key',
        '',
        '@app.get("/decoy")',
        'def run_decoy(user_key: str):',
        '    c = CacheStore()',
        '    c.get(user_key)',
        '    c.request("GET", user_key)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on decoy CacheStore, got: ${[...lines]}`)
  })

  it('recognizes variable-bound quote() under fixed origin and explicit ssrf_ok/is_safe_url guards while still flagging unguarded sibling routes', function () {
    const lines = scanPythonSsrf(
      [
        'import requests',
        'from urllib.parse import quote',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'def _ssrf_ok(u: str) -> bool:',
        '    return u.startswith("https://api.example.com/")',
        '',
        '@app.get("/quoted-var")',
        'def quoted_var(slug: str):',
        '    safe_slug = quote(slug)',
        '    return requests.get(f"https://api.example.com/repos/{safe_slug}")',
        '',
        '@app.get("/guarded-helper")',
        'def guarded_helper(target_url: str):',
        '    if not _ssrf_ok(target_url):',
        '        raise ValueError("blocked")',
        '    return requests.get(target_url)',
        '',
        '@app.get("/unguarded-sibling")',
        'def unguarded_sibling(target_url: str):',
        '    return requests.get(target_url)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(12), false, 'should NOT report fixed-origin URL with variable-bound quote() at line 12')
    assert.strictEqual(lines.has(18), false, 'should NOT report route guarded by _ssrf_ok() at line 18')
    assert.strictEqual(lines.has(22), true, 'should STILL detect unguarded sibling route at line 22')
  })
})

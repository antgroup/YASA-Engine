import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const KoaTaintChecker = require('../../src/checker/taint/js/koa-taint-checker')
const { execute } = require('../../src/interface/starter')

async function analyzeKoaSnippet(code: string): Promise<any[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-koa-case-'))
  const file = path.join(dir, 'app.ts')
  const reportDir = path.join(dir, 'report')
  const ruleConfig = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_koa.json')
  fs.writeFileSync(file, code, 'utf8')
  try {
    await execute(null, [
      'node',
      'main.ts',
      '--sourcePath',
      dir,
      '--language',
      'javascript',
      '--checkerPackIds',
      'taint-flow-koa',
      '--ruleConfigFile',
      ruleConfig,
      '--report',
      reportDir,
    ])
    const sarifFile = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifFile)) return []
    const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'))
    return sarif?.runs?.[0]?.results ?? []
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

describe('koa-taint-checker 路由识别与端到端污点分析', function () {
  this.timeout(30000)

  it('应准确识别 koa、@koa/router 与 koa-router 模块名', () => {
    assert.strictEqual(KoaTaintChecker.isKoaEcosystemSpecifier('koa'), true)
    assert.strictEqual(KoaTaintChecker.isKoaEcosystemSpecifier('@koa/router'), true)
    assert.strictEqual(KoaTaintChecker.isKoaEcosystemSpecifier('koa-router'), true)
    assert.strictEqual(KoaTaintChecker.isKoaEcosystemSpecifier('express'), false)
  })

  it('router.get 的 ctx.query 流入 child_process.exec 应检出命令注入', async () => {
    const findings = await analyzeKoaSnippet(`
      import Koa from 'koa';
      import Router from '@koa/router';
      import { exec } from 'child_process';
      const app = new Koa();
      const router = new Router();
      router.get('/ping', async (ctx: any) => {
        exec('ping -c 1 ' + ctx.query.host);
      });
      app.use(router.routes());
    `)
    assert.ok(findings.length >= 1, 'Expected command injection finding for router.get ctx.query')
  })

  it('router.post 的 ctx.request.body 流入 fs.readFileSync 应检出路径穿越', async () => {
    const findings = await analyzeKoaSnippet(`
      import Router from 'koa-router';
      import * as fs from 'fs';
      const router = new Router();
      router.post('/read', async (ctx: any) => {
        const data = fs.readFileSync(ctx.request.body.targetPath, 'utf8');
        ctx.body = data;
      });
    `)
    assert.ok(findings.length >= 1, 'Expected path traversal finding for ctx.request.body')
  })

  it('app.use 中间件的 ctx.cookies.get() 返回值流入 eval 应检出代码执行', async () => {
    const findings = await analyzeKoaSnippet(`
      import Koa from 'koa';
      const app = new Koa();
      app.use(async (ctx: any, next: any) => {
        const expr = ctx.cookies.get('debug_expr');
        eval(expr);
        await next();
      });
    `)
    assert.ok(findings.length >= 1, 'Expected code execution finding for ctx.cookies.get()')
  })

  it('解构形参 ({ query }) 流入 fetch 应检出 SSRF', async () => {
    const findings = await analyzeKoaSnippet(`
      import Router from '@koa/router';
      const router = new Router();
      router.get('/proxy', async ({ query }: any) => {
        const res = await fetch(query.url);
        return res;
      });
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for destructured ({ query })')
  })

  it('负例：ctx.state 内部安全属性不应误报，非 Koa 项目不应触发入口', async () => {
    const safeCtxFindings = await analyzeKoaSnippet(`
      import Koa from 'koa';
      import { execSync } from 'child_process';
      const app = new Koa();
      app.use(async (ctx: any) => {
        execSync('echo ' + ctx.state.internalJobId);
      });
    `)
    assert.strictEqual(safeCtxFindings.length, 0, 'ctx.state should not be marked as tainted')

    const nonKoaFindings = await analyzeKoaSnippet(`
      import { exec } from 'child_process';
      const router = { get: (_p: string, fn: any) => fn };
      router.get('/x', (ctx: any) => {
        exec(ctx.query.cmd);
      });
    `)
    assert.strictEqual(nonKoaFindings.length, 0, 'Non-Koa code should produce zero findings')
  })
})

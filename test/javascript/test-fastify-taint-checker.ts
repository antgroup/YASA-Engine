import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')
const FastifyTaintChecker = require('../../src/checker/taint/js/fastify-taint-checker')

async function analyzeFastifySnippet(code: string, virtualPath = '/tmp/fastify-app.ts'): Promise<any[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_fastify_input']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(
    path.resolve(__dirname, '../../resource/example-rule-config/rule_config_fastify.json')
  )
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_fastify_input: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return findings.taintflow || []
}

describe('fastify-taint-checker 模块识别与端到端污点追踪', () => {
  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('应准确识别 fastify 与 @fastify/* 模块名', () => {
    assert.strictEqual(FastifyTaintChecker.isFastifyModuleName('fastify'), true)
    assert.strictEqual(FastifyTaintChecker.isFastifyModuleName('@fastify/multipart'), true)
    assert.strictEqual(FastifyTaintChecker.isFastifyModuleName('koa'), false)
  })

  it('fastify.get 的 request.query 流入 child_process.exec 应检出命令注入', async () => {
    const findings = await analyzeFastifySnippet(`
      import Fastify from 'fastify';
      import { exec } from 'child_process';
      const app = Fastify();
      app.get('/ping', async (request: any, _reply: any) => {
        const host = request.query.host;
        exec('ping -c 1 ' + host);
      });
    `)
    assert.ok(findings.length >= 1, 'Expected command injection finding for fastify.get request.query')
  })

  it('fastify.post 解构形参 ({ body }) 流入 fs.readFileSync 应检出路径穿越', async () => {
    const findings = await analyzeFastifySnippet(`
      import Fastify from 'fastify';
      import * as fs from 'fs';
      const app = Fastify();
      app.post('/read', { schema: {} }, async ({ body }: any, _reply: any) => {
        return fs.readFileSync(body.filepath, 'utf8');
      });
    `)
    assert.ok(findings.length >= 1, 'Expected path traversal finding for destructured ({ body })')
  })

  it('fastify.route({ method, url, handler }) 的 req.params 流入 fetch 应检出 SSRF', async () => {
    const findings = await analyzeFastifySnippet(`
      const fastify = require('fastify')();
      fastify.route({
        method: 'GET',
        url: '/proxy',
        handler: async function (req, _reply) {
          return await fetch(req.query.target);
        }
      });
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for fastify.route({ handler })')
  })

  it('fastify.addHook preHandler 中的 request.headers 流入 eval 应检出代码执行', async () => {
    const findings = await analyzeFastifySnippet(`
      import Fastify from 'fastify';
      const app = Fastify();
      app.addHook('preHandler', async (request: any) => {
        eval(request.headers['x-expr']);
      });
    `)
    assert.ok(findings.length >= 1, 'Expected code exec finding in fastify preHandler hook')
  })

  it('负例：访问 request.id / request.server 等非用户输入属性不应误报', async () => {
    const findings = await analyzeFastifySnippet(`
      import Fastify from 'fastify';
      import { execSync } from 'child_process';
      const app = Fastify();
      app.get('/health', async (request: any) => {
        const safeId = request.id;
        execSync('echo ok');
        return { id: safeId };
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not report false positives on request.id or constant execSync')
  })

  it('负例：无 Fastify 导入证据的普通 map.get 调用不应误报', async () => {
    const findings = await analyzeFastifySnippet(`
      import { exec } from 'child_process';
      const cache = { get: (_k: string, cb: any) => cb({ query: { cmd: 'ls' } }) };
      cache.get('/ping', (req: any) => {
        exec(req.query.cmd);
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not trigger without Fastify import/package evidence')
  })
})

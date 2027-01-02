import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')
const { execute } = require('../../src/interface/starter')
const TrpcTaintChecker = require('../../src/checker/taint/js/trpc-taint-checker')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_trpc_js.json')

async function analyzeTrpcSnippet(code: string, virtualPath = '/tmp/trpc-router-case.ts'): Promise<any[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_trpc_js_input']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(RULE_CONFIG_PATH)
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_trpc_js_input: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return findings.taintflow || []
}

async function analyzeTrpcProject(files: Record<string, string>): Promise<any[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-trpc-case-'))
  const reportDir = path.join(dir, 'report')
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }
    await execute(null, [
      'node',
      'main.ts',
      '--sourcePath',
      dir,
      '--language',
      'javascript',
      '--checkerPackIds',
      'taint-flow-trpc-js',
      '--ruleConfigFile',
      RULE_CONFIG_PATH,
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

describe('trpc-taint-checker 模块识别与端到端污点分析', function () {
  this.timeout(30000)

  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('应准确识别 @trpc/server 及其适配器子路径，排除非服务端模块', () => {
    assert.strictEqual(TrpcTaintChecker.isTrpcModuleSpecifier('@trpc/server'), true)
    assert.strictEqual(TrpcTaintChecker.isTrpcModuleSpecifier('@trpc/server/adapters/express'), true)
    assert.strictEqual(TrpcTaintChecker.isTrpcModuleSpecifier('@trpc/client'), false)
    assert.strictEqual(TrpcTaintChecker.isTrpcModuleSpecifier('fastify'), false)
  })

  it('t.router 中 publicProcedure.input().query 解构 ({ input }) 流入 child_process.exec 应检出命令注入', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import { exec } from 'child_process';
      import { z } from 'zod';

      const t = initTRPC.create();
      const publicProcedure = t.procedure;

      export const appRouter = t.router({
        pingHost: publicProcedure
          .input(z.object({ host: z.string() }))
          .query(async ({ input }: any) => {
            exec('ping -c 1 ' + input.host);
            return { ok: true };
          }),
      });
    `)
    assert.ok(findings.length >= 1, 'Expected command injection finding for .query(({ input }))')
  })

  it('createTRPCRouter 中嵌套解构 ({ input: { filePath } }) 在 .mutation 流入 fs.readFileSync 应检出路径穿越', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import * as fs from 'fs';
      import { z } from 'zod';

      const t = initTRPC.context<{ userId: string }>().create();
      const createTRPCRouter = t.router;
      const publicProcedure = t.procedure;

      export const docRouter = createTRPCRouter({
        loadDoc: publicProcedure
          .input(z.object({ filePath: z.string() }))
          .mutation(async ({ input: { filePath } }: any) => {
            return fs.readFileSync(filePath, 'utf8');
          }),
      });
    `)
    assert.ok(findings.length >= 1, 'Expected path traversal finding for nested destructuring ({ input: { filePath } })')
  })

  it('.subscription 未解构 opts.input 流入 fetch 应检出 SSRF', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import { z } from 'zod';

      const t = initTRPC.create();
      export const feedRouter = t.router({
        watchFeed: t.procedure
          .input(z.object({ feedUrl: z.string() }))
          .subscription(async (opts: any) => {
            const res = await fetch(opts.input.feedUrl);
            return res;
          }),
      });
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for .subscription((opts) => fetch(opts.input.feedUrl))')
  })

  it('自定义链 protectedProcedure.use(...).meta(...).input(...).output(...).mutation 流入 SQL sink 应检出注入', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import { z } from 'zod';

      declare const prisma: { $queryRawUnsafe: (sql: string) => Promise<any> };
      const t = initTRPC.context<{ role: string }>().meta<{ authRequired: boolean }>().create();
      const protectedProcedure = t.procedure.use(async ({ ctx, next }: any) => next({ ctx }));

      export const adminRouter = t.router({
        searchUsers: protectedProcedure
          .meta({ authRequired: true })
          .input(z.object({ filterExpr: z.string() }))
          .output(z.any())
          .mutation(async ({ input }: any) => {
            return prisma.$queryRawUnsafe('SELECT * FROM users WHERE ' + input.filterExpr);
          }),
      });
    `)
    assert.ok(findings.length >= 1, 'Expected SQL injection finding for chained protectedProcedure...mutation')
  })

  it('中间件 .use(({ rawInput, next }) => ...) 中 rawInput 流入 eval 应检出代码执行', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';

      const t = initTRPC.create();
      export const auditedProcedure = t.procedure.use(async ({ rawInput, ctx, next }: any) => {
        if (rawInput && rawInput.debugHook) {
          eval(rawInput.debugHook);
        }
        return next({ ctx });
      });
    `)
    assert.ok(findings.length >= 1, 'Expected code execution finding for middleware rawInput -> eval')
  })

  it('嵌套子路由 t.router({ admin: t.router({ ... }) }) 与 mergeRouters 及独立导出过程应全部识别并追踪污点', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import axios from 'axios';
      import { execSync } from 'child_process';
      import { z } from 'zod';

      const t = initTRPC.create();
      const adminProcedure = t.procedure;

      export const standaloneWebhook = adminProcedure
        .input(z.object({ callbackUrl: z.string() }))
        .mutation(async ({ input }: any) => {
          return axios.post(input.callbackUrl, { ok: true });
        });

      const subRouter = t.router({
        nestedOps: t.router({
          diag: adminProcedure
            .input(z.object({ target: z.string() }))
            .query(async ({ input }: any) => {
              return execSync('traceroute ' + input.target);
            }),
        }),
      });

      export const mergedRouter = t.mergeRouters(
        subRouter,
        t.router({ webhook: standaloneWebhook })
      );
    `)
    assert.ok(findings.length >= 2, `Expected >= 2 findings across nested sub-router and standalone procedure, got ${findings.length}`)
  })

  it('跨文件模块化路由调用辅助函数流入 db.query 应检出跨模块 SQL 注入', async () => {
    const results = await analyzeTrpcProject({
      'package.json': JSON.stringify({
        name: 'trpc-modular-app',
        dependencies: { '@trpc/server': '^11.0.0' },
      }),
      'src/trpc.ts': `
        import { initTRPC } from '@trpc/server';
        const t = initTRPC.create();
        export const router = t.router;
        export const publicProcedure = t.procedure;
      `,
      'src/db-helper.ts': `
        declare const db: { query: (sql: string) => Promise<any> };
        export async function findRecordByClause(clause: string) {
          return db.query('SELECT * FROM orders WHERE ' + clause);
        }
      `,
      'src/routers/order.ts': `
        import { publicProcedure, router } from '../trpc';
        import { findRecordByClause } from '../db-helper';

        export const orderRouter = router({
          search: publicProcedure.query(async ({ input }: any) => {
            return findRecordByClause(input.whereClause);
          }),
        });
      `,
    })
    assert.ok(results.length >= 1, 'Expected cross-file SQL injection finding in modular tRPC project')
  })

  it('负例：无输入过程（仅读取 ctx 或无参常量命令）不应产生误报', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import { execSync } from 'child_process';

      const t = initTRPC.context<{ serviceTag: string }>().create();
      export const healthRouter = t.router({
        ping: t.procedure.query(() => {
          execSync('uptime');
          return 'ok';
        }),
        metaInfo: t.procedure.query(async ({ ctx }: any) => {
          execSync('echo healthcheck');
          return { tag: ctx.serviceTag };
        }),
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should report 0 findings for no-input / ctx-only procedures')
  })

  it('负例：经白名单映射净化后的安全常量分支不应产生误报', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { initTRPC } from '@trpc/server';
      import { execSync } from 'child_process';
      import { z } from 'zod';

      const t = initTRPC.create();
      export const maintenanceRouter = t.router({
        gitCheck: t.procedure
          .input(z.object({ mode: z.string() }))
          .mutation(async ({ input }: any) => {
            const safeCmd = input.mode === 'short' ? 'git status -s' : 'git status';
            return execSync(safeCmd).toString();
          }),
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should report 0 findings when input only selects allowlisted constant commands')
  })

  it('负例：无 @trpc/server 导入与依赖证据的普通 .query 调用不应误报', async () => {
    const findings = await analyzeTrpcSnippet(`
      import { exec } from 'child_process';
      const fakeBuilder = {
        input: () => fakeBuilder,
        query: (cb: any) => cb({ input: { cmd: 'id' } }),
      };
      fakeBuilder.input().query(({ input }: any) => {
        exec(input.cmd);
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not trigger tRPC entrypoint collection without @trpc/server evidence')
  })
})

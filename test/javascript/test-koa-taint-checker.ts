import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Parser = require('../../src/engine/parser/parser')
const OutputStrategyAutoRegister = require('../../src/engine/analyzer/common/output-strategy-auto-register')
const ExpressTaintChecker = require('../../src/checker/taint/js/express/express-taint-checker')
const KoaTaintChecker = require('../../src/checker/taint/js/koa/koa-taint-checker')
const {
  CHECKER_ID_KOA,
  TAINT_TAG_NAME_KOA,
  collectKoaHandlersFromAst,
  isKoaMemberSource,
  isKoaCallSource,
} = KoaTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')

interface SavedConfig {
  analyzer: unknown
  language: unknown
  entryPointMode: unknown
  ruleConfigFile: unknown
  maindirPrefix: unknown
  checkerIds: unknown
  checkerPackIds: unknown
}

let savedConfig: SavedConfig

function saveConfig(): SavedConfig {
  return {
    analyzer: Config.analyzer,
    language: Config.language,
    entryPointMode: Config.entryPointMode,
    ruleConfigFile: Config.ruleConfigFile,
    maindirPrefix: Config.maindirPrefix,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
  }
}

function restoreConfig(prev: SavedConfig): void {
  Config.analyzer = prev.analyzer
  Config.language = prev.language
  Config.entryPointMode = prev.entryPointMode
  Config.ruleConfigFile = prev.ruleConfigFile
  Config.maindirPrefix = prev.maindirPrefix
  Config.checkerIds = prev.checkerIds
  Config.checkerPackIds = prev.checkerPackIds
}

function parseCode(code: string, filename = '/tmp/koa-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

function getReturnArgument(ast: any): any {
  let block = ast.body[0]?.body
  while (block?.type === 'ScopedStatement' && Array.isArray(block.body)) {
    const retStmt = block.body.find((stmt: any) => stmt?.type === 'ReturnStatement')
    if (retStmt) return retStmt.argument
    block = block.body[0]
  }
  return undefined
}

async function runKoaAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-koa-test-'))
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }

    const checkerIds = options?.checkerIds ?? [CHECKER_ID_KOA]
    const checkerPackIds = options?.checkerPackIds ?? []

    Config.analyzer = 'JavaScriptAnalyzer'
    Config.language = 'javascript'
    Config.entryPointMode = 'SELF_COLLECT'
    Config.ruleConfigFile = RULE_CONFIG_JS
    Config.maindirPrefix = tmpDir
    Config.checkerIds = checkerIds
    Config.checkerPackIds = checkerPackIds

    const outputStrategyAutoRegister = new OutputStrategyAutoRegister()
    outputStrategyAutoRegister.autoRegisterAllStrategies()

    BasicRuleHandler.resetRules?.()
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new JsAnalyzer({
      ...Config,
      language: 'javascript',
      analyzer: 'JavaScriptAnalyzer',
      entryPointMode: 'SELF_COLLECT',
      checkerIds,
      checkerPackIds,
      ruleConfigFile: RULE_CONFIG_JS,
      maindirPrefix: tmpDir,
    })

    await analyzer.analyzeProject(tmpDir)
    const { resultManager } = analyzer.getCheckerManager()
    const allFindings = resultManager.getFindings() || {}
    return {
      findings: (allFindings.taintflow || []) as any[],
      entryPoints: analyzer.entryPoints || [],
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('koa-taint-checker 单元测试与配置注册', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('仅在独立 taint-flow-koa pack 中注册，不污染默认与内部 JS pack', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const koaEntry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_KOA)
    assert.ok(koaEntry, 'checker-config.json 应包含 taint_flow_koa_input')
    assert.strictEqual(koaEntry.checkerPath, 'checker/taint/js/koa/koa-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const koaPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-koa')
    assert.ok(koaPack && koaPack.checkerIds.includes(CHECKER_ID_KOA), 'checker-pack-config.json 应包含 taint-flow-koa')

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(defaultPack?.checkerIds.includes(CHECKER_ID_KOA), false, '默认 JS pack 不应包含 taint_flow_koa_input')

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(innerPack?.checkerIds.includes(CHECKER_ID_KOA), false, '内部 JS pack 不应包含 taint_flow_koa_input')

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(
      Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_KOA)),
      'rule_config_js.json 应包含 taint_flow_koa_input'
    )
  })

  it('未导入 koa / @koa/router / koa-router 的文件不收集任何 Koa 入口', () => {
    const ast = parseCode(`
      const app = new FakeFramework();
      const router = new FakeRouter();
      app.use(async (ctx, next) => {
        exec(ctx.query.cmd);
        await next();
      });
      router.get('/items', async (ctx) => {
        exec(ctx.params.id);
      });
    `)
    assert.strictEqual(collectKoaHandlersFromAst(ast).length, 0)
  })

  it('词法作用域：参数遮蔽 app 和重新赋值 app 不产生错误 Koa 入口', () => {
    const shadowedAst = parseCode(`
      const Koa = require('koa');
      const app = new Koa();
      function configureOther(app) {
        app.use(async (ctx) => {
          exec(ctx.query.cmd);
        });
      }
      function reassignApp() {
        let localApp = new Koa();
        localApp = new OtherFramework();
        localApp.use(async (ctx) => {
          exec(ctx.query.cmd);
        });
      }
    `)
    assert.strictEqual(collectKoaHandlersFromAst(shadowedAst).length, 0)
  })

  it('位置缺失时 fail-closed，不误匹配任何 Koa handler 作用域', () => {
    const checker = new KoaTaintChecker({ getFindings: () => ({}) })
    const noLocNode = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'ctx' },
      property: { type: 'Identifier', name: 'query' },
      computed: false,
    }
    const called: string[] = []
    const orig = Config.analyzer
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = 'SELF_COLLECT'
    try {
      checker.handlerScopesByFile.set('/tmp/app.js', [
        {
          filePath: '/tmp/app.js',
          normalizedFilePath: '/tmp/app.js',
          functionName: 'h',
          param0Name: 'ctx',
          span: { startLine: 1, startCol: 0, endLine: 10, endCol: 0 },
          shadowedFnSpans: [],
          fnNode: {} as any,
        },
      ])
      checker.triggerAtMemberAccess(null, null, noLocNode, null, {
        res: { taint: { markSource: () => called.push('tainted') } },
      })
      assert.strictEqual(called.length, 0)
    } finally {
      Config.analyzer = orig
    }
  })

  it('准确识别全部 Koa ctx 成员污点源与方法污点源，不误报 ctx.body / ctx.status / next', () => {
    const memberSources = [
      'ctx.query',
      'ctx.query.cmd',
      'ctx.querystring',
      'ctx.params',
      'ctx.params.id',
      'ctx.headers',
      "ctx.headers['x-input']",
      'ctx.header',
      'ctx.header.host',
      'ctx.path',
      'ctx.url',
      'ctx.originalUrl',
      'ctx.href',
      'ctx.request.body',
      'ctx.request.body.code',
      'ctx.request.query',
      'ctx.request.query.q',
      'ctx.request.querystring',
      'ctx.request.headers',
      "ctx.request.headers['x-a']",
      'ctx.request.header',
      'ctx.request.rawBody',
      'ctx.request.files',
      'ctx.request.files.upload',
      'ctx.request.path',
      'ctx.request.url',
    ]

    for (const expr of memberSources) {
      const ast = parseCode(`function f(ctx) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `应解析出返回节点: ${expr}`)
      assert.strictEqual(isKoaMemberSource(retNode, 'ctx'), true, `应识别为 member source: ${expr}`)
    }

    const callSources = ["ctx.cookies.get('sid')", "ctx.get('user-agent')", "ctx.request.get('referer')"]
    for (const expr of callSources) {
      const ast = parseCode(`function f(ctx) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `应解析出返回节点: ${expr}`)
      assert.strictEqual(isKoaCallSource(retNode, 'ctx'), true, `应识别为 call source: ${expr}`)
    }

    const safeExprs = ['ctx.body', 'ctx.status', 'ctx.state.user', 'next.query', 'other.query.cmd', 'ctx.request.method']
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(ctx) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `应解析出返回节点: ${expr}`)
      assert.strictEqual(isKoaMemberSource(retNode, 'ctx'), false, `不应误报为 source: ${expr}`)
    }
  })

  it('收集 CommonJS 和 ESM 的 app.use 与 router.<verb> 全部 HTTP 方法', () => {
    const cjsAst = parseCode(`
      const Koa = require('koa');
      const Router = require('@koa/router');
      const app = new Koa();
      const router = new Router();
      function mw(ctx, next) { return next(); }
      app.use(mw);
      app.use(async (ctx, next) => { await next(); });
      router.get('/a', async (ctx) => {});
      router.post('/b', mw, async (ctx) => {});
      router.put('/c', async (ctx) => {});
      router.delete('/d', async (ctx) => {});
      router.patch('/e', async (ctx) => {});
      router.all('/f', async (ctx) => {});
      router.head('/g', async (ctx) => {});
      router.options('/h', async (ctx) => {});
    `)
    assert.strictEqual(collectKoaHandlersFromAst(cjsAst).length, 11)

    const esmAst = parseCode(
      `
      import Koa from 'koa';
      import Router from 'koa-router';
      const app = new Koa();
      const router = new Router({ prefix: '/api' });
      app.use(async (ctx, next) => { await next(); });
      router.post('/run', async (ctx) => {});
    `,
      '/tmp/koa-unit/esm.mjs'
    )
    assert.strictEqual(collectKoaHandlersFromAst(esmAst).length, 2)
  })
})

describe('koa-taint-checker 端到端污点分析 (JsAnalyzer)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('CommonJS new Koa() + app.use inline middleware: ctx.query.cmd -> exec', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'app.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        app.use(async (ctx, next) => {
          const cmd = ctx.query.cmd;
          exec(cmd);
          await next();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    // rule_config_js.json 同时包含 exec (NodejsExec) 与 child_process.exec (NodejsCommandInjection) 两条规则
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('CommonJS named middleware: app.use(runCmd) 与自定义 param0 名 (context)', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'named.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        async function runCmd(context, next) {
          const cmd = context.query.cmd;
          exec(cmd);
          await next();
        }
        app.use(runCmd);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(entryPoints[0].functionName, 'runCmd')
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('ESM import Koa & @koa/router: ctx.request.body.code -> eval 与 ctx.params.id -> exec', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'server.js': `
        import Koa from 'koa';
        import Router from '@koa/router';
        import { exec } from 'child_process';
        const app = new Koa();
        const router = new Router();
        router.get('/users/:id', async (ctx) => {
          exec(ctx.params.id);
        });
        router.post('/eval', async (ctx) => {
          eval(ctx.request.body.code);
        });
        app.use(router.routes());
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 1x exec (exec + child_process.exec = 2) + 1x eval (1) = 3
    assert.strictEqual(findings.length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
  })

  it('TypeScript (.ts) Koa 应用：带类型注解的中间件和路由检出污点流', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'server.ts': `
        import Koa, { Context, Next } from 'koa';
        import Router from '@koa/router';
        import { exec } from 'child_process';
        const app = new Koa();
        const router = new Router();
        router.get('/ts/:id', async (ctx: Context, next: Next) => {
          const target: string = ctx.params.id;
          exec(target);
          await next();
        });
        app.use(async (ctx: Context, next: Next) => {
          const code = ctx.request.body.code;
          eval(code);
          await next();
        });
        app.use(router.routes());
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 1x exec (2) + 1x eval (1) = 3
    assert.strictEqual(findings.length, 3)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
  })

  it('同一行多个 handler 使用不同参数名 (ctx 和 c) 均可准确匹配作用域', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'same-line.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        app.use((ctx) => { exec(ctx.query.a); }); app.use((c) => { exec(c.query.b); });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 2x exec (each matches exec + child_process.exec) = 4
    assert.strictEqual(findings.length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('koa-router 多 handler 链与 headers/cookies/get 污点源', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'router.js': `
        const Koa = require('koa');
        const Router = require('koa-router');
        const { exec } = require('child_process');
        const app = new Koa();
        const router = new Router();

        async function auditMw(ctx, next) {
          const h = ctx.headers['x-input'];
          exec(h);
          await next();
        }

        router.post('/run', auditMw, async (ctx) => {
          const sid = ctx.cookies.get('sid');
          exec(sid);
        });

        router.get('/hdr', async (ctx) => {
          const v = ctx.get('x-cmd');
          exec(v);
        });

        router.get('/req-hdr', async (ctx) => {
          const v = ctx.request.get('x-cmd');
          exec(v);
        });

        app.use(router.routes());
      `,
    })
    assert.strictEqual(entryPoints.length, 4)
    // 4x exec (each matches exec + child_process.exec) = 8
    assert.strictEqual(findings.length, 8)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 4)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('去重：同一个 named handler 被多次注册只产生 1 个 entrypoint', async () => {
    const { entryPoints } = await runKoaAnalysis({
      'dedup.js': `
        const Koa = require('koa');
        const Router = require('@koa/router');
        const app = new Koa();
        const router = new Router();
        async function sharedMw(ctx, next) {
          await next();
        }
        app.use(sharedMw);
        app.use(sharedMw);
        router.get('/a', sharedMw);
        router.post('/b', sharedMw);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
  })

  it('负例：另一函数中被参数遮蔽的 app 不注册入口也不产生 finding', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'shadowed-app.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        function configureOther(app) {
          app.use(async (ctx) => {
            exec(ctx.query.cmd);
          });
        }
        configureOther({ use() {} });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：handler 内嵌函数重新绑定同名 ctx 时不继承外层 Koa 污点', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'nested-shadow.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        app.use(async (ctx, next) => {
          function localHelper(ctx) {
            exec(ctx.query.cmd);
          }
          localHelper({ query: { cmd: 'safe' } });
          await next();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：常量参数 handler 产生 0 finding', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'safe.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        app.use(async (ctx, next) => {
          exec('echo safe');
          ctx.body = 'ok';
          await next();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：next 参数不被标记为污点', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'next-safe.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        app.use(async (ctx, next) => {
          exec(next);
          const ret = next();
          exec(ret);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('ExpressTaintChecker 默认构造器保持原有 checkerId 与 taintTagName 不变', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('独立 pack (taint-flow-koa) 可独立加载并检出 Koa 污点流', async () => {
    const { findings, entryPoints } = await runKoaAnalysis(
      {
        'pack.js': `
          const Koa = require('koa');
          const { exec } = require('child_process');
          const app = new Koa();
          app.use(async (ctx, next) => {
            exec(ctx.query.cmd);
            await next();
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-koa'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('正例：未调用的函数体内重新赋值 app 不破坏外层 Koa 绑定', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'uncalled-reset.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        let app = new Koa();
        function reset() {
          app = new OtherFramework();
        }
        app.use((ctx) => {
          exec(ctx.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('负例：未调用的函数体内把外层非 Koa app 赋值为 new Koa() 不产生误报', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'uncalled-init.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        let app = new OtherFramework();
        function init() {
          app = new Koa();
        }
        app.use((ctx) => {
          exec(ctx.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('局部同名 handler 优先按精确 AST/span 匹配，不被模块级同名函数覆盖', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'local-same-name.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        function handle(ctx) {}
        function setup() {
          function handle(ctx) {
            exec(ctx.query.cmd);
          }
          app.use(handle);
        }
        setup();
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_KOA))
  })

  it('负例：handler 内块级作用域 const ctx = ... 重新绑定时不继承外层 Koa 污点', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'block-shadow.js': `
        const Koa = require('koa');
        const { exec } = require('child_process');
        const app = new Koa();
        const internalObject = { query: { cmd: 'safe' } };
        app.use((ctx) => {
          {
            const ctx = internalObject;
            exec(ctx.query.cmd);
          }
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：未导入 koa/@koa/router/koa-router 的文件产生 0 个 Koa entrypoint 和 0 finding', async () => {
    const { findings, entryPoints } = await runKoaAnalysis({
      'not-koa.js': `
        const { exec } = require('child_process');
        class CustomApp {
          use(fn) { return fn; }
          get(path, fn) { return fn; }
        }
        const app = new CustomApp();
        app.use(async (ctx, next) => {
          exec(ctx.query.cmd);
          await next();
        });
        app.get('/x', async (ctx) => {
          exec(ctx.params.id);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })
})

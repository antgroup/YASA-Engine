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
const FastifyTaintChecker = require('../../src/checker/taint/js/fastify/fastify-taint-checker')

const { CHECKER_ID_FASTIFY, TAINT_TAG_NAME_FASTIFY, collectFastifyHandlersFromAst, isFastifyMemberSource } =
  FastifyTaintChecker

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

function parseCode(code: string, filename = '/tmp/fastify-unit/app.js'): any {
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

async function runFastifyAnalysis(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{
  findings: any[]
  entryPoints: any[]
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fastify-test-'))
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }

    const checkerIds = options?.checkerIds ?? [CHECKER_ID_FASTIFY]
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

describe('fastify-taint-checker 单元测试与配置注册', () => {
  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('仅在独立 taint-flow-fastify pack 中注册，不污染默认与内部 JS pack', () => {
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
    const fastifyEntry = checkerConfig.find((item: any) => item.checkerId === CHECKER_ID_FASTIFY)
    assert.ok(fastifyEntry, 'checker-config.json 应包含 taint_flow_fastify_input')
    assert.strictEqual(fastifyEntry.checkerPath, 'checker/taint/js/fastify/fastify-taint-checker.ts')

    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
    const fastifyPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-fastify')
    assert.ok(
      fastifyPack && fastifyPack.checkerIds.includes(CHECKER_ID_FASTIFY),
      'checker-pack-config.json 应包含 taint-flow-fastify'
    )

    const defaultPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-default')
    assert.strictEqual(
      defaultPack?.checkerIds.includes(CHECKER_ID_FASTIFY),
      false,
      '默认 JS pack 不应包含 taint_flow_fastify_input'
    )

    const innerPack = packConfig.find((item: any) => item.checkerPackId === 'taint-flow-javascript-inner')
    assert.strictEqual(
      innerPack?.checkerIds.includes(CHECKER_ID_FASTIFY),
      false,
      '内部 JS pack 不应包含 taint_flow_fastify_input'
    )

    const ruleConfig = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
    assert.ok(
      Array.isArray(ruleConfig) && ruleConfig.some((item: any) => item.checkerIds?.includes(CHECKER_ID_FASTIFY)),
      'rule_config_js.json 应包含 taint_flow_fastify_input'
    )
  })

  it('ExpressTaintChecker 默认构造器保持原有 checkerId 与 taintTagName 不变', () => {
    const expressChecker = new ExpressTaintChecker({ getFindings: () => ({}) })
    assert.strictEqual(expressChecker.getCheckerId(), 'taint_flow_express_input')
    assert.strictEqual(expressChecker.taintTagName, 'EXPRESS_INPUT')
  })

  it('未导入 fastify 的文件不收集任何 Fastify 入口', () => {
    const ast = parseCode(`
      const app = fakeFastify();
      app.get('/items', async (request, reply) => {
        exec(request.query.cmd);
      });
      app.route({
        method: 'POST',
        url: '/run',
        handler: async (request, reply) => {
          exec(request.body.cmd);
        },
      });
      app.addHook('preHandler', async (request, reply) => {
        exec(request.headers['x-cmd']);
      });
    `)
    assert.strictEqual(collectFastifyHandlersFromAst(ast).length, 0)
  })

  it('词法作用域：参数遮蔽 app 和重新赋值 app 不产生错误 Fastify 入口', () => {
    const shadowedAst = parseCode(`
      const fastify = require('fastify');
      const app = fastify();
      function configureOther(app) {
        app.get('/x', async (request, reply) => {
          exec(request.query.cmd);
        });
      }
      function reassignApp() {
        let localApp = fastify();
        localApp = new OtherFramework();
        localApp.post('/y', async (request, reply) => {
          exec(request.body.cmd);
        });
      }
    `)
    assert.strictEqual(collectFastifyHandlersFromAst(shadowedAst).length, 0)
  })

  it('位置缺失时 fail-closed，不误匹配任何 Fastify handler 作用域', () => {
    const checker = new FastifyTaintChecker({ getFindings: () => ({}) })
    const noLocNode = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'request' },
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
          param0Name: 'request',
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

  it('准确识别全部 Fastify request 成员污点源，不误报 reply / method / id / log / server / raw', () => {
    const memberSources = [
      'request.query',
      'request.query.cmd',
      "request.query['cmd']",
      'request.body',
      'request.body.payload',
      'request.params',
      'request.params.id',
      'request.headers',
      "request.headers['x-input']",
      'request.raw.url',
      'request.raw.headers',
      "request.raw.headers['x-forwarded-for']",
      'request.cookies',
      'request.cookies.session',
      'request.url',
      'request.originalUrl',
      'request.hostname',
      'request.ip',
      'request.ips',
      'request.ips[0]',
      'request.protocol',
    ]

    for (const expr of memberSources) {
      const ast = parseCode(`function f(request, reply) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `应解析出返回节点: ${expr}`)
      assert.strictEqual(isFastifyMemberSource(retNode, 'request'), true, `应识别为 member source: ${expr}`)
    }

    const safeExprs = [
      'reply.send',
      'reply.headers',
      'reply.raw.headers',
      'request.method',
      'request.id',
      'request.log',
      'request.log.info',
      'request.server',
      'request.raw',
      'request.raw.method',
      'other.query.cmd',
    ]
    for (const expr of safeExprs) {
      const ast = parseCode(`function f(request, reply) { return ${expr}; }`)
      const retNode = getReturnArgument(ast)
      assert.ok(retNode, `应解析出返回节点: ${expr}`)
      assert.strictEqual(isFastifyMemberSource(retNode, 'request'), false, `不应误报为 source: ${expr}`)
    }
  })

  it('收集 CommonJS / destructured require / ESM default & named & star 导入及全部入口模式', () => {
    const cjsAst = parseCode(`
      const fastify = require('fastify');
      const app = fastify();
      app.get('/a', async (req, reply) => {});
      app.post('/b', { preHandler: async (req, reply) => {} }, async (req, reply) => {});
      app.put('/c', async (req, reply) => {});
      app.delete('/d', async (req, reply) => {});
      app.patch('/e', async (req, reply) => {});
      app.head('/f', async (req, reply) => {});
      app.options('/g', async (req, reply) => {});
      app.all('/h', async (req, reply) => {});
      app.route({
        method: 'GET',
        url: '/route',
        onRequest: async (req, reply) => {},
        preValidation: async (req, reply) => {},
        preHandler: [async (req, reply) => {}],
        handler: async (req, reply) => {},
      });
      app.addHook('onRequest', async (req, reply) => {});
      app.addHook('preParsing', async (req, reply) => {});
      app.addHook('preValidation', async (req, reply) => {});
      app.addHook('preHandler', async (req, reply) => {});
      app.addHook('onReady', async () => {});
    `)
    // 8 shorthand routes + 1 3-arg preHandler + 4 app.route callbacks + 4 lifecycle hooks = 17
    assert.strictEqual(collectFastifyHandlersFromAst(cjsAst).length, 17)

    const destructuredAst = parseCode(`
      const { fastify } = require('fastify');
      const app = fastify();
      app.get('/d', async (req, reply) => {});
    `)
    assert.strictEqual(collectFastifyHandlersFromAst(destructuredAst).length, 1)

    const esmNamedAst = parseCode(
      `
      import { fastify } from 'fastify';
      const app = fastify();
      app.get('/n', async (req, reply) => {});
    `,
      '/tmp/fastify-unit/esm-named.mjs'
    )
    assert.strictEqual(collectFastifyHandlersFromAst(esmNamedAst).length, 1)

    const esmStarAst = parseCode(
      `
      import * as Fastify from 'fastify';
      const app = Fastify.fastify();
      app.register(async (instance, opts) => {
        instance.get('/s', async (req, reply) => {});
      });
    `,
      '/tmp/fastify-unit/esm-star.mjs'
    )
    assert.strictEqual(collectFastifyHandlersFromAst(esmStarAst).length, 1)
  })
})

describe('fastify-taint-checker 端到端污点分析 (JsAnalyzer)', function () {
  this.timeout(30000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  it('CommonJS require(fastify): 2-arg 与 3-arg 路由均检出污点流', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'app.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.get('/run', async (request, reply) => {
          const cmd = request.query.cmd;
          exec(cmd);
        });
        app.post('/eval', { schema: {} }, async (request, reply) => {
          eval(request.body.code);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 1x exec (exec + child_process.exec = 2) + 1x eval (1) = 3
    assert.strictEqual(findings.length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('CommonJS destructured require({ fastify }): params 与 raw.headers 检出污点流', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'destructured.js': `
        const { fastify } = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.get('/users/:id', async (request, reply) => {
          exec(request.params.id);
        });
        app.get('/raw', async (request, reply) => {
          exec(request.raw.headers['x-cmd']);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 2x exec = 4
    assert.strictEqual(findings.length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('ESM import Fastify default / named / star (.js)', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'esm-default.js': `
        import Fastify from 'fastify';
        import { exec } from 'child_process';
        const app = Fastify();
        app.get('/d', async (request, reply) => {
          exec(request.query.cmd);
        });
      `,
      'esm-named.js': `
        import { fastify } from 'fastify';
        import { exec } from 'child_process';
        const app = fastify();
        app.post('/n', async (request, reply) => {
          exec(request.body.cmd);
        });
      `,
      'esm-star.js': `
        import * as Fastify from 'fastify';
        import { exec } from 'child_process';
        const app = Fastify.fastify();
        app.put('/s', async (request, reply) => {
          exec(request.raw.url);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 3)
    // 3x exec = 6
    assert.strictEqual(findings.length, 6)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 3)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('TypeScript (.ts) Fastify 应用：带类型注解检出污点流', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'server.ts': `
        import Fastify, { FastifyRequest, FastifyReply } from 'fastify';
        import { exec } from 'child_process';
        const app = Fastify();
        app.get('/ts/:id', async (request: FastifyRequest, reply: FastifyReply) => {
          const target: string = (request.params as any).id;
          exec(target);
        });
        app.post('/ts-eval', async (request: FastifyRequest, reply: FastifyReply) => {
          const code = (request.body as any).code;
          eval(code);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // 1x exec (2) + 1x eval (1) = 3
    assert.strictEqual(findings.length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('声明式 app.route({...}) 覆盖 handler / preHandler / onRequest / preValidation', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'route.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.route({
          method: 'POST',
          url: '/items',
          onRequest: async (request, reply) => {
            exec(request.headers['x-on-request']);
          },
          preValidation: async (request, reply) => {
            exec(request.cookies.sid);
          },
          preHandler: [
            async (request, reply) => {
              exec(request.hostname);
            },
          ],
          handler: async (request, reply) => {
            eval(request.body.expr);
          },
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 4)
    // 3x exec (6) + 1x eval (1) = 7
    assert.strictEqual(findings.length, 7)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 3)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'eval').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('生命周期钩子 app.addHook(preHandler, ...) 仅污点 param0 request，不污点 reply/done', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'hooks.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.addHook('preHandler', async (request, reply) => {
          exec(request.headers['x-cmd']);
          exec(reply.headers);
        });
        app.addHook('onRequest', (request, reply, done) => {
          exec(done);
          done();
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    // Only request.headers['x-cmd'] -> exec (2 findings)
    assert.strictEqual(findings.length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 1)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 1)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('插件作用域 app.register：内联与命名 plugin 函数中的 instance.get 均检出', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'plugins.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.register(async (instance, opts) => {
          instance.get('/inline', async (request, reply) => {
            exec(request.query.cmd);
          });
        });
        async function userRoutes(instance, opts) {
          instance.post('/named', async (req, reply) => {
            exec(req.body.cmd);
          });
        }
        app.register(userRoutes);
      `,
    })
    // Only the 2 route handlers, NOT the plugin callbacks themselves
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(findings.length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('同一行多个 handler 使用不同参数名 (request 和 req) 均可准确匹配作用域', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'same-line.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.get('/a', (request) => { exec(request.query.a); }); app.get('/b', (req) => { exec(req.query.b); });
      `,
    })
    assert.strictEqual(entryPoints.length, 2)
    assert.strictEqual(findings.length, 4)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'exec').length, 2)
    assert.strictEqual(findings.filter((f) => f.sinkRule === 'child_process.exec').length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('正例：未调用的函数体内重新赋值 app 不破坏外层 Fastify 绑定', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'uncalled-reset.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        let app = fastify();
        function reset() {
          app = new OtherFramework();
        }
        app.get('/ok', (request) => {
          exec(request.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('负例：未调用的函数体内把外层非 Fastify app 赋值为 fastify() 不产生误报', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'uncalled-init.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        let app = new OtherFramework();
        function init() {
          app = fastify();
        }
        app.get('/no', (request) => {
          exec(request.query.cmd);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：另一函数中被参数遮蔽的 app 不注册入口也不产生 finding', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'shadowed-app.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        function configureOther(app) {
          app.get('/other', async (request, reply) => {
            exec(request.query.cmd);
          });
        }
        configureOther({ get() {} });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：handler 内嵌函数重新绑定同名 request 时不继承外层 Fastify 污点', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'nested-shadow.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.get('/nest', async (request, reply) => {
          function localHelper(request) {
            exec(request.query.cmd);
          }
          localHelper({ query: { cmd: 'safe' } });
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：handler 内块级作用域 const request = ... 重新绑定时不继承外层 Fastify 污点', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'block-shadow.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        const internalObject = { query: { cmd: 'safe' } };
        app.get('/blk', (request) => {
          {
            const request = internalObject;
            exec(request.query.cmd);
          }
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('局部同名 handler 优先按精确 AST/span 匹配，不被模块级同名函数覆盖', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'local-same-name.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        function handle(request) {}
        function setup() {
          function handle(request) {
            exec(request.query.cmd);
          }
          app.get('/local', handle);
        }
        setup();
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })

  it('去重：同一个 named handler 被多次注册只产生 1 个 entrypoint', async () => {
    const { entryPoints } = await runFastifyAnalysis({
      'dedup.js': `
        const fastify = require('fastify');
        const app = fastify();
        async function sharedHandler(request, reply) {
          return { ok: true };
        }
        app.get('/a', sharedHandler);
        app.post('/b', sharedHandler);
        app.route({ method: 'PUT', url: '/c', handler: sharedHandler, preHandler: sharedHandler });
        app.addHook('preHandler', sharedHandler);
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
  })

  it('负例：常量参数与 reply 对象不产生 finding', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'safe.js': `
        const fastify = require('fastify');
        const { exec } = require('child_process');
        const app = fastify();
        app.get('/safe', async (request, reply) => {
          exec('echo safe');
          exec(request.method);
          exec(request.id);
          exec(reply);
          reply.send({ ok: true });
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 0)
  })

  it('负例：未导入 fastify 的文件产生 0 个 Fastify entrypoint 和 0 finding', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis({
      'not-fastify.js': `
        const { exec } = require('child_process');
        class CustomServer {
          get(path, fn) { return fn; }
          route(opts) { return opts; }
          addHook(name, fn) { return fn; }
        }
        const app = new CustomServer();
        app.get('/x', async (request, reply) => {
          exec(request.query.cmd);
        });
        app.addHook('preHandler', async (request, reply) => {
          exec(request.headers['x-cmd']);
        });
      `,
    })
    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })

  it('独立 pack (taint-flow-fastify) 可独立加载并检出 Fastify 污点流', async () => {
    const { findings, entryPoints } = await runFastifyAnalysis(
      {
        'pack.js': `
          const fastify = require('fastify');
          const { exec } = require('child_process');
          const app = fastify();
          app.get('/pack', async (request, reply) => {
            exec(request.query.cmd);
          });
        `,
      },
      { checkerIds: [], checkerPackIds: ['taint-flow-fastify'] }
    )
    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(findings.length, 2)
    assert.ok(findings.every((f) => f.kind === TAINT_TAG_NAME_FASTIFY))
  })
})

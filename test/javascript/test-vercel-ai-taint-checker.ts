import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')
const { execute } = require('../../src/interface/starter')
const VercelAiTaintChecker = require('../../src/checker/taint/js/vercel-ai-taint-checker')

const RULE_CONFIG_PATH = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_vercel_ai_js.json')

async function analyzeVercelAiSnippet(code: string, virtualPath = '/tmp/vercel-ai-case.ts'): Promise<any[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_vercel_ai_js_input']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(RULE_CONFIG_PATH)
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_vercel_ai_js_input: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return findings.taintflow || []
}

async function analyzeVercelAiProject(files: Record<string, string>): Promise<any[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-vercel-ai-case-'))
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
      'taint-flow-vercel-ai-js',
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

describe('vercel-ai-taint-checker 模块识别与端到端污点分析', function () {
  this.timeout(30000)

  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('应准确识别 ai、ai/* 与 @ai-sdk/* 模块路径，排除非 Vercel AI SDK 模块', () => {
    assert.strictEqual(VercelAiTaintChecker.isVercelAiModuleSpecifier('ai'), true)
    assert.strictEqual(VercelAiTaintChecker.isVercelAiModuleSpecifier('ai/rsc'), true)
    assert.strictEqual(VercelAiTaintChecker.isVercelAiModuleSpecifier('@ai-sdk/openai'), true)
    assert.strictEqual(VercelAiTaintChecker.isVercelAiModuleSpecifier('openai'), false)
    assert.strictEqual(VercelAiTaintChecker.isVercelAiModuleSpecifier('express'), false)
  })

  it('独立导出 tool({ description, parameters, execute }) 解构 ({ cmd }) 流入 child_process.exec 应检出命令注入', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { tool } from 'ai';
      import { exec } from 'child_process';
      import { z } from 'zod';

      export const runCommandTool = tool({
        description: 'Run a shell command',
        parameters: z.object({ cmd: z.string() }),
        execute: async ({ cmd }: { cmd: string }) => {
          exec(cmd);
          return { executed: true };
        },
      });
    `)
    assert.ok(findings.length >= 1, 'Expected command injection finding for standalone tool({ parameters, execute })')
  })

  it('v4/v5 inputSchema 风格与对象方法简写 execute(args) {} 流入 fs.readFileSync 应全部检出路径穿越', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { tool } from 'ai';
      import * as fs from 'fs';
      import { z } from 'zod';

      export const readNoteTool = tool({
        description: 'Read note file',
        inputSchema: z.object({ filePath: z.string() }),
        async execute(args: any) {
          return fs.readFileSync(args.filePath, 'utf8');
        },
      });

      export const writeNoteTool = tool({
        description: 'Write note file',
        inputSchema: z.object({ targetPath: z.string(), body: z.string() }),
        async execute(params: any) {
          fs.writeFileSync(params.targetPath, params.body);
          return 'saved';
        },
      });
    `)
    assert.ok(findings.length >= 2, `Expected >= 2 path traversal findings for dual shorthand execute(args) {}, got ${findings.length}`)
  })

  it('路由函数内 streamText({ tools: { ... } }) 内联对象工具解构 ({ url }) 流入 fetch 应检出 SSRF', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { streamText } from 'ai';
      import { z } from 'zod';

      export async function POST(_req: any) {
        return streamText({
          model: 'gpt-4o' as any,
          prompt: 'Fetch page',
          tools: {
            fetchWebPage: {
              description: 'Fetch arbitrary URL',
              parameters: z.object({ url: z.string() }),
              execute: async ({ url }: any) => {
                const res = await fetch(url);
                return res;
              },
            },
          },
        });
      }
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for streamText inline object tool inside POST handler')
  })

  it('跨文件 generateText 导入外部工具模块并经辅助函数流入 pool.query 应检出 SQL 注入', async () => {
    const results = await analyzeVercelAiProject({
      'package.json': JSON.stringify({
        name: 'vercel-ai-agent-demo',
        dependencies: { ai: '^5.0.0' },
      }),
      'src/db.ts': `
        declare const pool: { query: (sql: string) => Promise<any> };
        export async function runRawSql(sqlQuery: string) {
          return pool.query(sqlQuery);
        }
      `,
      'src/tools/sql-tool.ts': `
        import { tool } from 'ai';
        import { runRawSql } from '../db';

        export const sqlQueryTool = tool({
          description: 'Execute analytics SQL query',
          inputSchema: {} as any,
          execute: async ({ query }: any) => {
            return runRawSql('SELECT * FROM metrics WHERE ' + query);
          },
        });
      `,
      'src/agent.ts': `
        import { generateText } from 'ai';
        import { sqlQueryTool } from './tools/sql-tool';

        export async function askAnalytics(userPrompt: string) {
          return generateText({
            model: 'gpt-4o' as any,
            prompt: userPrompt,
            tools: { sqlQueryTool },
          });
        }
      `,
    })
    assert.ok(results.length >= 1, 'Expected cross-file SQL injection finding for generateText imported tool')
  })

  it('Experimental_Agent / Agent 构造器中的工具定义参数流入 axios.get 应检出 SSRF', async () => {
    const findings = await analyzeVercelAiSnippet(`
      const { Experimental_Agent, tool } = require('ai');
      const axios = require('axios');

      const researchAgent = new Experimental_Agent({
        model: 'gpt-4o',
        tools: {
          probeEndpoint: tool({
            description: 'Probe HTTP endpoint',
            inputSchema: {},
            execute: async (args) => {
              return axios.get(args.endpointUrl);
            },
          }),
        },
      });
      module.exports = { researchAgent };
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for Experimental_Agent tool execute')
  })

  it('experimental_repairToolCall 回调中的 toolCall.args 流入 eval 应检出代码执行', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { generateText } from 'ai';

      export async function runWithRepair() {
        return generateText({
          model: 'gpt-4o' as any,
          prompt: 'calculate',
          tools: {},
          experimental_repairToolCall: async ({ toolCall }: any) => {
            const repaired = eval('(' + toolCall.args + ')');
            return { ...toolCall, args: JSON.stringify(repaired) };
          },
        });
      }
    `)
    assert.ok(findings.length >= 1, 'Expected code execution finding for experimental_repairToolCall -> eval')
  })

  it('generateObject 的 onFinish 生成回调中 LLM 输出 object 流入 prisma.$queryRawUnsafe 应检出 SQL 注入', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { generateObject } from 'ai';
      declare const prisma: { $queryRawUnsafe: (q: string) => Promise<any> };

      export async function generateReportQuery() {
        return generateObject({
          model: 'gpt-4o' as any,
          schema: {} as any,
          prompt: 'build sql',
          onFinish: async ({ object }: any) => {
            if (object?.sql) {
              await prisma.$queryRawUnsafe(object.sql);
            }
          },
        });
      }
    `)
    assert.ok(findings.length >= 1, 'Expected SQL injection finding for generateObject onFinish({ object })')
  })

  it('负例：工具参数经白名单枚举映射为只读常量命令后不应误报', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { tool } from 'ai';
      import { execSync } from 'child_process';
      import { z } from 'zod';

      export const safeStatusTool = tool({
        description: 'Check git status safely',
        inputSchema: z.object({ verbose: z.boolean() }),
        execute: async ({ verbose }: any) => {
          const safeCmd = verbose ? 'git status' : 'git status -s';
          return execSync(safeCmd).toString();
        },
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should report 0 findings when tool args only select constant commands')
  })

  it('负例：只读常量路径、execute 第二参数 options 及 onFinish 非生成内容属性 usage 不应误报', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { tool, streamText } from 'ai';
      import * as fs from 'fs';
      import { execSync } from 'child_process';

      export const versionTool = tool({
        description: 'Read static version file',
        parameters: {} as any,
        execute: async (_args: any, options: any) => {
          const ver = fs.readFileSync('/app/VERSION', 'utf8');
          return { ver, callId: options.toolCallId };
        },
      });

      export function runStream() {
        return streamText({
          model: 'gpt-4o' as any,
          prompt: 'hello',
          onFinish: async ({ usage }: any) => {
            execSync('echo finished');
            return usage;
          },
        });
      }
    `)
    assert.strictEqual(findings.length, 0, 'Should report 0 findings for static constants, options.toolCallId, and usage')
  })

  it('负例：无 Vercel AI SDK 导入或依赖证据的同名 tool({ execute }) 调用不应误报', async () => {
    const findings = await analyzeVercelAiSnippet(`
      import { exec } from 'child_process';
      function tool(cfg: any) {
        return cfg;
      }
      export const localHelper = tool({
        parameters: {},
        execute: ({ cmd }: any) => exec(cmd),
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not trigger without Vercel AI SDK import/package evidence')
  })
})

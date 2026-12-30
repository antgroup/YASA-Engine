import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')
const McpTaintChecker = require('../../src/checker/taint/js/mcp-taint-checker')
const {
  isMcpModuleSpecifier,
  isTaintedRequestSchemaNode,
} = McpTaintChecker

async function analyzeMcpSnippet(code: string, virtualPath = '/tmp/mcp-server-case.ts'): Promise<any[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_mcp_js_input']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(
    path.resolve(__dirname, '../../resource/example-rule-config/rule_config_mcp_js.json')
  )
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_mcp_js_input: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return findings.taintflow || []
}

describe('mcp-taint-checker 规则与证据边界', () => {
  it('应准确识别 @modelcontextprotocol/sdk 与 fastmcp 模块路径', () => {
    assert.strictEqual(isMcpModuleSpecifier('@modelcontextprotocol/sdk/server/mcp.js'), true)
    assert.strictEqual(isMcpModuleSpecifier('fastmcp'), true)
    assert.strictEqual(isMcpModuleSpecifier('@mastra/mcp'), true)
    assert.strictEqual(isMcpModuleSpecifier('express'), false)
  })

  it('应区分携带不可信输入的 RequestSchema 与无参列举 Schema', () => {
    assert.strictEqual(isTaintedRequestSchemaNode({ type: 'Identifier', name: 'CallToolRequestSchema' }), true)
    assert.strictEqual(isTaintedRequestSchemaNode({ type: 'Identifier', name: 'ReadResourceRequestSchema' }), true)
    assert.strictEqual(isTaintedRequestSchemaNode({ type: 'Identifier', name: 'ListToolsRequestSchema' }), false)
    assert.strictEqual(isTaintedRequestSchemaNode({ type: 'Identifier', name: 'PingRequestSchema' }), false)
  })
})

describe('mcp-taint-checker 端到端污点检测', () => {
  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('McpServer.tool 解构参数流入 child_process.exec 应检出命令注入', async () => {
    const findings = await analyzeMcpSnippet(`
      import { exec } from 'child_process';
      import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
      const server = new McpServer({ name: 'vuln-mcp', version: '1.0.0' });
      server.tool('run_git', { repoPath: 'string' }, async ({ repoPath }: { repoPath: string }) => {
        exec('git status ' + repoPath);
      });
    `)
    assert.ok(findings.length >= 1, 'Expected at least 1 command injection finding')
  })

  it('McpServer.registerTool 对象参数属性流入 fs.readFileSync 应检出路径穿越', async () => {
    const findings = await analyzeMcpSnippet(`
      import * as fs from 'fs';
      import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
      const server = new McpServer({ name: 'doc-mcp', version: '1.0.0' });
      server.registerTool('read_note', { description: 'Read note' }, async (args: any) => {
        return fs.readFileSync(args.filePath, 'utf8');
      });
    `)
    assert.ok(findings.length >= 1, 'Expected at least 1 path traversal finding')
  })

  it('低层 Server.setRequestHandler(CallToolRequestSchema) 参数流入 execAsync 应检出漏洞', async () => {
    const findings = await analyzeMcpSnippet(`
      const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
      const { CallToolRequestSchema } = require('@modelcontextprotocol/sdk/types.js');
      const { promisify } = require('util');
      const { exec } = require('child_process');
      const execAsync = promisify(exec);
      const server = new Server({ name: 'lowlevel', version: '1.0.0' }, { capabilities: { tools: {} } });
      server.setRequestHandler(CallToolRequestSchema, async (request) => {
        const prompt = request.params.arguments.prompt;
        await execAsync('gemini "' + prompt + '"');
      });
    `)
    assert.ok(findings.length >= 1, 'Expected command injection finding for setRequestHandler -> execAsync')
  })

  it('FastMCP addTool({ execute }) 模式参数流入 fetch 应检出 SSRF', async () => {
    const findings = await analyzeMcpSnippet(`
      import { FastMCP } from 'fastmcp';
      const server = new FastMCP({ name: 'fetcher', version: '1.0.0' });
      server.addTool({
        name: 'fetch_url',
        execute: async (args: any) => {
          return await fetch(args.url);
        }
      });
    `)
    assert.ok(findings.length >= 1, 'Expected SSRF finding for FastMCP addTool')
  })

  it('负例：无 MCP SDK 导入证据的同名 server.tool 调用不应误报', async () => {
    const findings = await analyzeMcpSnippet(`
      import { exec } from 'child_process';
      const server = { tool: (_name: string, fn: any) => fn({ cmd: 'ls' }) };
      server.tool('benign', ({ cmd }: any) => {
        exec(cmd);
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not report findings without MCP SDK evidence')
  })

  it('负例：ListToolsRequestSchema 无用户输入，硬编码命令不应误报', async () => {
    const findings = await analyzeMcpSnippet(`
      import { execSync } from 'child_process';
      import { Server } from '@modelcontextprotocol/sdk/server/index.js';
      import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
      const server = new Server({ name: 'safe', version: '1.0.0' }, {});
      server.setRequestHandler(ListToolsRequestSchema, async (_request: any) => {
        execSync('git --version');
        return { tools: [] };
      });
    `)
    assert.strictEqual(findings.length, 0, 'Should not report findings on hardcoded command in ListTools')
  })

  it('OAuthClientProvider.redirectToAuthorization 参数流入 open 应检出命令注入', async () => {
    const findings = await analyzeMcpSnippet(`
      import open from 'open';
      import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
      export class DemoOAuthProvider implements OAuthClientProvider {
        async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
          await open(authorizationUrl.toString());
        }
      }
    `)
    assert.ok(findings.length >= 1, 'redirectToAuthorization -> open 未检出污点流')
  })
})

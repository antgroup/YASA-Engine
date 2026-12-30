import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const starter = require('../../src/interface/starter')

async function runFastMcpScan(pyCode: string): Promise<any[]> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fastmcp-'))
  try {
    fs.writeFileSync(path.join(tmpDir, 'server.py'), pyCode, 'utf8')
    const reportDir = path.join(tmpDir, 'report')
    await starter.execute(null, [
      '--sourcePath',
      tmpDir,
      '--language',
      'python',
      '--analyzer',
      'PythonAnalyzer',
      '--checkerPackIds',
      'taint-flow-python-fastmcp',
      '--ruleConfigFile',
      path.resolve(__dirname, '../../resource/example-rule-config/rule_config_fastmcp_python.json'),
      '--uastSDKPath',
      path.resolve(__dirname, '../../deps'),
      '--report',
      reportDir,
    ])
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) return []
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    return sarif.runs?.[0]?.results ?? []
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Python FastMCP / MCP Server SDK taint analysis', function () {
  this.timeout(60000)

  it('1. 检出标准 @mcp.tool() 装饰器下的命令执行污点流', async () => {
    const results = await runFastMcpScan(`
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")

@mcp.tool()
def run_diag(host: str) -> str:
    os.system("ping -c 1 " + host)
    return "ok"
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'run_diag')
    assert.strictEqual(results[0].entrypoint?.attribute, 'MCPTool')
  })

  it('2. 检出 FastMCP v2 无括号 @mcp.tool 装饰器下的 subprocess.Popen 污点流', async () => {
    const results = await runFastMcpScan(`
import subprocess
from fastmcp import FastMCP

app = FastMCP("v2-demo")

@app.tool
async def launch_proc(binary_path: str):
    subprocess.Popen([binary_path, "--version"])
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'launch_proc')
  })

  it('3. 检出嵌套在注册辅助函数 def register_tools(mcp: FastMCP) 内部的 @mcp.tool()', async () => {
    const results = await runFastMcpScan(`
import subprocess
from mcp.server.fastmcp import FastMCP

def register_browser_tools(mcp: FastMCP) -> None:
    @mcp.tool(name="start_browser")
    async def start_browser(exec_path: str):
        subprocess.Popen([exec_path])
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'start_browser')
  })

  it('4. 检出 @mcp.resource("file://{rel_path}") 资源模板的路径遍历风险', async () => {
    const results = await runFastMcpScan(`
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("res-demo")

@mcp.resource("config://{rel_path}")
def read_cfg(rel_path: str) -> str:
    with open(rel_path, "r") as f:
        return f.read()
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.attribute, 'MCPResource')
  })

  it('5. 检出 @mcp.prompt() 模板入口中的动态代码求值风险', async () => {
    const results = await runFastMcpScan(`
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("prompt-demo")

@mcp.prompt()
def dynamic_prompt(expr: str) -> str:
    return str(eval(expr))
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.attribute, 'MCPPrompt')
  })

  it('6. 检出 mcp.add_tool(fn) 命令式工具注册下的 SSRF 污点流', async () => {
    const results = await runFastMcpScan(`
import requests
from fastmcp import FastMCP

mcp = FastMCP("imp-demo")

def fetch_url(target_url: str) -> str:
    return requests.get(target_url).text

mcp.add_tool(fetch_url, name="fetch")
`)
    assert.strictEqual(results.length, 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'fetch_url')
  })

  it('7. 自动排除 FastMCP 运行时注入的 ctx: Context 参数，避免误报', async () => {
    const results = await runFastMcpScan(`
import os
from mcp.server.fastmcp import FastMCP, Context

mcp = FastMCP("ctx-demo")

@mcp.tool()
def only_ctx_used(safe_label: str, ctx: Context):
    os.system(str(ctx.request_id))
`)
    assert.strictEqual(results.length, 0)
  })

  it('8. 常量参数安全调用不产生误报', async () => {
    const results = await runFastMcpScan(`
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-demo")

@mcp.tool()
def check_uptime(note: str) -> str:
    subprocess.run(["uptime"])
    return note
`)
    assert.strictEqual(results.length, 0)
  })

  it('9. 非 MCP 模块的同名 @helper.tool() 装饰器不被误识别为 MCP 入口', async () => {
    const results = await runFastMcpScan(`
import os

class LocalHelper:
    def tool(self):
        def wrap(fn):
            return fn
        return wrap

helper = LocalHelper()

@helper.tool()
def local_only(arg: str):
    os.system(arg)
`)
    assert.strictEqual(results.length, 0)
  })
})

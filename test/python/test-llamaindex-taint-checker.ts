import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const starter = require('../../src/interface/starter')

async function runLlamaIndexScan(files: Record<string, string> | string): Promise<any[]> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-llamaindex-'))
  try {
    const fileMap = typeof files === 'string' ? { 'app.py': files } : files
    for (const [relPath, content] of Object.entries(fileMap)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }
    const reportDir = path.join(tmpDir, 'report')
    await starter.execute(null, [
      '--sourcePath',
      tmpDir,
      '--language',
      'python',
      '--analyzer',
      'PythonAnalyzer',
      '--checkerPackIds',
      'taint-flow-python-llamaindex',
      '--ruleConfigFile',
      path.resolve(__dirname, '../../resource/example-rule-config/rule_config_llamaindex_python.json'),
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

describe('Python LlamaIndex (llama_index / llama_index.core) taint analysis', function () {
  this.timeout(90000)

  it('1. 检出 FunctionTool.from_defaults(my_fn) 位置参数注册下的命令注入', async () => {
    const results = await runLlamaIndexScan(`
import os
from llama_index.core.tools import FunctionTool

def diag_shell(host_arg: str) -> str:
    os.system("ping -c 1 " + host_arg)
    return "ok"

tool = FunctionTool.from_defaults(diag_shell, name="diag")
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'diag_shell')
    assert.strictEqual(results[0].entrypoint?.attribute, 'LlamaIndexTool')
  })

  it('2. 检出 FunctionTool.from_defaults(fn=..., async_fn=...) 同步与异步双回调污点流', async () => {
    const results = await runLlamaIndexScan(`
import subprocess
import httpx
from llama_index.core.tools import FunctionTool

def sync_runner(cmd_line: str) -> str:
    return subprocess.check_output(cmd_line, shell=True).decode()

async def async_fetcher(target_url: str) -> str:
    resp = httpx.get(target_url)
    return resp.text

tool = FunctionTool.from_defaults(fn=sync_runner, async_fn=async_fetcher)
`)
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('sync_runner'), 'should detect sync fn= callback')
    assert.ok(epNames.has('async_fetcher'), 'should detect async_fn= callback')
  })

  it('3. 检出 BaseTool 子类 call 与 _run 方法下的 SQL 注入与 eval 代码注入', async () => {
    const results = await runLlamaIndexScan(`
import sqlite3
from llama_index.core.tools import BaseTool

class SqlAndCalcTool(BaseTool):
    def call(self, raw_filter: str):
        conn = sqlite3.connect("rag.db")
        cur = conn.cursor()
        cur.execute("SELECT * FROM docs WHERE tag = '" + raw_filter + "'")
        return cur.fetchall()

    def _run(self, formula: str):
        return eval(formula)
`)
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('call'), 'should detect BaseTool.call SQLi')
    assert.ok(epNames.has('_run'), 'should detect BaseTool._run eval injection')
  })

  it('4. 检出 CustomTool acall/__call__ 流入 PandasQueryEngine 与 NLSQLTableQueryEngine 特有 Sink', async () => {
    const results = await runLlamaIndexScan(`
from llama_index.core.tools import CustomTool
from llama_index.experimental.query_engine import PandasQueryEngine
from llama_index.core.query_engine import NLSQLTableQueryEngine

class AnalyticsTool(CustomTool):
    async def acall(self, nl_prompt: str):
        pqe = PandasQueryEngine(df=None)
        return pqe.query(nl_prompt)

    def __call__(self, sql_question: str):
        sqe = NLSQLTableQueryEngine(sql_database=None)
        return sqe.query(sql_question)
`)
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('acall'), 'should detect PandasQueryEngine.query sink')
    assert.ok(epNames.has('__call__'), 'should detect NLSQLTableQueryEngine.query sink')
  })

  it('5. 检出 QueryEngineTool.from_defaults 绑定 CustomQueryEngine 到 SimpleWebPageReader SSRF', async () => {
    const results = await runLlamaIndexScan(`
from llama_index.core.tools import QueryEngineTool
from llama_index.core.query_engine import CustomQueryEngine
from llama_index.readers.web import SimpleWebPageReader

class LiveWebQueryEngine(CustomQueryEngine):
    def custom_query(self, query_str: str):
        reader = SimpleWebPageReader(html_to_text=True)
        docs = reader.load_data([query_str])
        return str(docs)

qe = LiveWebQueryEngine()
qe_tool = QueryEngineTool.from_defaults(query_engine=qe, name="web_qe")
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'custom_query')
  })

  it('6. 检出 Workflow @step 事件对象 ev.url / ev.cmd 属性传播并跳过 Context 参数', async () => {
    const results = await runLlamaIndexScan(`
import subprocess
import requests
from llama_index.core.workflow import Workflow, StartEvent, StopEvent, Context, step

class AgentPipeline(Workflow):
    @step
    async def fetch_remote(self, ctx: Context, ev: StartEvent) -> StopEvent:
        body = requests.get(ev.url).text
        return StopEvent(result=body)

    @step
    async def exec_action(self, ev: StartEvent) -> StopEvent:
        subprocess.run(ev.cmd, shell=True)
        return StopEvent(result="done")
`)
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('fetch_remote'), 'should detect SSRF via ev.url in @step')
    assert.ok(epNames.has('exec_action'), 'should detect CMDi via ev.cmd in @step')
    for (const r of results) {
      assert.strictEqual(r.entrypoint?.attribute, 'LlamaIndexWorkflowStep')
    }
  })

  it('7. 检出带参 @step(num_workers=2) 与独立 @step 函数的路径穿越与代码执行', async () => {
    const results = await runLlamaIndexScan(`
from llama_index.core.workflow import Workflow, StartEvent, StopEvent, step

class DocWorkflow(Workflow):
    @step(num_workers=2)
    async def read_doc(self, ev: StartEvent) -> StopEvent:
        with open(ev.path, "r") as fp:
            return StopEvent(result=fp.read())

@step
async def dynamic_calc_step(ev: StartEvent) -> StopEvent:
    return StopEvent(result=eval(ev.query))
`)
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('read_doc'), 'should detect open(ev.path) in @step(...)')
    assert.ok(epNames.has('dynamic_calc_step'), 'should detect eval(ev.query) in standalone @step')
  })

  it('8. 检出自定义 BaseReader 子类 load_data(self, file, extra_info) 路径穿越', async () => {
    const results = await runLlamaIndexScan(`
from llama_index.core.readers.base import BaseReader

class RawMarkdownReader(BaseReader):
    def load_data(self, file: str, extra_info=None):
        with open(file, "r") as f:
            return [f.read()]
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'load_data')
    assert.strictEqual(results[0].entrypoint?.attribute, 'LlamaIndexReader')
  })

  it('9. 检出 BaseToolSpec 子类 spec_functions 暴露工具方法与跨文件 FunctionTool 注册', async () => {
    const results = await runLlamaIndexScan({
      'ext_tools.py': `
import requests

def webhook_notify(callback_url: str) -> str:
    return requests.post(callback_url).text
`,
      'app.py': `
import os
from llama_index.core.tools import FunctionTool
from llama_index.core.tools.tool_spec.base import BaseToolSpec
from ext_tools import webhook_notify

class AdminToolSpec(BaseToolSpec):
    spec_functions = ["run_admin_cmd"]

    def run_admin_cmd(self, command: str) -> str:
        os.system(command)
        return "executed"

    def _internal_helper(self, command: str) -> str:
        os.system(command)
        return "not exposed"

t = FunctionTool.from_defaults(fn=webhook_notify)
`,
    })
    const epNames = new Set(results.map((r: any) => r.entrypoint?.functionName))
    assert.ok(epNames.has('run_admin_cmd'), 'should detect spec_functions exposed tool')
    assert.ok(epNames.has('webhook_notify'), 'should detect cross-file FunctionTool callback')
    assert.ok(!epNames.has('_internal_helper'), 'should NOT treat unexposed private helper as entrypoint')
  })

  it('10. 负向测试：经 shlex.quote 净化的命令参数不产生误报', async () => {
    const results = await runLlamaIndexScan(`
import os
import shlex
from llama_index.core.tools import FunctionTool

def safe_ping(host: str) -> str:
    quoted = shlex.quote(host)
    os.system("ping -c 1 " + quoted)
    return "ok"

tool = FunctionTool.from_defaults(fn=safe_ping)
`)
    assert.strictEqual(results.length, 0)
  })

  it('11. 负向测试：经 os.path.basename 净化的文件读取不产生误报', async () => {
    const results = await runLlamaIndexScan(`
import os
from llama_index.core.readers.base import BaseReader

class SafeDocReader(BaseReader):
    def load_data(self, file: str, extra_info=None):
        clean_name = os.path.basename(file)
        safe_full = os.path.join("/var/data/docs", clean_name)
        with open(safe_full, "r") as f:
            return [f.read()]
`)
    assert.strictEqual(results.length, 0)
  })

  it('12. 负向测试：经 int() 类型强转净化的 SQL 查询与常量工具调用不产生误报', async () => {
    const results = await runLlamaIndexScan(`
import sqlite3
import subprocess
from llama_index.core.tools import FunctionTool, BaseTool

def safe_git_status(branch_hint: str) -> str:
    subprocess.run(["git", "status"])
    return "checked " + branch_hint

class SafeLookupTool(BaseTool):
    def call(self, raw_id: str):
        doc_id = int(raw_id)
        conn = sqlite3.connect("docs.db")
        cur = conn.cursor()
        cur.execute(f"SELECT title FROM docs WHERE id = {doc_id}")
        return cur.fetchall()

class UnrelatedService:
    def call(self, cmd: str):
        subprocess.Popen(cmd, shell=True)

t = FunctionTool.from_defaults(safe_git_status)
`)
    assert.strictEqual(results.length, 0)
  })

  it('13. 检出直接构造 FunctionTool(fn=...) 到 SimpleDirectoryReader 的路径穿越', async () => {
    const results = await runLlamaIndexScan(`
from llama_index.core import SimpleDirectoryReader
from llama_index.core.tools import FunctionTool

def load_folder_docs(user_dir: str):
    reader = SimpleDirectoryReader(input_dir=user_dir)
    return reader.load_data()

direct_tool = FunctionTool(fn=load_folder_docs)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'load_folder_docs')
  })

  it('14. 上下文敏感净化：shlex.quote 仅净化命令注入而不掩盖 eval 代码注入', async () => {
    const results = await runLlamaIndexScan(`
import shlex
from llama_index.core.tools import FunctionTool

def wrong_sanitizer(expr: str):
    escaped = shlex.quote(expr)
    return eval(escaped)

tool = FunctionTool.from_defaults(fn=wrong_sanitizer)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'wrong_sanitizer')
  })
})

import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const starter = require('../../src/interface/starter')

async function runGradioScan(pyCode: string): Promise<any[]> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-gradio-'))
  try {
    fs.writeFileSync(path.join(tmpDir, 'app.py'), pyCode, 'utf8')
    const reportDir = path.join(tmpDir, 'report')
    await starter.execute(null, [
      '--sourcePath',
      tmpDir,
      '--language',
      'python',
      '--analyzer',
      'PythonAnalyzer',
      '--checkerPackIds',
      'taint-flow-python-gradio',
      '--ruleConfigFile',
      path.resolve(__dirname, '../../resource/example-rule-config/rule_config_gradio_python.json'),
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

describe('Python Gradio framework taint analysis', function () {
  this.timeout(60000)

  it('1. 检出 Blocks 位置参数事件绑定 btn.click(fn, [input], out) 下的命令执行', async () => {
    const results = await runGradioScan(`
import os
import gradio as gr

def run_task(user_cmd):
    os.system(user_cmd)
    return "done"

with gr.Blocks() as demo:
    cmd_in = gr.Textbox()
    out_box = gr.Textbox()
    btn = gr.Button("Run")
    btn.click(run_task, [cmd_in], out_box)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'run_task')
    assert.strictEqual(results[0].entrypoint?.attribute, 'GradioEvent')
  })

  it('2. 检出关键字参数事件绑定 btn.click(fn=..., inputs=...) 下的 subprocess.Popen', async () => {
    const results = await runGradioScan(`
import subprocess
import gradio as gr

def exec_tool(exe_path):
    subprocess.Popen([exe_path, "--help"])
    return "ok"

with gr.Blocks() as demo:
    box = gr.Textbox()
    out = gr.Textbox()
    btn = gr.Button("Start")
    btn.click(fn=exec_tool, inputs=[box], outputs=out)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'exec_tool')
  })

  it('3. 检出 gr.Interface 位置与字符串简写 inputs="text" 下的 SSRF', async () => {
    const results = await runGradioScan(`
import requests
import gradio as gr

def preview_page(target_url: str) -> str:
    return requests.get(target_url).text

demo = gr.Interface(preview_page, "text", "text")
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'preview_page')
  })

  it('4. 检出 gr.ChatInterface 与直接导入 from gradio import ChatInterface 下的代码执行', async () => {
    const results = await runGradioScan(`
from gradio import ChatInterface, Textbox

def chat_calc(message, history, extra_expr):
    return str(eval(message))

ui = ChatInterface(fn=chat_calc, additional_inputs=[Textbox()])
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'chat_calc')
  })

  it('5. 检出 Gradio 4.x/5.x @gr.on(triggers=[...], inputs=[...]) 装饰器下的任意文件读取', async () => {
    const results = await runGradioScan(`
import gradio as gr

with gr.Blocks() as demo:
    path_box = gr.Textbox()
    btn = gr.Button("Load")

    @gr.on(triggers=[btn.click], inputs=[path_box])
    def load_local(file_path):
        with open(file_path, "r") as f:
            return f.read()
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'load_local')
  })

  it('6. 检出组件事件装饰器 @btn.click(inputs=[...]) 下的动态代码执行', async () => {
    const results = await runGradioScan(`
import gradio as gr

with gr.Blocks() as demo:
    code_in = gr.Code()
    btn = gr.Button("Eval")

    @btn.click(inputs=[code_in])
    def run_snippet(snippet):
        exec(snippet)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'run_snippet')
  })

  it('7. 检出命令式 gr.on(triggers=..., fn=..., inputs=single_comp) 单组件入参污点流', async () => {
    const results = await runGradioScan(`
import requests
import gradio as gr

def fetch_hook(endpoint):
    return requests.post(endpoint).text

with gr.Blocks() as demo:
    ep = gr.Textbox()
    ep_out = gr.Textbox()
    gr.on(triggers=[ep.submit], fn=fetch_hook, inputs=ep, outputs=ep_out)
`)
    assert.ok(results.length >= 1)
    assert.strictEqual(results[0].entrypoint?.functionName, 'fetch_hook')
  })

  it('8. 常量安全命令不产生误报', async () => {
    const results = await runGradioScan(`
import subprocess
import gradio as gr

def safe_version(name: str) -> str:
    subprocess.run(["python3", "--version"])
    return "hello " + name

demo = gr.Interface(fn=safe_version, inputs="text", outputs="text")
`)
    assert.strictEqual(results.length, 0)
  })

  it('9. 未导入 Gradio 的普通 .click() 方法不被误识别为入口', async () => {
    const results = await runGradioScan(`
import os

class CustomDriver:
    def click(self, fn, inputs):
        pass

def internal_cb(cmd):
    os.system(cmd)

drv = CustomDriver()
drv.click(internal_cb, ["ls"])
`)
    assert.strictEqual(results.length, 0)
  })
})

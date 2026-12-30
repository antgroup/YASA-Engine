/**
 * Python LangChain 框架污点分析回归与基准测试套件
 *
 * 覆盖范围：
 * - BaseTool 子类继承链入口点与 run_manager 过滤（含安全对照组）
 * - LangChain 导入的 @tool（含别名）与 @chain 装饰器入口
 * - Tool / StructuredTool.from_function 编程式工具入口
 * - LCEL `|` 管道、RunnableLambda、RunnablePassthrough 字典分支精确污点（含安全分支 0 FP 对照）
 * - LCEL 内置危险工具（PythonREPLTool / PythonREPL）、with_config/with_retry 与返回值/AIMessage.content 透传
 * - ShellTool / SQLDatabase / QuerySQLDataBaseTool / SSRF Loaders / TextRequestsWrapper
 * - load_prompt / langchain_core.load.loads / FAISS.load_local（allow_dangerous_deserialization 精确开关）
 * - PromptTemplate Jinja2 SSTI（template_format="jinja2" 精确开关）
 * - TextLoader / AgentExecutor 工具分发 / create_pandas_dataframe_agent
 * - BaseCallbackHandler 回调与 langserve.add_routes 路由暴露
 * - 非 LangChain 同名 decoy 文件零误报验证与独立 taint-flow-python-langchain 规则包验证
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')
const CASES_DIR = path.join(__dirname, 'langchain-cases')
const DEFAULT_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python.json')
const Parser = require('../../src/engine/parser/parser')
const {
  findLangChainEntryPointAndSource,
} = require('../../src/engine/analyzer/python/langchain/entrypoint-collector/langchain-entrypoint')
const { isMarkedLangChainFile } = require('../../src/engine/analyzer/python/langchain/langchain-common')

interface SarifFinding {
  line: number
  message: string
  sinkText: string
  sourceText: string
  stepCount: number
}

function runLangChainScan(caseFile: string, checkerPackId = 'taint-flow-python-default'): SarifFinding[] {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-lc-test-'))
  const srcDir = path.join(tmpDir, 'src')
  const outDir = path.join(tmpDir, 'out')
  fs.mkdirSync(srcDir, { recursive: true })
  fs.mkdirSync(outDir, { recursive: true })

  try {
    const srcPath = path.join(CASES_DIR, caseFile)
    fs.copyFileSync(srcPath, path.join(srcDir, caseFile))

    execFileSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        path.join(REPO_ROOT, 'src/main.ts'),
        '--sourcePath',
        srcDir,
        '--language',
        'python',
        '--checkerPackIds',
        checkerPackId,
        '--ruleConfigFile',
        DEFAULT_RULE_CONFIG,
        '--report',
        outDir,
        '--uastSDKPath',
        path.join(REPO_ROOT, 'deps'),
      ],
      { cwd: REPO_ROOT, stdio: 'pipe', timeout: 60000 }
    )

    const sarifPath = path.join(outDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) return []
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    const results: any[] = sarif.runs?.[0]?.results || []
    return results.map((r: any) => {
      const locs = r.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
      const firstLoc = locs[0]?.location?.physicalLocation?.region?.snippet?.text || ''
      const lastLoc = locs[locs.length - 1]?.location?.physicalLocation?.region?.snippet?.text || ''
      return {
        line: r.locations?.[0]?.physicalLocation?.region?.startLine || 0,
        message: r.message?.text || '',
        sinkText: lastLoc,
        sourceText: firstLoc,
        stepCount: locs.length,
      }
    })
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Python LangChain framework taint analysis', function () {
  this.timeout(90000)

  it('00: static entrypoint collector identifies LangChain classes, decorators, programmatic tools and ignores decoys', function () {
    const parseOpts = { language: 'python', uastSDKPath: path.join(REPO_ROOT, 'deps') }
    const f1 = path.join(CASES_DIR, '01_basetool_subclass_cmd_T.py')
    const f3 = path.join(CASES_DIR, '03_tool_and_chain_decorators_T.py')
    const f4 = path.join(CASES_DIR, '04_programmatic_tool_from_function_T.py')
    const f17 = path.join(CASES_DIR, '17_callback_and_langserve_T.py')
    const f18 = path.join(CASES_DIR, '18_non_langchain_decoy_F.py')
    const astMap: Record<string, any> = {
      [f1]: Parser.parseSingleFile(f1, parseOpts),
      [f3]: Parser.parseSingleFile(f3, parseOpts),
      [f4]: Parser.parseSingleFile(f4, parseOpts),
      [f17]: Parser.parseSingleFile(f17, parseOpts),
      [f18]: Parser.parseSingleFile(f18, parseOpts),
    }

    const { langChainEntryPointArray, langChainEntryPointSourceArray } = findLangChainEntryPointAndSource(
      astMap,
      CASES_DIR
    )
    const fnNames = new Set(langChainEntryPointArray.map((ep: any) => ep.functionName))
    assert.strictEqual(fnNames.has('_run'), true, 'should collect BaseTool._run')
    assert.strictEqual(fnNames.has('calc_eval'), true, 'should collect aliased @lc_tool')
    assert.strictEqual(fnNames.has('run_pipeline'), true, 'should collect @lc_chain')
    assert.strictEqual(fnNames.has('exec_code'), true, 'should collect Tool(func=exec_code)')
    assert.strictEqual(fnNames.has('exec_cmd'), true, 'should collect StructuredTool.from_function(func=exec_cmd)')
    assert.strictEqual(fnNames.has('on_llm_end'), true, 'should collect BaseCallbackHandler.on_llm_end')
    assert.strictEqual(fnNames.has('run_decoy'), false, 'should not collect non-LangChain decoy')

    const sourceNames = new Set(langChainEntryPointSourceArray.map((s: any) => s.path))
    assert.strictEqual(sourceNames.has('query'), true, 'should taint BaseTool._run query param')
    assert.strictEqual(sourceNames.has('run_manager'), false, 'should exclude run_manager from sources')
    assert.strictEqual(sourceNames.has('run_id'), false, 'should exclude callback run_id from sources')
    assert.strictEqual(isMarkedLangChainFile(f1), true, 'should mark LangChain file')
    assert.strictEqual(isMarkedLangChainFile(f18), false, 'should not mark non-LangChain decoy file')
  })

  it('01: detects BaseTool transitive subclass _run command injection', function () {
    const findings = runLangChainScan('01_basetool_subclass_cmd_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(13), true, `expected finding at line 13, got lines: ${[...lines]}`)
  })

  it('02: reports 0 findings for safe BaseTool subclass and ignores run_manager', function () {
    const findings = runLangChainScan('02_basetool_inherited_safe_F.py')
    assert.strictEqual(findings.length, 0, `expected 0 findings, got: ${JSON.stringify(findings)}`)
  })

  it('03: detects aliased @tool and @chain decorated entrypoints', function () {
    const findings = runLangChainScan('03_tool_and_chain_decorators_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(8), true, `expected eval finding at line 8, got: ${[...lines]}`)
    assert.strictEqual(lines.has(13), true, `expected subprocess.run finding at line 13, got: ${[...lines]}`)
  })

  it('04: detects programmatic Tool and StructuredTool.from_function targets', function () {
    const findings = runLangChainScan('04_programmatic_tool_from_function_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(6), true, `expected exec finding at line 6, got: ${[...lines]}`)
    assert.strictEqual(lines.has(11), true, `expected os.system finding at line 11, got: ${[...lines]}`)
  })

  it('05: propagates taint through LCEL | pipeline, RunnableLambda, and Python function stage', function () {
    const findings = runLangChainScan('05_lcel_pipe_lambda_and_fn_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(16), true, `expected os.system finding at line 16, got: ${[...lines]}`)
  })

  it('06: propagates taint through LCEL dict RunnablePassthrough key', function () {
    const findings = runLangChainScan('06_lcel_pipe_passthrough_dict_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(13), true, `expected os.system(payload["cmd"]) at line 13, got: ${[...lines]}`)
  })

  it('07: reports 0 findings when LCEL dict stage reads only the clean constant branch', function () {
    const findings = runLangChainScan('07_lcel_pipe_safe_branch_F.py')
    assert.strictEqual(findings.length, 0, `expected 0 findings on clean branch, got: ${JSON.stringify(findings)}`)
  })

  it('08: detects PythonREPLTool inside LCEL pipeline and direct PythonREPL.run', function () {
    const findings = runLangChainScan('08_lcel_builtin_python_repl_sink_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(17), true, `expected LCEL PythonREPLTool finding at line 17, got: ${[...lines]}`)
    assert.strictEqual(lines.has(23), true, `expected direct PythonREPL.run finding at line 23, got: ${[...lines]}`)
  })

  it('09: preserves taint across with_config/with_retry, invoke return, and AIMessage.content', function () {
    const findings = runLangChainScan('09_lcel_with_config_and_batch_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(15), true, `expected eval(generated) finding at line 15, got: ${[...lines]}`)
    assert.strictEqual(lines.has(22), true, `expected exec(out.content) finding at line 22, got: ${[...lines]}`)
  })

  it('10: detects ShellTool command exec and SQLDatabase / QuerySQLDataBaseTool SQL injection', function () {
    const findings = runLangChainScan('10_shell_and_sql_sinks_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(12), true, `expected ShellTool finding at line 12, got: ${[...lines]}`)
    assert.strictEqual(lines.has(18), true, `expected SQLDatabase.run finding at line 18, got: ${[...lines]}`)
    assert.strictEqual(lines.has(20), true, `expected QuerySQLDataBaseTool finding at line 20, got: ${[...lines]}`)
  })

  it('11: detects SSRF on WebBaseLoader, RecursiveUrlLoader, TextRequestsWrapper and ignores constant URL', function () {
    const findings = runLangChainScan('11_ssrf_loaders_and_requests_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(10), true, `expected WebBaseLoader finding at line 10, got: ${[...lines]}`)
    assert.strictEqual(lines.has(11), true, `expected RecursiveUrlLoader finding at line 11, got: ${[...lines]}`)
    assert.strictEqual(lines.has(13), true, `expected TextRequestsWrapper.get finding at line 13, got: ${[...lines]}`)
    assert.strictEqual(lines.has(14), false, `constant WebBaseLoader at line 14 should not be reported`)
  })

  it('12: detects load_prompt, langchain_core.load.loads, and FAISS.load_local(allow_dangerous_deserialization=True)', function () {
    const findings = runLangChainScan('12_deser_load_prompt_and_loads_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(11), true, `expected load_prompt finding at line 11, got: ${[...lines]}`)
    assert.strictEqual(lines.has(12), true, `expected lc_loads finding at line 12, got: ${[...lines]}`)
    assert.strictEqual(lines.has(13), true, `expected FAISS.load_local finding at line 13, got: ${[...lines]}`)
  })

  it('13: reports 0 findings for safe FAISS.load_local calls', function () {
    const findings = runLangChainScan('13_deser_faiss_safe_F.py')
    assert.strictEqual(findings.length, 0, `expected 0 findings on safe FAISS calls, got: ${JSON.stringify(findings)}`)
  })

  it('14: detects PromptTemplate Jinja2 SSTI when template_format="jinja2"', function () {
    const findings = runLangChainScan('14_prompt_jinja2_ssti_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(9), true, `expected Jinja2 SSTI finding at line 9, got: ${[...lines]}`)
  })

  it('15: reports 0 findings for default f-string PromptTemplate and constant Jinja2 template', function () {
    const findings = runLangChainScan('15_prompt_fstring_safe_F.py')
    assert.strictEqual(findings.length, 0, `expected 0 findings on safe PromptTemplate, got: ${JSON.stringify(findings)}`)
  })

  it('16: detects TextLoader path traversal, AgentExecutor ShellTool dispatch, and pandas agent code exec', function () {
    const findings = runLangChainScan('16_file_loader_and_agent_executor_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(14), true, `expected TextLoader finding at line 14, got: ${[...lines]}`)
    assert.strictEqual(lines.has(20), true, `expected AgentExecutor ShellTool finding at line 20, got: ${[...lines]}`)
    assert.strictEqual(lines.has(27), true, `expected pandas agent finding at line 27, got: ${[...lines]}`)
  })

  it('17: detects BaseCallbackHandler on_llm_end and langserve.add_routes exposed LCEL chain', function () {
    const findings = runLangChainScan('17_callback_and_langserve_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(14), true, `expected BaseCallbackHandler eval finding at line 14, got: ${[...lines]}`)
    assert.strictEqual(lines.has(18), true, `expected langserve.add_routes finding at line 18, got: ${[...lines]}`)
  })

  it('18: reports 0 findings on non-LangChain decoy file with matching class/function names', function () {
    const findings = runLangChainScan('18_non_langchain_decoy_F.py')
    assert.strictEqual(findings.length, 0, `expected 0 findings on non-LangChain decoy, got: ${JSON.stringify(findings)}`)
  })

  it('19: detects RunnableSequence, .pipe(), itemgetter, and LLMMathChain.from_llm', function () {
    const findings = runLangChainScan('19_sequence_pipe_itemgetter_math_T.py')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(12), true, `expected os.system via RunnableSequence.pipe at line 12, got: ${[...lines]}`)
    assert.strictEqual(lines.has(26), true, `expected LLMMathChain.run finding at line 26, got: ${[...lines]}`)
  })

  it('20: works with standalone taint-flow-python-langchain checker pack', function () {
    const findings = runLangChainScan('01_basetool_subclass_cmd_T.py', 'taint-flow-python-langchain')
    const lines = new Set(findings.map((f) => f.line))
    assert.strictEqual(lines.has(13), true, `expected finding at line 13 under standalone pack, got: ${[...lines]}`)
  })
})

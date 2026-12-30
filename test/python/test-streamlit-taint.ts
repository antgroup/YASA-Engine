import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, before } from 'mocha'

const { parseSingleFile: parseSingleFilePython } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => unknown
}
const { findStreamlitEntryPointAndSource } = require('../../src/engine/analyzer/python/streamlit/entrypoint-collector/streamlit-entrypoint') as {
  findStreamlitEntryPointAndSource: (files: Record<string, unknown>, root: string) => {
    streamlitEntryPointArray: Array<{ attribute?: string; filePath?: string; functionName?: string; skipDecorators?: boolean }>
    streamlitEntryPointSourceArray: unknown[]
  }
}
const {
  hasStreamlitWidgetKey,
  isStreamlitContainerVar,
  resetStreamlitRegistry,
} = require('../../src/engine/analyzer/python/streamlit/streamlit-common') as {
  hasStreamlitWidgetKey: (filePath: string | undefined, key: string) => boolean
  isStreamlitContainerVar: (filePath: string | undefined, varName: string) => boolean
  resetStreamlitRegistry: () => void
}
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer?: (...args: unknown[]) => void) => Promise<unknown>
}

interface SarifResult {
  ruleId?: string
  message?: { text?: string }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
}

const FIXTURE_DIR = path.join(__dirname, 'streamlit-cases')
const RULE_CONFIG = path.join(__dirname, '../../resource/example-rule-config/rule_config_python.json')
const DEPS_DIR = path.join(__dirname, '../../deps')

describe('Streamlit framework support (entrypoint + call model + taint checker)', function () {
  this.timeout(60000)

  describe('EntryPoint, container & widget key static collection', function () {
    it('collects @st.fragment, @st.dialog, st.Page, on_click callbacks, container vars, and widget keys', function () {
      resetStreamlitRegistry()
      const files: Record<string, unknown> = {}
      for (const name of [
        '02_containers_T.py',
        '07_session_state_widget_key_T.py',
        '09_callback_on_click_args_T.py',
        '11_fragment_and_dialog_T.py',
        '12_multipage_navigation_T.py',
        '14_non_streamlit_decoy_F.py',
      ]) {
        const fullPath = path.join(FIXTURE_DIR, name)
        files[fullPath] = parseSingleFilePython(fs.readFileSync(fullPath, 'utf8'), { uastSDKPath: DEPS_DIR })
      }

      const { streamlitEntryPointArray } = findStreamlitEntryPointAndSource(files, FIXTURE_DIR)

      assert.ok(
        streamlitEntryPointArray.some(
          (ep) => ep.functionName === 'live_panel' && ep.attribute === 'StreamlitFragment' && ep.skipDecorators === true
        ),
        '应识别 @st.fragment 入口并标记 skipDecorators'
      )
      assert.ok(
        streamlitEntryPointArray.some(
          (ep) => ep.functionName === 'confirm_modal' && ep.attribute === 'StreamlitDialog' && ep.skipDecorators === true
        ),
        '应识别 @st.dialog 入口并标记 skipDecorators'
      )
      assert.ok(
        streamlitEntryPointArray.some(
          (ep) => ep.functionName === 'admin_page' && ep.attribute === 'StreamlitPage'
        ),
        '应识别 st.Page 多页入口'
      )
      assert.ok(
        streamlitEntryPointArray.some(
          (ep) => ep.functionName === 'run_cmd_callback' && ep.attribute === 'StreamlitCallback'
        ),
        '应识别 on_click 回调入口'
      )
      assert.ok(
        !streamlitEntryPointArray.some((ep) => ep.filePath?.includes('14_non_streamlit_decoy_F.py')),
        '非 Streamlit 文件不应产生任何入口点'
      )

      const containerFile = path.join(FIXTURE_DIR, '02_containers_T.py')
      assert.strictEqual(isStreamlitContainerVar(containerFile, 'col1'), true, '应登记拆包容器 col1')
      assert.strictEqual(isStreamlitContainerVar(containerFile, 'tab1'), true, '应登记拆包容器 tab1')

      const keyFile = path.join(FIXTURE_DIR, '07_session_state_widget_key_T.py')
      assert.strictEqual(hasStreamlitWidgetKey(keyFile, 'user_cmd'), true, '应登记组件 key="user_cmd"')
      assert.strictEqual(hasStreamlitWidgetKey(keyFile, 'internal_mode'), false, '未绑定组件的 key 不应登记')
    })
  })

  describe('End-to-end scanner integration (all 15 positive & negative fixtures)', function () {
    const findingsByFile = new Map<string, Set<number>>()

    before(async function () {
      resetStreamlitRegistry()
      const tmpReportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-streamlit-suite-'))
      try {
        await execute(null, [
          FIXTURE_DIR,
          '--language', 'python',
          '--checkerPackIds', 'taint-flow-python-default',
          '--ruleConfigFile', RULE_CONFIG,
          '--report', tmpReportDir,
          '--uastSDKPath', DEPS_DIR,
        ], () => {})

        const sarifPath = path.join(tmpReportDir, 'report.sarif')
        assert.ok(fs.existsSync(sarifPath), '应生成 report.sarif')
        const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
        const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
        for (const r of results) {
          const loc = r.locations?.[0]?.physicalLocation
          const uri = loc?.artifactLocation?.uri
          const line = loc?.region?.startLine
          if (!uri || typeof line !== 'number') continue
          const base = path.basename(uri)
          if (!findingsByFile.has(base)) findingsByFile.set(base, new Set<number>())
          findingsByFile.get(base)!.add(line)
        }
      } finally {
        fs.rmSync(tmpReportDir, { recursive: true, force: true })
      }
    })

    const hitLines = (file: string): number[] => [...(findingsByFile.get(file) ?? [])].sort((a, b) => a - b)

    it('01: detects text_input and chat_input flowing into os.system', function () {
      assert.deepStrictEqual(hitLines('01_widget_cmd_T.py'), [5, 8])
    })

    it('02: propagates taint from sidebar, unpacked columns, and unpacked tabs containers', function () {
      assert.deepStrictEqual(hitLines('02_containers_T.py'), [5, 9, 13])
    })

    it('03: detects StreamlitXSS in markdown(unsafe_allow_html=True), st.html, and components.html', function () {
      assert.deepStrictEqual(hitLines('03_markdown_xss_T.py'), [5, 6, 7])
    })

    it('04: does NOT report XSS on st.markdown without unsafe_allow_html=True', function () {
      assert.deepStrictEqual(hitLines('04_markdown_safe_F.py'), [])
    })

    it('05: detects components.iframe and st.link_button URL/iframe injection', function () {
      assert.deepStrictEqual(hitLines('05_iframe_and_link_T.py'), [5, 6])
    })

    it('06: detects query_params, experimental_get_query_params, and st.context.headers sources', function () {
      assert.deepStrictEqual(hitLines('06_query_params_and_context_T.py'), [5, 8, 11, 14])
    })

    it('07: propagates widget key="user_cmd" to session_state subscript, attribute, and .get()', function () {
      assert.deepStrictEqual(hitLines('07_session_state_widget_key_T.py'), [7, 10, 13])
    })

    it('08: does NOT taint non-widget internal session_state keys', function () {
      assert.deepStrictEqual(hitLines('08_session_state_safe_key_F.py'), [])
    })

    it('09: dispatches on_click callback with tainted args tuple', function () {
      assert.deepStrictEqual(hitLines('09_callback_on_click_args_T.py'), [7])
    })

    it('10: traces zero-arg on_click callback reading widget-backed session_state', function () {
      assert.deepStrictEqual(hitLines('10_callback_session_state_T.py'), [8])
    })

    it('11: traces @st.fragment and @st.dialog decorated entrypoints', function () {
      assert.deepStrictEqual(hitLines('11_fragment_and_dialog_T.py'), [7, 12])
    })

    it('12: traces st.Page multipage navigation entrypoint', function () {
      assert.deepStrictEqual(hitLines('12_multipage_navigation_T.py'), [6])
    })

    it('13: supports direct from streamlit import text_input, html', function () {
      assert.deepStrictEqual(hitLines('13_direct_import_T.py'), [4])
    })

    it('14: does NOT trigger on non-Streamlit Python code with similar method names', function () {
      assert.deepStrictEqual(hitLines('14_non_streamlit_decoy_F.py'), [])
    })

    it('15: isolates tainted widget key from safe internal key inside the same session_state', function () {
      assert.deepStrictEqual(hitLines('15_mixed_session_state_T.py'), [7, 10])
    })
  })
})

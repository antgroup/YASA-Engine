import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const {
  matchSinkAtFuncCallWithCalleeType,
  getMatchedSinkCount,
  resetMatchedSinkCount,
} = require('../../src/checker/taint/common-kit/sink-util')
const GinDefaultTaintChecker = require('../../src/checker/taint/go/gin-default-taint-checker')
const GoHttpEntryPoint = require('../../src/engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const {
  ValueUtil: { SymbolValue },
} = require('../../src/engine/util/value-util')
const { runWithEntryPointContext } = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4GO_BIN = path.join(REPO_ROOT, 'deps/uast4go/uast4go')
const GO_RULES_PATH = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_go.json')
const GO_REAL_SINKS_PATH = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_go_for_real_sinks.json')

describe('Go taint engine fixes & SSRF/Path/CmdI rules', () => {
  it('K8s remotecommand fregex in rule_config_go_for_real_sinks.json matches StreamWithContext', () => {
    const configs = JSON.parse(fs.readFileSync(GO_REAL_SINKS_PATH, 'utf8'))
    const sinks: Array<{ fregex?: string; attribute?: string }> = configs[0]?.sinks?.FuncCallTaintSink || []
    const entry = sinks.find((s) => typeof s.fregex === 'string' && s.fregex.includes('remotecommand'))
    assert.ok(entry && entry.fregex, 'remotecommand rule should exist')
    const re = new RegExp(entry.fregex, 'g')
    assert.strictEqual(
      re.test('k8s.io/client-go/tools/remotecommand.NewSPDYExecutor(cfg, "POST", u).StreamWithContext(ctx, opts)'),
      true
    )
    re.lastIndex = 0
    assert.strictEqual(re.test('remotecommand.OtherCall(ctx)'), false)
  })

  it('sink-util increments matchedSinkCount on matchCalleeTypeViaQid fallback', () => {
    resetMatchedSinkCount()
    const callExpr = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'client' },
      property: { type: 'Identifier', name: 'Do' },
    }
    const fclos = {
      qid: 'net/http.Client.Do',
      property: { type: 'Identifier', name: 'Do' },
      object: { rtype: { definiteType: { type: 'Identifier', name: 'N/A' } } },
      rtype: { definiteType: { type: 'Identifier', name: 'N/A' } },
    }
    const matched = matchSinkAtFuncCallWithCalleeType(
      callExpr,
      fclos,
      [{ fsig: 'Do', calleeType: '*http.Client', args: ['0'] }],
      {},
      undefined,
      undefined
    )
    assert.strictEqual(matched.length, 1)
    assert.strictEqual(getMatchedSinkCount(), 1)

    // calleeType 含 '/'（如 gin.Context / net/http）也必须与 qid 对齐归一化
    const ginMatched = matchSinkAtFuncCallWithCalleeType(
      {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'c' },
        property: { type: 'Identifier', name: 'File' },
      },
      {
        qid: 'github.com/gin-gonic/gin.Context.File',
        property: { type: 'Identifier', name: 'File' },
        object: { rtype: { definiteType: { type: 'Identifier', name: 'N/A' } } },
        rtype: { definiteType: { type: 'Identifier', name: 'N/A' } },
      },
      [{ fsig: 'File', calleeType: '*github.com/gin-gonic/gin.Context', args: ['0'] }],
      {},
      undefined,
      undefined
    )
    assert.strictEqual(ginMatched.length, 1)
    assert.strictEqual(getMatchedSinkCount(), 2)
  })

  it('source-util introduceTaintAtIdentifier guards missing node.loc.sourcefile', () => {
    const origPreprocess = BasicRuleHandler.getPreprocessReady
    BasicRuleHandler.getPreprocessReady = () => true
    try {
      const res = { sid: 'req', qid: 'pkg.req', taint: { hasTags: () => false, containsTag: () => false } }
      const node = { name: 'req', loc: { start: { line: 10 }, end: { line: 10 } } }
      const out = IntroduceTaint.introduceTaintAtIdentifier({}, {}, node, res, [
        { path: 'req', locStart: 1, locEnd: 20, scopeFile: 'handler.go', scopeFunc: 'all', kind: ['GO_INPUT'] },
      ])
      assert.strictEqual(out, res)
      // valStart/valEnd 为 'all' 且 node.loc 缺失时也不得抛异常
      const noLocNode = { name: 'req' }
      const outNoLoc = IntroduceTaint.introduceTaintAtIdentifier({}, {}, noLocNode, res, [
        { path: 'req', locStart: 'all', locEnd: 'all', scopeFile: 'handler.go', scopeFunc: 'all', kind: ['GO_INPUT'] },
      ])
      assert.strictEqual(outNoLoc, res)
    } finally {
      BasicRuleHandler.getPreprocessReady = origPreprocess
    }
  })

  it('gin-default-taint-checker forwards fclos to introduceFuncArgTaintByRuleConfig', () => {
    const orig = IntroduceTaint.introduceFuncArgTaintByRuleConfig
    let receivedFclos: unknown
    IntroduceTaint.introduceFuncArgTaintByRuleConfig = (
      _scope: unknown,
      _node: unknown,
      _callInfo: unknown,
      _rules: unknown,
      fclos: unknown
    ) => {
      receivedFclos = fclos
    }
    try {
      const stub = {
        checkerRuleConfigContent: { sources: { FuncCallArgTaintSource: [{ fsig: 'BindJSON' }] } },
        checkByNameAndClassMatch: () => {},
        collectRouteRegistry: () => {},
      }
      const fclos = { object: {}, _base: { logicalQid: 'gin.Context' } }
      GinDefaultTaintChecker.prototype.triggerAtFunctionCallBefore.call(
        stub,
        {},
        {},
        { callee: { type: 'MemberAccess' } },
        {},
        { fclos, callInfo: {} }
      )
      assert.strictEqual(receivedFclos, fclos)
    } finally {
      IntroduceTaint.introduceFuncArgTaintByRuleConfig = orig
    }
  })

  it('go-http-default-entrypoint exposes *http.Request sources without over-tainting *url.URL', () => {
    const { TaintSource, FuncCallReturnValueTaintSource } = GoHttpEntryPoint.getGoHttpEntryPointAndSource()
    const fieldKeys = new Set(TaintSource.map((s: any) => `${s.className}.${s.path}`))
    for (const expected of [
      '*http.Request.URL',
      '*http.Request.Header',
      '*http.Request.Body',
      '*http.Request.Host',
      '*http.Request.RequestURI',
    ]) {
      assert.ok(fieldKeys.has(expected), `missing field source ${expected}`)
    }
    for (const forbidden of ['*url.URL.Host', '*url.URL.Path', '*url.URL.RawQuery', '*url.URL.Fragment']) {
      assert.ok(!fieldKeys.has(forbidden), `must not unconditionally taint ${forbidden}`)
    }
    const retKeys = new Set(FuncCallReturnValueTaintSource.map((s: any) => `${s.calleeType}.${s.fsig}`))
    for (const expected of [
      '*http.Request.FormValue',
      '*http.Request.PostFormValue',
      '*http.Request.Cookie',
      '*http.Request.PathValue',
      'http.Header.Get',
      'http.Header.Values',
      'url.Values.Get',
    ]) {
      assert.ok(retKeys.has(expected), `missing return source ${expected}`)
    }
    for (const forbidden of [
      '*url.URL.Query',
      '*url.URL.Hostname',
      '*url.URL.Port',
      '*url.URL.String',
      '*url.URL.RequestURI',
    ]) {
      assert.ok(!retKeys.has(forbidden), `must not unconditionally taint ${forbidden}`)
    }
  })

  it('end-to-end Go SSRF/PathTraversal/CmdI/SSTI scan verifies every added rule with zero FPs', function () {
    this.timeout(30000)
    if (!fs.existsSync(UAST4GO_BIN)) {
      this.skip()
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-e2e-'))
    try {
      fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/e2e\n\ngo 1.22\n')
      const cases = `package main

import (
	"context"
	htpl "html/template"
	"io/fs"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	ttpl "text/template"
	"time"
)

func SsrfHttpGet(w http.ResponseWriter, r *http.Request) { http.Get(r.FormValue("u")) }
func SsrfHttpHead(w http.ResponseWriter, r *http.Request) { http.Head(r.FormValue("u")) }
func SsrfHttpPostForm(w http.ResponseWriter, r *http.Request) { http.PostForm(r.FormValue("u"), nil) }
func SsrfClientGet(w http.ResponseWriter, r *http.Request) { (&http.Client{}).Get(r.FormValue("u")) }
func SsrfClientPost(w http.ResponseWriter, r *http.Request) { (&http.Client{}).Post(r.FormValue("u"), "text/plain", nil) }
func SsrfClientPostForm(w http.ResponseWriter, r *http.Request) { (&http.Client{}).PostForm(r.FormValue("u"), nil) }
func SsrfClientHead(w http.ResponseWriter, r *http.Request) { (&http.Client{}).Head(r.FormValue("u")) }
func SsrfDefaultClientDo(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", r.FormValue("u"), nil)
	http.DefaultClient.Do(req)
}
func SsrfDefaultClientGet(w http.ResponseWriter, r *http.Request) { http.DefaultClient.Get(r.FormValue("u")) }
func SsrfDefaultClientPost(w http.ResponseWriter, r *http.Request) {
	http.DefaultClient.Post(r.FormValue("u"), "text/plain", nil)
}
func SsrfDefaultClientPostForm(w http.ResponseWriter, r *http.Request) {
	http.DefaultClient.PostForm(r.FormValue("u"), nil)
}
func SsrfDefaultClientHead(w http.ResponseWriter, r *http.Request) { http.DefaultClient.Head(r.FormValue("u")) }
func SsrfNewReqCtx(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequestWithContext(context.Background(), "GET", r.FormValue("u"), nil)
	(&http.Client{}).Do(req)
}
func SsrfRoundTrip(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", r.FormValue("u"), nil)
	(&http.Transport{}).RoundTrip(req)
}
func SsrfDefaultTransportRT(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", r.FormValue("u"), nil)
	http.DefaultTransport.RoundTrip(req)
}
func SsrfDial(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	net.Dial("tcp", u.Hostname())
}
func SsrfDialTimeout(w http.ResponseWriter, r *http.Request) {
	u, _ := url.ParseRequestURI(r.FormValue("u"))
	net.DialTimeout("tcp", u.Host, time.Second)
}
func SsrfDialerDial(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	(&net.Dialer{}).Dial("tcp", u.Hostname()+":"+u.Port())
}
func SsrfDialerDialCtx(w http.ResponseWriter, r *http.Request) {
	(&net.Dialer{}).DialContext(context.Background(), "tcp", r.FormValue("h"))
}
func SsrfUrlJoinPath(w http.ResponseWriter, r *http.Request) {
	full, _ := url.JoinPath("https://example.com", r.FormValue("p"))
	http.Get(full)
}
func SsrfResolveRef(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse("https://example.com")
	ref, _ := url.Parse(r.FormValue("u"))
	http.Get(base.ResolveReference(ref).String())
}
func SsrfResolveRefThis(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse(r.FormValue("b"))
	ref, _ := url.Parse("/ok")
	http.Get(base.ResolveReference(ref).String())
}
func SsrfUrlMethodParse(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse("https://example.com")
	target, _ := base.Parse(r.FormValue("u"))
	http.Get(target.String())
}
func SsrfUrlMethodParseThis(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse(r.FormValue("b"))
	target, _ := base.Parse("/ok")
	http.Get(target.String())
}
func SsrfUrlString(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	http.Get(u.String())
}
func SsrfUrlRequestURI(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	http.Get(u.RequestURI())
}
func SsrfRedirect(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("n"), http.StatusFound) }
func SsrfQueryGet(w http.ResponseWriter, r *http.Request) { http.Get(r.URL.Query().Get("u")) }
func SsrfHeaderGet(w http.ResponseWriter, r *http.Request) { http.Get(r.Header.Get("X-Target")) }
func SsrfPostFormValue(w http.ResponseWriter, r *http.Request) { http.Get(r.PostFormValue("u")) }
func PathOpen(w http.ResponseWriter, r *http.Request) { os.Open(r.FormValue("p")) }
func PathReadClean(w http.ResponseWriter, r *http.Request) { os.ReadFile(filepath.Clean(r.FormValue("p"))) }
func PathReadJoin(w http.ResponseWriter, r *http.Request) { os.ReadFile(filepath.Join("/base", r.FormValue("p"))) }
func PathReadAbs(w http.ResponseWriter, r *http.Request) { p, _ := filepath.Abs(r.FormValue("p")); os.ReadFile(p) }
func PathWriteFile(w http.ResponseWriter, r *http.Request) { os.WriteFile(r.FormValue("p"), []byte("x"), 0644) }
func PathReadDir(w http.ResponseWriter, r *http.Request) { os.ReadDir(r.FormValue("p")) }
func PathIoutilRead(w http.ResponseWriter, r *http.Request) { ioutil.ReadFile(r.FormValue("p")) }
func PathIoutilWrite(w http.ResponseWriter, r *http.Request) { ioutil.WriteFile(r.FormValue("p"), []byte("x"), 0644) }
func PathFsRead(w http.ResponseWriter, r *http.Request) { var fsys fs.FS; fs.ReadFile(fsys, r.FormValue("p")) }
func PathHttpDir(w http.ResponseWriter, r *http.Request) { http.Dir(r.FormValue("p")) }
func PathServeFile(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, r.FormValue("p")) }
func CmdStartProcess(w http.ResponseWriter, r *http.Request) {
	cmd := r.FormValue("c")
	os.StartProcess(cmd, []string{cmd}, &os.ProcAttr{})
}
func SstiTemplateParse(w http.ResponseWriter, r *http.Request) { ttpl.New("x").Parse(r.FormValue("t")) }
func SstiHtmlTemplateParse(w http.ResponseWriter, r *http.Request) { htpl.New("x").Parse(r.FormValue("t")) }
func SstiParseFiles(w http.ResponseWriter, r *http.Request) { htpl.ParseFiles(r.FormValue("f")) }
func SstiParseGlob(w http.ResponseWriter, r *http.Request) { ttpl.ParseGlob(r.FormValue("g")) }
func SafeConst(w http.ResponseWriter, r *http.Request) {
	http.Get("https://example.com")
	(&http.Client{}).Get("https://example.com")
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	http.DefaultClient.Do(req)
	os.ReadFile("/etc/hostname")
}
func SafeCleanUrlComposition(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse("https://example.com")
	ref, _ := url.Parse("/ok")
	http.Get(base.ResolveReference(ref).String())
	full, _ := url.JoinPath("https://example.com", "a", "b")
	http.Get(full)
}
func SafeErrNotTainted(w http.ResponseWriter, r *http.Request) {
	_, err := url.Parse(r.FormValue("u"))
	if err != nil {
		http.Get(err.Error())
	}
}
func main() {}
`
      fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)
      const positiveFuncs = [
        'SsrfHttpGet',
        'SsrfHttpHead',
        'SsrfHttpPostForm',
        'SsrfClientGet',
        'SsrfClientPost',
        'SsrfClientPostForm',
        'SsrfClientHead',
        'SsrfDefaultClientDo',
        'SsrfDefaultClientGet',
        'SsrfDefaultClientPost',
        'SsrfDefaultClientPostForm',
        'SsrfDefaultClientHead',
        'SsrfNewReqCtx',
        'SsrfRoundTrip',
        'SsrfDefaultTransportRT',
        'SsrfDial',
        'SsrfDialTimeout',
        'SsrfDialerDial',
        'SsrfDialerDialCtx',
        'SsrfUrlJoinPath',
        'SsrfResolveRef',
        'SsrfResolveRefThis',
        'SsrfUrlMethodParse',
        'SsrfUrlMethodParseThis',
        'SsrfUrlString',
        'SsrfUrlRequestURI',
        'SsrfRedirect',
        'SsrfQueryGet',
        'SsrfHeaderGet',
        'SsrfPostFormValue',
        'PathOpen',
        'PathReadClean',
        'PathReadJoin',
        'PathReadAbs',
        'PathWriteFile',
        'PathReadDir',
        'PathIoutilRead',
        'PathIoutilWrite',
        'PathFsRead',
        'PathHttpDir',
        'PathServeFile',
        'CmdStartProcess',
        'SstiTemplateParse',
        'SstiHtmlTemplateParse',
        'SstiParseFiles',
        'SstiParseGlob',
      ]
      const negativeFuncs = ['SafeConst', 'SafeCleanUrlComposition', 'SafeErrNotTainted']
      const rules = JSON.parse(fs.readFileSync(GO_RULES_PATH, 'utf8'))
      rules[0].entrypoints = [...positiveFuncs, ...negativeFuncs].map((functionName) => ({
        attribute: 'HTTP',
        filePath: '/main.go',
        functionName,
        funcReceiverType: '',
      }))
      const ruleFile = path.join(tmpDir, 'rules.json')
      const reportDir = path.join(tmpDir, 'report')
      fs.writeFileSync(ruleFile, JSON.stringify(rules))

      execFileSync(
        path.join(REPO_ROOT, 'node_modules/.bin/tsx'),
        [
          'src/main.ts',
          '--sourcePath', tmpDir,
          '--language', 'golang',
          '--checkerIds', 'taint_flow_go_input',
          '--ruleConfigFile', ruleFile,
          '--uastSDKPath', path.join(REPO_ROOT, 'deps'),
          '--maindirPrefix', tmpDir,
          '--report', reportDir,
          '--entryPointMode', 'ONLY_CUSTOM',
        ],
        { cwd: REPO_ROOT, stdio: 'pipe' }
      )

      const sarifFile = fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
      assert.ok(sarifFile, 'SARIF report should be generated')
      const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
      const hitLines = new Set<number>(
        (sarif.runs?.[0]?.results || []).map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine)
      )
      const srcLines = cases.split('\n')
      const lineRangeFor = (fn: string): [number, number] => {
        const startIdx = srcLines.findIndex((l) => l.startsWith(`func ${fn}(`))
        assert.ok(startIdx >= 0, `missing function ${fn}`)
        if (srcLines[startIdx].includes('}')) return [startIdx + 1, startIdx + 1]
        let endIdx = startIdx + 1
        while (endIdx < srcLines.length && !srcLines[endIdx].startsWith('}')) endIdx++
        return [startIdx + 1, endIdx + 1]
      }

      const missedPositives: string[] = []
      for (const fn of positiveFuncs) {
        const [s, e] = lineRangeFor(fn)
        let hit = false
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) hit = true
        if (!hit) missedPositives.push(fn)
      }
      assert.deepStrictEqual(missedPositives, [], `missed positive Go cases: ${missedPositives.join(', ')}`)

      const falsePositives: string[] = []
      for (const fn of negativeFuncs) {
        const [s, e] = lineRangeFor(fn)
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) falsePositives.push(`${fn}:L${ln}`)
      }
      assert.deepStrictEqual(falsePositives, [], `unexpected false positives: ${falsePositives.join(', ')}`)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('end-to-end taint_flow_go_http_input covers modern net/http sources', function () {
    this.timeout(30000)
    if (!fs.existsSync(UAST4GO_BIN)) {
      this.skip()
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-http-e2e-'))
    try {
      fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/httpe2e\n\ngo 1.22\n')
      const cases = `package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
)

type FakeStore struct{}
func (f *FakeStore) Get(k string) string { return "https://safe.example.com" }

func parseHelper(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

func FromPathValue(w http.ResponseWriter, r *http.Request) { http.Get(r.PathValue("target")) }
func FromHost(w http.ResponseWriter, r *http.Request) { http.Get("https://" + r.Host) }
func FromRequestURI(w http.ResponseWriter, r *http.Request) { http.Get("https://example.com" + r.RequestURI) }
func FromReferer(w http.ResponseWriter, r *http.Request) { http.Get(r.Referer()) }
func FromCookie(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("next")
	http.Redirect(w, r, c.Value, http.StatusFound)
}
func FromReqURLHost(w http.ResponseWriter, r *http.Request) { http.Get("https://" + r.URL.Host) }
func FromReqURLString(w http.ResponseWriter, r *http.Request) { http.Get(r.URL.String()) }
func FromAssignEq(w http.ResponseWriter, r *http.Request) {
	var u *url.URL
	var err error
	u, err = url.Parse(r.FormValue("u"))
	_ = err
	net.Dial("tcp", u.Hostname())
}
func FromMultiHopReq(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	req, _ := http.NewRequest("GET", u.String(), nil)
	(&http.Client{}).Do(req)
}
func FromInterproc(w http.ResponseWriter, r *http.Request) {
	u, _ := parseHelper(r.FormValue("u"))
	http.Get(u.String())
}
func FromHeaderDialCtx(w http.ResponseWriter, r *http.Request) {
	(&net.Dialer{}).DialContext(context.Background(), "tcp", r.Header.Get("X-Forwarded-Host"))
}
func FromReqURLQueryGet(w http.ResponseWriter, r *http.Request) { http.Get(r.URL.Query().Get("u")) }
func FromReqURLQueryVarGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	http.Get(q.Get("u"))
}
func FromTaintedUrlParseQuery(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("u"))
	http.Get(u.Query().Get("a"))
}
func FromBodyReadAll(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	http.Get(string(b))
}
func FromHeaderValuesIdx(w http.ResponseWriter, r *http.Request) {
	vals := r.Header.Values("X-Target")
	http.Get(vals[0])
}
func FromHeaderVarGet(w http.ResponseWriter, r *http.Request) {
	h := r.Header
	http.Get(h.Get("X-Target"))
}
func FromReqCookiesRange(w http.ResponseWriter, r *http.Request) {
	for _, c := range r.Cookies() {
		http.Get(c.Value)
	}
}
func FromReqUserAgent(w http.ResponseWriter, r *http.Request) { http.Get(r.UserAgent()) }
func FromReqRemoteAddr(w http.ResponseWriter, r *http.Request) { net.Dial("tcp", r.RemoteAddr) }
func SafeConstHttp(w http.ResponseWriter, r *http.Request) { http.Get("https://example.com/ok") }
func SafeCleanUrlParse(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse("https://example.com")
	http.Get(u.String())
}
func SafeCleanUrlQuery(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse("https://example.com?a=1")
	http.Get(u.Query().Get("a"))
}
func SafeCleanUrlQueryVar(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse("https://example.com?a=1")
	q := u.Query()
	http.Get(q.Get("a"))
}
func SafeCleanBaseParse(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse("https://example.com")
	target, _ := base.Parse("/static/ok")
	http.Get(target.String())
}
func SafeFakeStoreGet(w http.ResponseWriter, r *http.Request) {
	s := &FakeStore{}
	http.Get(s.Get("k"))
}
func SafeCookieErr(w http.ResponseWriter, r *http.Request) {
	_, err := r.Cookie("session")
	if err != nil {
		http.Get(err.Error())
	}
}
func main() {}
`
      fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)
      const rules = JSON.parse(fs.readFileSync(GO_RULES_PATH, 'utf8'))
      rules[0].checkerIds = ['taint_flow_go_http_input', 'taint_flow_go_input']
      rules[0].sources = {}
      const positives = [
        'FromPathValue',
        'FromHost',
        'FromRequestURI',
        'FromReferer',
        'FromCookie',
        'FromReqURLHost',
        'FromReqURLString',
        'FromAssignEq',
        'FromMultiHopReq',
        'FromInterproc',
        'FromHeaderDialCtx',
        'FromReqURLQueryGet',
        'FromReqURLQueryVarGet',
        'FromTaintedUrlParseQuery',
        'FromBodyReadAll',
        'FromHeaderValuesIdx',
        'FromHeaderVarGet',
        'FromReqCookiesRange',
        'FromReqUserAgent',
        'FromReqRemoteAddr',
      ]
      const negatives = [
        'SafeConstHttp',
        'SafeCleanUrlParse',
        'SafeCleanUrlQuery',
        'SafeCleanUrlQueryVar',
        'SafeCleanBaseParse',
        'SafeFakeStoreGet',
        'SafeCookieErr',
      ]
      rules[0].entrypoints = [...positives, ...negatives].map((functionName) => ({
        attribute: 'HTTP',
        filePath: '/main.go',
        functionName,
        funcReceiverType: '',
      }))
      const ruleFile = path.join(tmpDir, 'rules.json')
      const reportDir = path.join(tmpDir, 'report')
      fs.writeFileSync(ruleFile, JSON.stringify(rules))

      execFileSync(
        path.join(REPO_ROOT, 'node_modules/.bin/tsx'),
        [
          'src/main.ts',
          '--sourcePath', tmpDir,
          '--language', 'golang',
          '--checkerIds', 'taint_flow_go_http_input,taint_flow_go_input',
          '--ruleConfigFile', ruleFile,
          '--uastSDKPath', path.join(REPO_ROOT, 'deps'),
          '--maindirPrefix', tmpDir,
          '--report', reportDir,
          '--entryPointMode', 'BOTH',
        ],
        { cwd: REPO_ROOT, stdio: 'pipe' }
      )

      const sarifFile = fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
      assert.ok(sarifFile, 'SARIF report should be generated')
      const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
      const hitLines = new Set<number>(
        (sarif.runs?.[0]?.results || []).map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine)
      )
      const srcLines = cases.split('\n')
      const lineRangeFor = (fn: string): [number, number] => {
        const startIdx = srcLines.findIndex((l) => l.startsWith(`func ${fn}(`))
        if (srcLines[startIdx].includes('}')) return [startIdx + 1, startIdx + 1]
        let endIdx = startIdx + 1
        while (endIdx < srcLines.length && !srcLines[endIdx].startsWith('}')) endIdx++
        return [startIdx + 1, endIdx + 1]
      }
      const missed = positives.filter((fn) => {
        const [s, e] = lineRangeFor(fn)
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) return false
        return true
      })
      assert.deepStrictEqual(missed, [], `missed go-http-taint-checker cases: ${missed.join(', ')}`)
      const fps = negatives.filter((fn) => {
        const [s, e] = lineRangeFor(fn)
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) return true
        return false
      })
      assert.deepStrictEqual(fps, [], `unexpected go-http-taint-checker FPs: ${fps.join(', ')}`)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('end-to-end rule_config_go_for_real_sinks matches K8s remotecommand and DefaultClient with zero FPs', function () {
    this.timeout(30000)
    if (!fs.existsSync(UAST4GO_BIN)) {
      this.skip()
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-real-sinks-'))
    try {
      fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/realsinks\n\ngo 1.22\n')
      const cases = `package main

import (
	"context"
	"net/http"
	"net/url"

	"k8s.io/client-go/tools/remotecommand"
)

func ExecPod(w http.ResponseWriter, r *http.Request) {
	var cfg interface{}
	var u *url.URL
	exec, _ := remotecommand.NewSPDYExecutor(cfg, "POST", u)
	exec.StreamWithContext(context.Background(), r.FormValue("cmd"))
}
func SafePod(w http.ResponseWriter, r *http.Request) {
	var cfg interface{}
	var u *url.URL
	exec, _ := remotecommand.NewSPDYExecutor(cfg, "POST", u)
	exec.StreamWithContext(context.Background(), "ls")
}
func DefaultClientGet(w http.ResponseWriter, r *http.Request) {
	http.DefaultClient.Get(r.FormValue("u"))
}
func SafeDefaultClientGet(w http.ResponseWriter, r *http.Request) {
	http.DefaultClient.Get("https://example.com")
}
func main() {}
`
      fs.writeFileSync(path.join(tmpDir, 'main.go'), cases)
      const rules = JSON.parse(fs.readFileSync(GO_REAL_SINKS_PATH, 'utf8'))
      rules[0].sources = {
        FuncCallReturnValueTaintSource: [
          { fsig: 'FormValue', calleeType: '*http.Request', values: ['0'], scopeFile: 'all', scopeFunc: 'all', kind: 'GO_INPUT' },
        ],
      }
      const positives = ['ExecPod', 'DefaultClientGet']
      const negatives = ['SafePod', 'SafeDefaultClientGet']
      rules[0].entrypoints = [...positives, ...negatives].map((functionName) => ({
        attribute: 'HTTP',
        filePath: '/main.go',
        functionName,
        funcReceiverType: '',
      }))
      const ruleFile = path.join(tmpDir, 'rules.json')
      const reportDir = path.join(tmpDir, 'report')
      fs.writeFileSync(ruleFile, JSON.stringify(rules))

      execFileSync(
        path.join(REPO_ROOT, 'node_modules/.bin/tsx'),
        [
          'src/main.ts',
          '--sourcePath', tmpDir,
          '--language', 'golang',
          '--checkerIds', 'taint_flow_go_input',
          '--ruleConfigFile', ruleFile,
          '--uastSDKPath', path.join(REPO_ROOT, 'deps'),
          '--maindirPrefix', tmpDir,
          '--report', reportDir,
          '--entryPointMode', 'ONLY_CUSTOM',
        ],
        { cwd: REPO_ROOT, stdio: 'pipe' }
      )

      const sarifFile = fs.readdirSync(reportDir).find((f) => f.endsWith('.sarif'))
      assert.ok(sarifFile, 'SARIF report should be generated')
      const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, sarifFile), 'utf8'))
      const hitLines = new Set<number>(
        (sarif.runs?.[0]?.results || []).map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine)
      )
      const srcLines = cases.split('\n')
      const lineRangeFor = (fn: string): [number, number] => {
        const startIdx = srcLines.findIndex((l) => l.startsWith(`func ${fn}(`))
        if (srcLines[startIdx].includes('}')) return [startIdx + 1, startIdx + 1]
        let endIdx = startIdx + 1
        while (endIdx < srcLines.length && !srcLines[endIdx].startsWith('}')) endIdx++
        return [startIdx + 1, endIdx + 1]
      }
      const missed = positives.filter((fn) => {
        const [s, e] = lineRangeFor(fn)
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) return false
        return true
      })
      assert.deepStrictEqual(missed, [], `missed real-sinks cases: ${missed.join(', ')}`)
      const fps = negatives.filter((fn) => {
        const [s, e] = lineRangeFor(fn)
        for (let ln = s; ln <= e; ln++) if (hitLines.has(ln)) return true
        return false
      })
      assert.deepStrictEqual(fps, [], `unexpected real-sinks FPs: ${fps.join(', ')}`)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('preserveGoReturnTaint preserves same-EP taint and blocks foreign-EP tag leaks', () => {
    const epA = { filePath: '/a.go', functionName: 'HandlerA', attribute: 'HTTP', funcReceiverType: '' }
    const epB = { filePath: '/b.go', functionName: 'HandlerB', attribute: 'HTTP', funcReceiverType: '' }
    const src = new SymbolValue({ sid: 'u', qid: 'pkg.u', _skipRegister: true })
    const sameTarget = new SymbolValue({ sid: 'u', qid: 'pkg.u', _skipRegister: true })
    const foreignTarget = new SymbolValue({ sid: 'u', qid: 'pkg.u', _skipRegister: true })

    runWithEntryPointContext(epA, () => {
      src.taint.addTraceToTag('GO_INPUT', { tag: 'SOURCE: ', file: '/a.go', line: 10, affectedNodeName: 'r.FormValue("u")' })
      GoAnalyzer.prototype.preserveGoReturnTaint.call({}, sameTarget, src)
      assert.strictEqual(sameTarget.taint.isTaintedRec, true)
      assert.strictEqual(sameTarget.taint.containsTag('GO_INPUT'), true)
      assert.strictEqual(sameTarget.taint.getTrace('GO_INPUT')?.length, 1)
    })

    runWithEntryPointContext(epB, () => {
      GoAnalyzer.prototype.preserveGoReturnTaint.call({}, foreignTarget, src)
      assert.strictEqual(foreignTarget.taint.isTaintedRec, false)
      assert.strictEqual(foreignTarget.taint.containsTag('GO_INPUT'), false)
      assert.deepStrictEqual(foreignTarget.taint.getTags(), [])
    })
  })
})

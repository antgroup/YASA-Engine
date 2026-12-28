import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const config = require('../../src/config')
const Analyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

function resolveUastSDKPath(): string {
  const localDeps = path.join(__dirname, '../../deps')
  if (!fs.existsSync(localDeps)) {
    throw new Error(`UAST dependencies not found at repository path: ${localDeps}`)
  }
  return localDeps
}

async function analyzeGoCode(
  code: string,
  caseName: string,
  options?: { ruleConfig?: any[]; checkerIds?: string[] }
): Promise<Record<string, any[]>> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `yasa-go-conc-${caseName}-`))
  const goFile = path.join(tmpDir, 'main.go')
  fs.writeFileSync(goFile, code, 'utf8')

  let ruleFile = path.join(__dirname, '../../test/go/rule_config.json')
  if (options?.ruleConfig) {
    ruleFile = path.join(tmpDir, 'rule_config.json')
    fs.writeFileSync(ruleFile, JSON.stringify(options.ruleConfig, null, 2), 'utf8')
  }

  const checkerIds = options?.checkerIds ?? ['taint_flow_test']
  const prevRuleConfig = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevUastPath = config.uastSDKPath
  const prevLanguage = config.language
  const prevMaindir = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode

  try {
    config.ruleConfigFile = ruleFile
    config.checkerIds = checkerIds
    config.uastSDKPath = resolveUastSDKPath()
    config.language = 'golang'
    config.maindirPrefix = tmpDir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new Analyzer({
      language: 'golang',
      examineIssues: true,
      checkers: Object.fromEntries(checkerIds.map((id) => [id, true])),
      ...config,
      mode: { intra: true },
      sanity: true,
    })
    return await analyzer.analyzeSingleFile(code, goFile)
  } finally {
    config.ruleConfigFile = prevRuleConfig
    config.checkerIds = prevCheckerIds
    config.uastSDKPath = prevUastPath
    config.language = prevLanguage
    config.maindirPrefix = prevMaindir
    config.entryPointMode = prevEntryPointMode
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

function countFindings(findings: Record<string, any[]>): number {
  return findings.taintflow?.length ?? 0
}

describe('Go context.WithValue / sync.Map / channel 污点传播增强', function () {
  this.timeout(90000)

  describe('1. context.WithValue 精确 key 隔离与父链继承', () => {
    it('同 string key 跨函数 context.WithValue -> ctx.Value 应精确检出污点', async () => {
      const code = `
package main

import "context"

func businessLogic(ctx context.Context) {
	user := ctx.Value("user")
	__taint_sink(user)
}

func main() {
	ctx := context.WithValue(context.Background(), "user", __taint_src)
	businessLogic(ctx)
}
`
      const findings = await analyzeGoCode(code, 'ctx-same-str')
      assert.ok(countFindings(findings) > 0, 'expected >=1 finding for matching context string key')
    })

    it('不同 string key（"user" vs "other"）应严格隔离，0 误报', async () => {
      const code = `
package main

import "context"

func main() {
	ctx := context.WithValue(context.Background(), "user", __taint_src)
	other := ctx.Value("other")
	__taint_sink(other)
}
`
      const findings = await analyzeGoCode(code, 'ctx-diff-str')
      assert.strictEqual(countFindings(findings), 0, 'expected 0 findings for different string context key')
    })

    it('同自定义类型的不同常量 key（const userKey vs const roleKey）应同键检出、异键 0 误报', async () => {
      const hitCode = `
package main

import "context"

type ctxKey string

const (
	userKey ctxKey = "user"
	roleKey ctxKey = "role"
)

func main() {
	ctx := context.WithValue(context.Background(), userKey, __taint_src)
	__taint_sink(ctx.Value(userKey))
}
`
      const missCode = `
package main

import "context"

type ctxKey string

const (
	userKey ctxKey = "user"
	roleKey ctxKey = "role"
)

func main() {
	ctx := context.WithValue(context.Background(), userKey, __taint_src)
	__taint_sink(ctx.Value(roleKey))
}
`
      const hitFindings = await analyzeGoCode(hitCode, 'ctx-const-hit')
      assert.ok(countFindings(hitFindings) > 0, 'expected >=1 finding for matching typed const key')

      const missFindings = await analyzeGoCode(missCode, 'ctx-const-miss')
      assert.strictEqual(countFindings(missFindings), 0, 'expected 0 findings for different typed const key')
    })

    it('自定义类型 key（type myKey string）与纯 string 字面量 key 严格隔离，0 误报', async () => {
      const code = `
package main

import "context"

type myKey string

const k myKey = "user"

func main() {
	ctx := context.WithValue(context.Background(), k, __taint_src)
	__taint_sink(ctx.Value("user"))
}
`
      const findings = await analyzeGoCode(code, 'ctx-custom-vs-string-fp')
      assert.strictEqual(
        countFindings(findings),
        0,
        'expected 0 findings when looking up custom myKey value with raw string "user"'
      )
    })

    it('if/else 合并后的 UnionValue context 应遍历全部分支精准检出，不丢弃 else 分支', async () => {
      const elseBranchHitCode = `
package main

import "context"

func run(cond bool) {
	ctx := context.Background()
	if cond {
		ctx = context.WithValue(ctx, "a", __taint_src)
	} else {
		ctx = context.WithValue(ctx, "b", __taint_src)
	}
	__taint_sink(ctx.Value("b"))
}

func main() {
	run(false)
}
`
      const unrelatedKeyCleanCode = `
package main

import "context"

func run(cond bool) {
	ctx := context.Background()
	if cond {
		ctx = context.WithValue(ctx, "a", __taint_src)
	} else {
		ctx = context.WithValue(ctx, "b", __taint_src)
	}
	__taint_sink(ctx.Value("c"))
}

func main() {
	run(false)
}
`
      assert.ok(
        countFindings(await analyzeGoCode(elseBranchHitCode, 'ctx-union-else-hit')) > 0,
        'expected >=1 finding from else-branch key in merged UnionValue context'
      )
      assert.strictEqual(
        countFindings(await analyzeGoCode(unrelatedKeyCleanCode, 'ctx-union-unrelated-clean')),
        0,
        'expected 0 findings for unrelated key on merged UnionValue context'
      )
    })

    it('嵌套 context.WithValue 应继承父 context 键值且不污染子 context 的干净 key', async () => {
      const inheritCode = `
package main

import "context"

func main() {
	c1 := context.WithValue(context.Background(), "user", __taint_src)
	c2 := context.WithValue(c1, "role", "admin")
	__taint_sink(c2.Value("user"))
}
`
      const cleanChildCode = `
package main

import "context"

func main() {
	c1 := context.WithValue(context.Background(), "user", __taint_src)
	c2 := context.WithValue(c1, "role", "admin")
	__taint_sink(c2.Value("role"))
}
`
      const inheritFindings = await analyzeGoCode(inheritCode, 'ctx-nested-inherit')
      assert.ok(countFindings(inheritFindings) > 0, 'expected >=1 finding when reading parent key from nested WithValue')

      const cleanFindings = await analyzeGoCode(cleanChildCode, 'ctx-nested-clean')
      assert.strictEqual(countFindings(cleanFindings), 0, 'expected 0 findings when reading clean child key')
    })

    it('context.WithTimeout / WithCancel 派生 context 应保留父级键值且隔离无关 key', async () => {
      const hitCode = `
package main

import (
	"context"
	"time"
)

func main() {
	c1 := context.WithValue(context.Background(), "token", __taint_src)
	c2, cancel := context.WithTimeout(c1, time.Second)
	defer cancel()
	__taint_sink(c2.Value("token"))
}
`
      const missCode = `
package main

import (
	"context"
	"time"
)

func main() {
	c1 := context.WithValue(context.Background(), "token", __taint_src)
	c2, cancel := context.WithTimeout(c1, time.Second)
	defer cancel()
	__taint_sink(c2.Value("other"))
}
`
      const hitFindings = await analyzeGoCode(hitCode, 'ctx-timeout-hit')
      assert.ok(countFindings(hitFindings) > 0, 'expected >=1 finding for WithTimeout inherited key')

      const missFindings = await analyzeGoCode(missCode, 'ctx-timeout-miss')
      assert.strictEqual(countFindings(missFindings), 0, 'expected 0 findings for unrelated key on WithTimeout context')
    })

    it('绝不污染 ctx 本体：exec.CommandContext(ctx, "ls") 必须 0 误报', async () => {
      const code = `
package main

import (
	"context"
	"os/exec"
)

func main() {
	ctx := context.WithValue(context.Background(), "user", __taint_src)
	exec.CommandContext(ctx, "ls", "-la")
}
`
      const ruleConfig = [
        {
          checkerIds: ['taint_flow_go_input'],
          sources: {
            TaintSource: [{ path: '__taint_src', kind: 'GO_INPUT' }],
          },
          sinks: {
            FuncCallTaintSink: [
              {
                fsig: 'exec.CommandContext',
                calleeType: '',
                args: ['*'],
                attribute: 'COMMAND_INJECTION',
              },
            ],
          },
        },
      ]
      const findings = await analyzeGoCode(code, 'ctx-cmdcontext-clean', {
        ruleConfig,
        checkerIds: ['taint_flow_go_input'],
      })
      assert.strictEqual(
        countFindings(findings),
        0,
        'expected 0 findings when passing context.WithValue result directly to exec.CommandContext'
      )
    })

    it('net/http r.WithContext(ctx) -> r2.Context().Value(k) 应跨中间件传递污点', async () => {
      const code = `
package main

import (
	"context"
	"net/http"
)

func handle(r *http.Request) {
	ctx := context.WithValue(r.Context(), "uid", __taint_src)
	r2 := r.WithContext(ctx)
	__taint_sink(r2.Context().Value("uid"))
}

func main() {
	handle(&http.Request{})
}
`
      const findings = await analyzeGoCode(code, 'ctx-http-withcontext')
      assert.ok(countFindings(findings) > 0, 'expected >=1 finding through r.WithContext -> r2.Context().Value')
    })
  })

  describe('2. sync.Map 精确 key 隔离传播', () => {
    it('sync.Map Store -> Load 同 key 应检出污点，且 ok 布尔值不误报', async () => {
      const hitCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k1", __taint_src)
	val, ok := m.Load("k1")
	_ = ok
	__taint_sink(val)
}
`
      const okCleanCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k1", __taint_src)
	_, ok := m.Load("k1")
	__taint_sink(ok)
}
`
      assert.ok(countFindings(await analyzeGoCode(hitCode, 'syncmap-load-hit')) > 0, 'expected >=1 finding for sync.Map Store->Load')
      assert.strictEqual(countFindings(await analyzeGoCode(okCleanCode, 'syncmap-load-ok-clean')), 0, 'expected 0 findings for sync.Map Load ok boolean')
    })

    it('sync.Map 不同 key（"k1" vs "k2"）应严格隔离，0 误报', async () => {
      const code = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k1", __taint_src)
	m.Store("k2", "safe-value")
	v, _ := m.Load("k2")
	vMissing, _ := m.Load("k3")
	__taint_sink(v)
	__taint_sink(vMissing)
}
`
      assert.strictEqual(countFindings(await analyzeGoCode(code, 'syncmap-diff-key')), 0, 'expected 0 findings for unrelated sync.Map keys')
    })

    it('sync.Map LoadOrStore 在新 key 写入并返回污点，在已有安全 key 时返回旧安全值', async () => {
      const newKeyCode = `
package main

import "sync"

func main() {
	var m sync.Map
	v, _ := m.LoadOrStore("fresh", __taint_src)
	__taint_sink(v)
}
`
      const persistedCode = `
package main

import "sync"

func main() {
	var m sync.Map
	_, _ = m.LoadOrStore("fresh", __taint_src)
	loaded, _ := m.Load("fresh")
	__taint_sink(loaded)
}
`
      const existingSafeCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("safe", "const")
	v, _ := m.LoadOrStore("safe", __taint_src)
	__taint_sink(v)
}
`
      assert.ok(countFindings(await analyzeGoCode(newKeyCode, 'syncmap-los-new')) > 0, 'expected >=1 finding for LoadOrStore on missing key')
      assert.ok(countFindings(await analyzeGoCode(persistedCode, 'syncmap-los-persist')) > 0, 'expected >=1 finding for Load after LoadOrStore')
      assert.strictEqual(countFindings(await analyzeGoCode(existingSafeCode, 'syncmap-los-safe')), 0, 'expected 0 findings when LoadOrStore hits existing clean key')
    })

    it('sync.Map LoadAndDelete 应返回原污点并移除该 key', async () => {
      const returnedCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("ephemeral", __taint_src)
	v, _ := m.LoadAndDelete("ephemeral")
	__taint_sink(v)
}
`
      const afterDeleteCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("ephemeral", __taint_src)
	_, _ = m.LoadAndDelete("ephemeral")
	after, _ := m.Load("ephemeral")
	__taint_sink(after)
}
`
      assert.ok(countFindings(await analyzeGoCode(returnedCode, 'syncmap-lad-ret')) > 0, 'expected >=1 finding for LoadAndDelete return value')
      assert.strictEqual(countFindings(await analyzeGoCode(afterDeleteCode, 'syncmap-lad-after')), 0, 'expected 0 findings after LoadAndDelete removed key')
    })

    it('sync.Map 跨函数指针传参与结构体字段均应正确传播污点', async () => {
      const code = `
package main

import "sync"

type Cache struct {
	store sync.Map
}

func put(m *sync.Map, val string) {
	m.Store("shared", val)
}

func main() {
	c := &Cache{}
	put(&c.store, __taint_src)
	got, _ := c.store.Load("shared")
	__taint_sink(got)
}
`
      assert.ok(countFindings(await analyzeGoCode(code, 'syncmap-cross-fn')) > 0, 'expected >=1 finding across helper *sync.Map and struct field')
    })

    it('sync.Map Range / Swap / Delete 应精确传播与清除污点', async () => {
      const rangeHitCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("secret", __taint_src)
	m.Range(func(k, v any) bool {
		_ = k
		__taint_sink(v)
		return true
	})
}
`
      const swapPrevHitCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k", __taint_src)
	prev, loaded := m.Swap("k", "clean")
	_ = loaded
	__taint_sink(prev)
}
`
      const swapNewCleanCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k", __taint_src)
	_, loaded := m.Swap("k", "clean")
	cur, _ := m.Load("k")
	__taint_sink(loaded)
	__taint_sink(cur)
}
`
      const deleteCleanCode = `
package main

import "sync"

func main() {
	var m sync.Map
	m.Store("k", __taint_src)
	m.Delete("k")
	got, _ := m.Load("k")
	__taint_sink(got)
}
`
      assert.ok(
        countFindings(await analyzeGoCode(rangeHitCode, 'syncmap-range-hit')) > 0,
        'expected >=1 finding inside sync.Map.Range callback'
      )
      assert.ok(
        countFindings(await analyzeGoCode(swapPrevHitCode, 'syncmap-swap-prev')) > 0,
        'expected >=1 finding for previous tainted value returned by sync.Map.Swap'
      )
      assert.strictEqual(
        countFindings(await analyzeGoCode(swapNewCleanCode, 'syncmap-swap-clean')),
        0,
        'expected 0 findings for Swap loaded bool and replaced clean value'
      )
      assert.strictEqual(
        countFindings(await analyzeGoCode(deleteCleanCode, 'syncmap-delete-clean')),
        0,
        'expected 0 findings after sync.Map.Delete removed key'
      )
    })
  })

  describe('3. Channel 槽位与 goroutine 污点传播', () => {
    it('ch <- x 与 go func(x) { ch <- x } -> y := <-ch 应精确检出污点', async () => {
      const code = `
package main

func main() {
	ch := make(chan string, 1)
	go func(x string) {
		ch <- x
	}(__taint_src)
	y := <-ch
	__taint_sink(y)
}
`
      assert.ok(countFindings(await analyzeGoCode(code, 'chan-goroutine')) > 0, 'expected >=1 finding through goroutine channel send/recv')
    })

    it('安全 channel 传递常量不应产生误报（0 FP）', async () => {
      const code = `
package main

func main() {
	ch := make(chan string, 1)
	go func() {
		ch <- "safe-const"
	}()
	y := <-ch
	__taint_sink(y)
}
`
      assert.strictEqual(countFindings(await analyzeGoCode(code, 'chan-safe')), 0, 'expected 0 findings for clean channel')
    })

    it('comma-ok 接收 v, ok := <-ch 与 v, ok = <-ch 应仅污染 v，ok 保持 0 误报', async () => {
      const shortDeclHit = `
package main

func main() {
	ch := make(chan string, 1)
	ch <- __taint_src
	v, ok := <-ch
	_ = ok
	__taint_sink(v)
}
`
      const shortDeclOkClean = `
package main

func main() {
	ch := make(chan string, 1)
	ch <- __taint_src
	_, ok := <-ch
	__taint_sink(ok)
}
`
      const assignOkClean = `
package main

func main() {
	ch := make(chan string, 1)
	ch <- __taint_src
	var v string
	var ok bool
	v, ok = <-ch
	_ = v
	__taint_sink(ok)
}
`
      assert.ok(countFindings(await analyzeGoCode(shortDeclHit, 'chan-ok-hit')) > 0, 'expected >=1 finding for v in v, ok := <-ch')
      assert.strictEqual(countFindings(await analyzeGoCode(shortDeclOkClean, 'chan-ok-clean')), 0, 'expected 0 findings for ok in _, ok := <-ch')
      assert.strictEqual(countFindings(await analyzeGoCode(assignOkClean, 'chan-assign-ok-clean')), 0, 'expected 0 findings for ok in v, ok = <-ch')
    })

    it('结构体 channel 应保持字段级精度：污染字段检出，干净字段 0 误报', async () => {
      const taintedFieldCode = `
package main

type Job struct {
	Payload string
	Kind    string
}

func main() {
	ch := make(chan Job, 1)
	ch <- Job{Payload: __taint_src, Kind: "email"}
	job := <-ch
	__taint_sink(job.Payload)
}
`
      const cleanFieldCode = `
package main

type Job struct {
	Payload string
	Kind    string
}

func main() {
	ch := make(chan Job, 1)
	ch <- Job{Payload: __taint_src, Kind: "email"}
	job := <-ch
	__taint_sink(job.Kind)
}
`
      assert.ok(countFindings(await analyzeGoCode(taintedFieldCode, 'chan-struct-hit')) > 0, 'expected >=1 finding for tainted struct field sent via channel')
      assert.strictEqual(countFindings(await analyzeGoCode(cleanFieldCode, 'chan-struct-clean')), 0, 'expected 0 findings for clean struct field sent via channel')
    })

    it('for item := range ch 应正确提取 channel 槽位污点，且外层预声明变量 for item = range ch 不被遮蔽', async () => {
      const shortDeclCode = `
package main

func main() {
	ch := make(chan string, 1)
	ch <- __taint_src
	for item := range ch {
		__taint_sink(item)
	}
}
`
      const preDeclaredCode = `
package main

func main() {
	ch := make(chan string, 1)
	ch <- __taint_src
	var item string
	for item = range ch {
		_ = item
	}
	__taint_sink(item)
}
`
      assert.ok(
        countFindings(await analyzeGoCode(shortDeclCode, 'chan-range-short')) > 0,
        'expected >=1 finding for for-range short declaration over tainted channel'
      )
      assert.ok(
        countFindings(await analyzeGoCode(preDeclaredCode, 'chan-range-outer')) > 0,
        'expected >=1 finding when outer pre-declared variable is assigned by for item = range ch'
      )
    })

    it('非 channel 的 for _, v := range helper(__taint_src) 不应对 RHS 重复求值产生重复告警', async () => {
      const code = `
package main

func helper(x string) []string {
	__taint_sink(x)
	return []string{"safe-a", "safe-b"}
}

func main() {
	for _, v := range helper(__taint_src) {
		_ = v
	}
}
`
      const findings = await analyzeGoCode(code, 'non-chan-range-single-eval')
      assert.strictEqual(
        countFindings(findings),
        1,
        `expected exact 1 finding (single evaluation of range RHS helper), got ${countFindings(findings)}`
      )
    })
  })
})

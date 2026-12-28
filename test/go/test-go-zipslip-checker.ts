import { describe, it, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const config = require('../../src/config')
const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const FullCallGraphFileEntryPoint = require('../../src/checker/common/full-callgraph-file-entrypoint')

interface FindingLike {
  type?: string
  sinkRule?: string
  sinkAttribute?: string[]
  ruleName?: string
  line?: number
  trace?: Array<{ tag?: string; affectedNodeName?: string; line?: number | number[] }>
}

const tempDirs: string[] = []

function makeTempGoFile(code: string, filename = 'main.go'): { dir: string; filePath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-go-zipslip-'))
  tempDirs.push(dir)
  const filePath = path.join(dir, filename)
  fs.writeFileSync(filePath, code, 'utf8')
  return { dir, filePath }
}

async function analyzeGoZipSlip(
  code: string,
  options?: { checkerIds?: string[]; checkerPackIds?: string[]; filename?: string }
): Promise<FindingLike[]> {
  const { dir, filePath } = makeTempGoFile(code, options?.filename ?? 'main.go')
  const prevRuleConfigFile = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevCheckerPackIds = config.checkerPackIds
  const prevLanguage = config.language
  const prevMaindirPrefix = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode
  const prevUastSDKPath = config.uastSDKPath

  try {
    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_go.json')
    config.checkerIds = options?.checkerIds ?? ['taint_flow_go_zipslip']
    config.checkerPackIds = options?.checkerPackIds ?? []
    config.uastSDKPath = path.resolve(__dirname, '../../deps')
    config.language = 'golang'
    config.maindirPrefix = dir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new GoAnalyzer({
      ...config,
      language: 'golang',
      checkerIds: config.checkerIds,
      checkerPackIds: config.checkerPackIds,
      examineIssues: true,
      mode: { intra: true },
      sanity: true,
    })

    const res = await analyzer.analyzeSingleFile(code, filePath)
    const taintFlows = (res?.taintflow ?? []) as FindingLike[]
    return taintFlows.filter((f) => f.type === 'taint_flow_go_zipslip')
  } finally {
    config.ruleConfigFile = prevRuleConfigFile
    config.checkerIds = prevCheckerIds
    config.checkerPackIds = prevCheckerPackIds
    config.language = prevLanguage
    config.maindirPrefix = prevMaindirPrefix
    config.entryPointMode = prevEntryPointMode
    config.uastSDKPath = prevUastSDKPath
  }
}

describe('go-zipslip-taint-checker 端到端测试 (real uast4go + GoAnalyzer)', function () {
  this.timeout(120000)

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('正例1: zip.OpenReader 遍历 f.Name 经 filepath.Join 流入 os.OpenFile 应检出 CWE-22 Zip-Slip', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func unzipOpenFile(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func main() {
	_ = unzipOpenFile("upload.zip", "/tmp/extract")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.ok(findings.length >= 1, `期望检出 >=1 条 os.OpenFile Zip-Slip，实际 ${findings.length}`)
    assert.ok(findings.some((f) => f.sinkRule === 'os.OpenFile'), `应命中 os.OpenFile，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
    assert.ok(findings.some((f) => f.sinkAttribute?.includes('CWE-22')))
  })

  it('正例2: 无 main 函数的库包中 *zip.Reader 参数遍历 f.Name 流入 os.Create 与 os.WriteFile 应检出', async () => {
    const code = `package archiveutil

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func ExtractReader(r *zip.Reader, dest string) error {
	for _, f := range r.File {
		p1 := filepath.Join(dest, f.Name)
		fh, err := os.Create(p1)
		if err == nil {
			fh.Close()
		}
		_ = os.WriteFile(p1, []byte("data"), 0644)
	}
	return nil
}
`
    const findings = await analyzeGoZipSlip(code, { filename: 'extract.go' })
    const sinkRules = findings.map((f) => f.sinkRule)
    assert.ok(sinkRules.includes('os.Create'), `应检出 os.Create，实际: ${JSON.stringify(sinkRules)}`)
    assert.ok(sinkRules.includes('os.WriteFile'), `应检出 os.WriteFile，实际: ${JSON.stringify(sinkRules)}`)
  })

  it('正例3: 字符串拼接与 path.Join 流入 os.MkdirAll 与 ioutil.WriteFile 应检出', async () => {
    const code = `package main

import (
	"archive/zip"
	"io/ioutil"
	"os"
	"path"
)

func extractConcat(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		dirPath := dest + "/" + f.Name
		_ = os.MkdirAll(dirPath, 0755)
		filePath := path.Join(dest, f.Name)
		_ = ioutil.WriteFile(filePath, []byte("x"), 0644)
	}
	return nil
}

func main() {
	_ = extractConcat("a.zip", "/tmp/out")
}
`
    const findings = await analyzeGoZipSlip(code)
    const sinkRules = findings.map((f) => f.sinkRule)
    assert.ok(sinkRules.includes('os.MkdirAll'), `应检出 os.MkdirAll，实际: ${JSON.stringify(sinkRules)}`)
    assert.ok(sinkRules.includes('io/ioutil.WriteFile'), `应检出 io/ioutil.WriteFile，实际: ${JSON.stringify(sinkRules)}`)
  })

  it('正例4: archive/tar tr.Next() hdr.Name 与 hdr.Linkname 流入 os.WriteFile 和 os.Symlink 应检出 Tar-Slip', async () => {
    const code = `package main

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
)

func untarAll(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dest, hdr.Name)
		if hdr.Typeflag == tar.TypeSymlink {
			_ = os.Symlink(hdr.Linkname, target)
		} else {
			_ = os.WriteFile(target, []byte("payload"), 0644)
		}
	}
	return nil
}

func main() {
	_ = untarAll(nil, "/tmp/tarout")
}
`
    const findings = await analyzeGoZipSlip(code)
    const sinkRules = findings.map((f) => f.sinkRule)
    assert.ok(sinkRules.includes('os.Symlink'), `应检出 os.Symlink Tar-Slip，实际: ${JSON.stringify(sinkRules)}`)
    assert.ok(sinkRules.includes('os.WriteFile'), `应检出 os.WriteFile Tar-Slip，实际: ${JSON.stringify(sinkRules)}`)
    assert.ok(findings.some((f) => f.sinkAttribute?.includes('Tar-Slip')))
  })

  it('正例5: 跨函数 helper 传播 (f.Name -> buildTarget -> writeExtracted) 应检出', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func buildTarget(base, entryName string) string {
	return filepath.Join(base, entryName)
}

func writeExtracted(fullPath string) error {
	return os.WriteFile(fullPath, []byte("ok"), 0644)
}

func extractViaHelper(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		dst := buildTarget(dest, f.Name)
		_ = writeExtracted(dst)
	}
	return nil
}

func main() {
	_ = extractViaHelper("pkg.zip", "/var/data")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.ok(findings.length >= 1, `期望跨函数 helper 传播检出 >=1 条，实际 ${findings.length}`)
    assert.ok(findings.some((f) => f.sinkRule === 'os.WriteFile'))
  })

  it('正例6: 仅记录日志而不早退的 strings.HasPrefix 检查不能抑制 Zip-Slip 告警', async () => {
    const code = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func unzipBrokenGuard(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
			fmt.Println("warning: suspicious path", target)
		}
		_ = os.WriteFile(target, []byte("still vulnerable"), 0644)
	}
	return nil
}

func main() {
	_ = unzipBrokenGuard("a.zip", "/tmp/out")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.ok(findings.length >= 1, '无早退的 HasPrefix 检查不能消除漏洞，必须检出')
  })

  it('负例1: 使用 strings.HasPrefix 前置早退校验路径边界应 0 误报', async () => {
    const code = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func unzipSafePrefix(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	cleanDest := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, cleanDest) {
			return fmt.Errorf("illegal file path: %s", target)
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE, f.Mode())
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func main() {
	_ = unzipSafePrefix("safe.zip", "/tmp/safe")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.strictEqual(findings.length, 0, `strings.HasPrefix 边界校验后应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例2: 使用 strings.HasPrefix 正向分支包裹写入操作应 0 误报', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func unzipSafePositiveBranch(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		cleanTarget := filepath.Clean(filepath.Join(dest, f.Name))
		if strings.HasPrefix(cleanTarget, prefix) {
			_ = os.WriteFile(cleanTarget, []byte("ok"), 0644)
		}
	}
	return nil
}

func main() {
	_ = unzipSafePositiveBranch("safe.zip", "/tmp/safe")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.strictEqual(findings.length, 0, `strings.HasPrefix 正向分支内应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例3: 使用 filepath.Rel + strings.HasPrefix(rel, "..") 边界校验应 0 误报', async () => {
    const code = `package main

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func untarSafeRel(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dest, hdr.Name)
		rel, err := filepath.Rel(dest, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("path traversal blocked: %s", hdr.Name)
		}
		fh, err := os.Create(target)
		if err == nil {
			fh.Close()
		}
	}
	return nil
}

func main() {
	_ = untarSafeRel(nil, "/tmp/safe")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.strictEqual(findings.length, 0, `filepath.Rel 边界校验后应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例4: 纯硬编码路径与普通结构体 .Name 字段不应误报为 Zip-Slip', async () => {
    const code = `package main

import (
	"os"
	"path/filepath"
)

type ReportItem struct {
	Name string
}

func writeNonArchive(items []ReportItem, dest string) error {
	for _, item := range items {
		target := filepath.Join(dest, item.Name)
		_ = os.WriteFile(target, []byte("report"), 0644)
	}
	_ = os.Create("/tmp/static-output.txt")
	return nil
}

func main() {
	_ = writeNonArchive([]ReportItem{{Name: "summary.txt"}}, "/tmp/reports")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.strictEqual(findings.length, 0, `非 archive 结构体 .Name 与硬编码路径应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('精确隔离: 同一函数中一个路径经 HasPrefix 校验、另一路径未校验时仅报未校验路径', async () => {
    const code = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func mixedExtraction(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		safePath := filepath.Join(dest, f.Name)
		unsafePath := filepath.Join("/var/tmp", f.Name)
		if !strings.HasPrefix(safePath, prefix) {
			return fmt.Errorf("bad safePath")
		}
		_ = os.Create(safePath)
		_ = os.WriteFile(unsafePath, []byte("boom"), 0644)
	}
	return nil
}

func main() {
	_ = mixedExtraction("a.zip", "/tmp/out")
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.strictEqual(findings.length, 1, `仅未校验的 unsafePath 应产生 1 条 finding，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
    assert.strictEqual(findings[0].sinkRule, 'os.WriteFile')
  })

  it('默认规则包集成: 通过 taint-flow-golang-default pack 应正常加载并检出 Zip-Slip', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func packExtract(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		_ = os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0644)
	}
	return nil
}

func main() {
	_ = packExtract("x.zip", "/tmp/out")
}
`
    const findings = await analyzeGoZipSlip(code, {
      checkerIds: [],
      checkerPackIds: ['taint-flow-golang-default'],
    })
    assert.ok(findings.length >= 1, `taint-flow-golang-default 应检出 Zip-Slip，实际 ${findings.length}`)
  })

  it('对抗回归 FN1: 早退条件含 && strictMode (!HasPrefix && strictMode) 不可视为有效守卫，必须检出', async () => {
    const code = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func unzipStrictModeBypass(src, dest string, strictMode bool) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, prefix) && strictMode {
			return fmt.Errorf("blocked in strict mode")
		}
		_ = os.WriteFile(target, []byte("bypass"), 0644)
	}
	return nil
}

func main() {
	_ = unzipStrictModeBypass("a.zip", "/tmp/out", false)
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.ok(findings.length >= 1, '早退条件包含 && strictMode 时不能抑制 Zip-Slip，必须检出')
    assert.ok(findings.some((f) => f.sinkRule === 'os.WriteFile'))
  })

  it('对抗回归 FN2: 正向分支含 || allowUnsafe (HasPrefix || allowUnsafe) 不可视为有效守卫，必须检出', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func unzipAllowUnsafeBypass(src, dest string, allowUnsafe bool) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if strings.HasPrefix(target, prefix) || allowUnsafe {
			_ = os.WriteFile(target, []byte("bypass"), 0644)
		}
	}
	return nil
}

func main() {
	_ = unzipAllowUnsafeBypass("a.zip", "/tmp/out", true)
}
`
    const findings = await analyzeGoZipSlip(code)
    assert.ok(findings.length >= 1, '正向分支包含 || allowUnsafe 时不能抑制 Zip-Slip，必须检出')
    assert.ok(findings.some((f) => f.sinkRule === 'os.WriteFile'))
  })

  it('对抗回归 FN3: 原始 f.Name 上的 strings.HasPrefix(f.Name, "assets/") 不可抑制 Zip-Slip，但 filepath.IsLocal(f.Name) 应 0 误报', async () => {
    const vulnerableCode = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func unzipRawNameHasPrefix(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		if !strings.HasPrefix(f.Name, "assets/") {
			continue
		}
		target := filepath.Join(dest, f.Name)
		_ = os.WriteFile(target, []byte("assets/../../etc/cron.d/pwn"), 0644)
	}
	return nil
}

func main() {
	_ = unzipRawNameHasPrefix("a.zip", "/tmp/out")
}
`
    const vulnFindings = await analyzeGoZipSlip(vulnerableCode)
    assert.ok(vulnFindings.length >= 1, 'strings.HasPrefix(f.Name, "assets/") 无法阻挡 assets/../../ 穿越，必须检出')

    const safeCode = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func unzipRawNameIsLocal(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		if !filepath.IsLocal(f.Name) {
			continue
		}
		target := filepath.Join(dest, f.Name)
		_ = os.WriteFile(target, []byte("safe"), 0644)
	}
	return nil
}

func main() {
	_ = unzipRawNameIsLocal("a.zip", "/tmp/out")
}
`
    const safeFindings = await analyzeGoZipSlip(safeCode)
    assert.strictEqual(safeFindings.length, 0, `filepath.IsLocal(f.Name) 应 0 误报，实际: ${JSON.stringify(safeFindings.map((f) => f.sinkRule))}`)
  })

  it('对抗回归 FN4: copyOut(safePath, unsafePath) 仅写 unsafePath 必须检出，仅写 safePath 应 0 误报', async () => {
    const vulnCode = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func copyOut(dstA, dstB string) error {
	_ = dstA
	return os.WriteFile(dstB, []byte("pwn"), 0644)
}

func extractTwoArgs(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		safePath := filepath.Join(dest, f.Name)
		unsafePath := filepath.Join("/var/tmp", f.Name)
		if !strings.HasPrefix(safePath, prefix) {
			return fmt.Errorf("bad path")
		}
		_ = copyOut(safePath, unsafePath)
	}
	return nil
}

func main() {
	_ = extractTwoArgs("a.zip", "/tmp/out")
}
`
    const vulnFindings = await analyzeGoZipSlip(vulnCode)
    assert.ok(vulnFindings.length >= 1, 'copyOut(safePath, unsafePath) 写入未校验的 dstB 必须检出')
    assert.ok(vulnFindings.some((f) => f.sinkRule === 'os.WriteFile'))

    const safeCode = `package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func copyOutSafe(dstA, dstB string) error {
	_ = dstB
	return os.WriteFile(dstA, []byte("ok"), 0644)
}

func extractTwoArgsSafe(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		safePath := filepath.Join(dest, f.Name)
		unsafePath := filepath.Join("/var/tmp", f.Name)
		if !strings.HasPrefix(safePath, prefix) {
			return fmt.Errorf("bad path")
		}
		_ = copyOutSafe(safePath, unsafePath)
	}
	return nil
}

func main() {
	_ = extractTwoArgsSafe("a.zip", "/tmp/out")
}
`
    const safeFindings = await analyzeGoZipSlip(safeCode)
    assert.strictEqual(safeFindings.length, 0, `copyOutSafe 仅写已校验的 dstA 应 0 误报，实际: ${JSON.stringify(safeFindings.map((f) => f.sinkRule))}`)
  })

  it('对抗回归: 文件名含 tar (target.go) 的 archive/zip 漏洞应标为 Zip-Slip 而非 Tar-Slip', async () => {
    const code = `package main

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func extractInTargetFile(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	for _, f := range r.File {
		outPath := filepath.Join(dest, f.Name)
		_ = os.WriteFile(outPath, []byte("zip"), 0644)
	}
	return nil
}

func main() {
	_ = extractInTargetFile("a.zip", "/tmp/out")
}
`
    const findings = await analyzeGoZipSlip(code, { filename: 'target.go' })
    assert.ok(findings.length >= 1, 'target.go 中的 archive/zip 漏洞必须检出')
    assert.ok(
      findings.every((f) => f.sinkAttribute?.includes('Zip-Slip') && !f.sinkAttribute?.includes('Tar-Slip')),
      `target.go 中 archive/zip 不应误标为 Tar-Slip，实际: ${JSON.stringify(findings.map((f) => f.sinkAttribute))}`
    )
  })

  it('性能护栏: 无 archive/zip 或 archive/tar 导入的普通 Go 项目不应触发 makeFullCallGraph', async () => {
    const code = `package main

import (
	"fmt"
	"os"
)

func helper(p string) {
	_ = os.WriteFile(p, []byte("hello"), 0644)
}

func main() {
	fmt.Println("plain go app")
	helper("/tmp/plain.txt")
}
`
    const origMakeFull = FullCallGraphFileEntryPoint.makeFullCallGraph
    const origMakeFullByType = FullCallGraphFileEntryPoint.makeFullCallGraphByType
    let cgCalls = 0
    FullCallGraphFileEntryPoint.makeFullCallGraph = (...args: any[]) => {
      cgCalls += 1
      return origMakeFull.apply(FullCallGraphFileEntryPoint, args)
    }
    FullCallGraphFileEntryPoint.makeFullCallGraphByType = (...args: any[]) => {
      cgCalls += 1
      return origMakeFullByType.apply(FullCallGraphFileEntryPoint, args)
    }
    try {
      const findings = await analyzeGoZipSlip(code)
      assert.strictEqual(findings.length, 0)
      assert.strictEqual(cgCalls, 0, `无 archive 导入项目不应触发 makeFullCallGraph，实际调用 ${cgCalls} 次`)
    } finally {
      FullCallGraphFileEntryPoint.makeFullCallGraph = origMakeFull
      FullCallGraphFileEntryPoint.makeFullCallGraphByType = origMakeFullByType
    }
  })
})

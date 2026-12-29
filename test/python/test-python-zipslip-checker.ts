import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface ZipSlipFindingLike {
  type?: string
  ruleId?: string
  sinkRule?: string
  cwe?: string
  desc?: string
  line?: number
  sourcefile?: string
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
}

interface SarifResultLike {
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: unknown[]
    }>
  }>
}

interface AnalyzerHarness {
  preProcess4SingleFile: (source: string, fileName: string) => void
  analyzeProject: (dir: string) => Promise<unknown>
  checkerManager: {
    getResultManager: () => {
      getFindings: () => Record<string, ZipSlipFindingLike[]>
    }
    registered_checkers: Record<string, unknown>
  }
}

function summarize(findings: ZipSlipFindingLike[]): string {
  return JSON.stringify(
    findings.map((f) => ({
      type: f.type,
      ruleId: f.ruleId,
      sinkRule: f.sinkRule,
      cwe: f.cwe,
      line: f.line,
      desc: f.desc,
    }))
  )
}

function scanSingleFile(
  source: string,
  options: { checkerIds?: string[]; checkerPackIds?: string[] } = {
    checkerIds: ['taint_flow_python_zipslip'],
  }
): ZipSlipFindingLike[] {
  const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-zipslip-'))
  const sourceFile = path.join(sourceDir, 'app.py')
  const previousMainDir = Config.maindir
  const previousMainDirPrefix = Config.maindirPrefix
  try {
    fs.writeFileSync(sourceFile, source, 'utf8')
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    const analyzer = new PythonAnalyzer({
      checkerIds: options.checkerIds ?? [],
      checkerPackIds: options.checkerPackIds ?? [],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
    }) as unknown as AnalyzerHarness
    analyzer.preProcess4SingleFile(source, sourceFile)
    const findingsMap = analyzer.checkerManager.getResultManager().getFindings()
    return findingsMap[TaintOutputStrategy.outputStrategyId] ?? []
  } finally {
    Config.maindir = previousMainDir
    Config.maindirPrefix = previousMainDirPrefix
    fs.rmSync(sourceDir, { recursive: true, force: true })
  }
}

async function scanProjectWithPack(
  source: string,
  packId: string
): Promise<{
  findings: ZipSlipFindingLike[]
  registeredIds: string[]
  sarifResults: SarifResultLike[]
}> {
  const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-zipslip-proj-'))
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-zipslip-report-'))
  const sourceFile = path.join(sourceDir, 'handler.py')
  const previousMainDir = Config.maindir
  const previousMainDirPrefix = Config.maindirPrefix
  const previousReportDir = Config.reportDir
  const previousLanguage = Config.language
  const previousAnalyzer = Config.analyzer
  try {
    fs.writeFileSync(sourceFile, source, 'utf8')
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    Config.reportDir = reportDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    const analyzer = new PythonAnalyzer({
      checkerIds: [],
      checkerPackIds: [packId],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
    }) as unknown as AnalyzerHarness
    await analyzer.analyzeProject(sourceDir)
    const findingsMap = analyzer.checkerManager.getResultManager().getFindings()
    const findings = findingsMap[TaintOutputStrategy.outputStrategyId] ?? []
    const sarif = new TaintOutputStrategy().getTaintFlowAsSarif(findings, []) as {
      runs?: Array<{ results?: SarifResultLike[] }>
    }
    const sarifResults = sarif?.runs?.flatMap((run) => run.results ?? []) ?? []
    return {
      findings,
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      sarifResults,
    }
  } finally {
    Config.maindir = previousMainDir
    Config.maindirPrefix = previousMainDirPrefix
    Config.reportDir = previousReportDir
    Config.language = previousLanguage
    Config.analyzer = previousAnalyzer
    fs.rmSync(sourceDir, { recursive: true, force: true })
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

describe('Python Zip-Slip / Tar-Slip checker (CWE-22)', () => {
  it('registers taint_flow_python_zipslip as a standalone pack without modifying default packs', () => {
    const checkerConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    const packConfig = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>

    const checkerEntry = checkerConfig.find((item) => item.checkerId === 'taint_flow_python_zipslip')
    assert.ok(checkerEntry, 'checker-config.json must register taint_flow_python_zipslip')
    assert.strictEqual(checkerEntry?.checkerPath, 'checker/taint/python/python-zipslip-checker.ts')

    const standalonePack = packConfig.find((item) => item.checkerPackId === 'taint-flow-python-zipslip')
    assert.ok(standalonePack, 'checker-pack-config.json must define taint-flow-python-zipslip')
    assert.ok(standalonePack?.checkerIds.includes('taint_flow_python_zipslip'))

    const defaultPack = packConfig.find((item) => item.checkerPackId === 'taint-flow-python-default')
    assert.ok(defaultPack, 'taint-flow-python-default must remain present')
    assert.strictEqual(
      defaultPack?.checkerIds.includes('taint_flow_python_zipslip'),
      false,
      'taint-flow-python-default must NOT include taint_flow_python_zipslip'
    )
  })

  it('does not falsely flag direct zipfile.ZipFile.extractall() or extract() (CPython sanitizes internally)', function () {
    this.timeout(30000)
    const source = [
      'import zipfile',
      'from fastapi import FastAPI, UploadFile',
      '',
      'app = FastAPI()',
      '',
      '@app.post("/upload")',
      'async def upload_zip(file: UploadFile):',
      '    archive_path = f"/tmp/{file.filename}"',
      '    dest = "/var/data/extracted"',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        zf.extractall(dest)',
      '        zf.extract("entry.txt", dest)',
      '    return {"ok": True}',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('detects unsafe tarfile.open(...).extractall(dest) without filter', function () {
    this.timeout(30000)
    const source = [
      'import tarfile',
      '',
      'def unpack(path, dest):',
      '    with tarfile.open(path) as tf:',
      '        tf.extractall(dest)',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkRule, 'python.zipslip.tarfile.extractall')
    assert.strictEqual(findings[0].cwe, 'CWE-22')
    assert.strictEqual(findings[0].line, 5)
  })

  it('still flags tarfile.extractall(dest, filter="fully_trusted")', function () {
    this.timeout(30000)
    const source = [
      'import tarfile',
      '',
      'def unpack(path, dest):',
      '    with tarfile.open(path) as tf:',
      '        tf.extractall(dest, filter="fully_trusted")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkRule, 'python.zipslip.tarfile.extractall')
  })

  it('detects unsafe shutil.unpack_archive(archive_path, dest) and skips explicit format="zip"', function () {
    this.timeout(30000)
    const source = [
      'import shutil',
      '',
      'def unpack_unknown(archive_path, dest):',
      '    shutil.unpack_archive(archive_path, dest)',
      '',
      'def unpack_zip(archive_path, dest):',
      '    shutil.unpack_archive(archive_path, dest, format="zip")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkRule, 'python.zipslip.shutil.unpack_archive')
    assert.strictEqual(findings[0].cwe, 'CWE-22')
    assert.strictEqual(findings[0].line, 4)
  })

  it('detects classic manual Zip-Slip extraction loop over zf.infolist()', function () {
    this.timeout(30000)
    const source = [
      'import os',
      'import zipfile',
      '',
      'def unpack(archive_path, dest):',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = os.path.join(dest, m.filename)',
      '            with open(target, "wb") as out:',
      '                out.write(zf.read(m))',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkRule, 'python.zipslip.zipfile.manual_extract')
    assert.strictEqual(findings[0].cwe, 'CWE-22')
    assert.strictEqual(findings[0].line, 8)
  })

  it('detects aliased imports and bare startswith prefix-bypass weakness', function () {
    this.timeout(30000)
    const source = [
      'import os',
      'import tarfile as tf_mod',
      '',
      'def unpack(archive_path, dest):',
      '    base = os.path.realpath(dest)',
      '    with tf_mod.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if target.startswith(base):',
      '                open(target, "wb").write(b"x")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkRule, 'python.zipslip.tarfile.manual_extract')
  })

  it('does not flag tarfile.extractall(dest, filter="data") or filter="tar"', function () {
    this.timeout(30000)
    const source = [
      'import tarfile',
      '',
      'def unpack_data(path, dest):',
      '    with tarfile.open(path) as tf:',
      '        tf.extractall(dest, filter="data")',
      '',
      'def unpack_tar(path, dest):',
      '    with tarfile.open(path) as tf:',
      '        tf.extractall(dest, filter="tar")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('does not flag manual loop guarded by Path(...).resolve().is_relative_to(...)', function () {
    this.timeout(30000)
    const source = [
      'from pathlib import Path',
      'import zipfile',
      '',
      'def unpack(archive_path, dest):',
      '    base = Path(dest).resolve()',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = (base / m.filename).resolve()',
      '            if not target.is_relative_to(base):',
      '                raise ValueError("path traversal")',
      '            target.write_bytes(zf.read(m))',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('enforces De Morgan logical soundness for AND/OR boundary guards', function () {
    this.timeout(30000)
    const source = [
      'from pathlib import Path',
      'import zipfile',
      '',
      'def unsafe_or_guard(archive_path, dest, allow_override):',
      '    base = Path(dest).resolve()',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = (base / m.filename).resolve()',
      '            if target.is_relative_to(base) or allow_override:',
      '                target.write_bytes(zf.read(m))',
      '',
      'def safe_and_guard(archive_path, dest, enabled):',
      '    base = Path(dest).resolve()',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = (base / m.filename).resolve()',
      '            if target.is_relative_to(base) and enabled:',
      '                target.write_bytes(zf.read(m))',
      '',
      'def safe_demorgan_exit(archive_path, dest, allow_write):',
      '    base = Path(dest).resolve()',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = (base / m.filename).resolve()',
      '            if not target.is_relative_to(base) or not allow_write:',
      '                raise ValueError("blocked")',
      '            target.write_bytes(zf.read(m))',
      '',
      'def unsafe_demorgan_exit(archive_path, dest, strict_mode):',
      '    base = Path(dest).resolve()',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = (base / m.filename).resolve()',
      '            if not target.is_relative_to(base) and strict_mode:',
      '                raise ValueError("blocked")',
      '            target.write_bytes(zf.read(m))',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 2, summarize(findings))
    assert.deepStrictEqual(
      findings.map((f) => f.line).sort((a, b) => (a ?? 0) - (b ?? 0)),
      [10, 36]
    )
  })

  it('requires commonpath guards to match the exact root and sink target variable', function () {
    this.timeout(30000)
    const source = [
      'import os',
      'import tarfile',
      '',
      'def safe_commonpath(archive_path, dest):',
      '    base = os.path.realpath(dest)',
      '    with tarfile.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if os.path.commonpath([base, target]) == base:',
      '                open(target, "wb").write(b"x")',
      '',
      'def wrong_target_var(archive_path, dest, other_path):',
      '    base = os.path.realpath(dest)',
      '    other = os.path.realpath(other_path)',
      '    with tarfile.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if os.path.commonpath([base, other]) == base:',
      '                open(target, "wb").write(b"x")',
      '',
      'def wrong_compared_root(archive_path, dest, other_root):',
      '    base = os.path.realpath(dest)',
      '    with tarfile.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if os.path.commonpath([base, target]) == other_root:',
      '                open(target, "wb").write(b"x")',
      '',
      'def non_exiting_neq(archive_path, dest):',
      '    base = os.path.realpath(dest)',
      '    with tarfile.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if os.path.commonpath([base, target]) != base:',
      '                open(target, "wb").write(b"x")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 3, summarize(findings))
    assert.deepStrictEqual(
      findings.map((f) => f.line).sort((a, b) => (a ?? 0) - (b ?? 0)),
      [19, 27, 35]
    )
  })

  it('does not flag manual loop guarded by os.path.realpath(target).startswith(base + os.sep)', function () {
    this.timeout(30000)
    const source = [
      'import os',
      'import tarfile',
      '',
      'def unpack(archive_path, dest):',
      '    base = os.path.realpath(dest)',
      '    with tarfile.open(archive_path) as tf:',
      '        for m in tf.getmembers():',
      '            target = os.path.realpath(os.path.join(base, m.name))',
      '            if target.startswith(base + os.sep):',
      '                open(target, "wb").write(b"x")',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('does not flag manual loop sanitized by os.path.basename(m.filename) or Path(m.filename).name', function () {
    this.timeout(30000)
    const source = [
      'import os',
      'from pathlib import Path',
      'import zipfile',
      '',
      'def unpack_os(archive_path, dest):',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            safe_name = os.path.basename(m.filename)',
      '            with open(os.path.join(dest, safe_name), "wb") as out:',
      '                out.write(zf.read(m))',
      '',
      'def unpack_pathlib(archive_path, dest):',
      '    with zipfile.ZipFile(archive_path) as zf:',
      '        for m in zf.infolist():',
      '            target = Path(dest) / Path(m.filename).name',
      '            target.write_bytes(zf.read(m))',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('does not flag unrelated .extractall() without zipfile or tarfile import', function () {
    this.timeout(30000)
    const source = [
      'class CustomExtractor:',
      '    def extractall(self, dest):',
      '        return dest',
      '',
      'def run(dest):',
      '    obj = CustomExtractor()',
      '    obj.extractall(dest)',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('invalidates archive bindings on reassignment and respects parameter shadowing', function () {
    this.timeout(30000)
    const source = [
      'import tarfile',
      '',
      'class CustomObj:',
      '    def extractall(self, dest):',
      '        return dest',
      '',
      'def reassigned(path, dest):',
      '    tf = tarfile.open(path)',
      '    tf = CustomObj()',
      '    tf.extractall(dest)',
      '',
      'def shadowed(tarfile, path, dest):',
      '    tarfile.open(path).extractall(dest)',
    ].join('\n')

    const findings = scanSingleFile(source)
    assert.strictEqual(findings.length, 0, summarize(findings))
  })

  it('loads cleanly via standalone checkerPackIds ["taint-flow-python-zipslip"] and verifies serialized SARIF', async function () {
    this.timeout(30000)
    const source = [
      'import os',
      'from zipfile import ZipFile',
      'from flask import Flask, request',
      '',
      'app = Flask(__name__)',
      '',
      '@app.route("/extract", methods=["POST"])',
      'def extract_upload():',
      '    upload = request.files["archive"]',
      '    path = "/tmp/uploaded.zip"',
      '    upload.save(path)',
      '    with ZipFile(path) as zf:',
      '        for m in zf.infolist():',
      '            target = os.path.join("/var/www/uploads", m.filename)',
      '            with open(target, "wb") as out:',
      '                out.write(zf.read(m))',
      '    return "ok"',
    ].join('\n')

    const { findings, registeredIds, sarifResults } = await scanProjectWithPack(
      source,
      'taint-flow-python-zipslip'
    )
    assert.ok(registeredIds.includes('taint_flow_python_zipslip'))
    assert.strictEqual(findings.length, 1, summarize(findings))
    assert.strictEqual(findings[0].sinkInfo?.sinkRule, 'python.zipslip.zipfile.manual_extract')
    assert.deepStrictEqual(findings[0].sinkInfo?.sinkAttribute, ['CWE-22'])

    assert.strictEqual(sarifResults.length, 1)
    const result = sarifResults[0]
    assert.strictEqual(result.sinkInfo?.sinkRule, 'python.zipslip.zipfile.manual_extract')
    assert.deepStrictEqual(result.sinkInfo?.sinkAttribute, ['CWE-22'])
    assert.strictEqual(
      result.locations?.[0]?.physicalLocation?.artifactLocation?.uri?.endsWith('handler.py'),
      true
    )
    assert.strictEqual(result.locations?.[0]?.physicalLocation?.region?.startLine, 15)
    assert.ok((result.codeFlows?.[0]?.threadFlows?.[0]?.locations?.length ?? 0) >= 2)
  })
})

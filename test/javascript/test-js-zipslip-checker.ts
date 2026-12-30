import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')

const ZIPSLIP_RULE_CONFIG = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_zipslip.json')

interface ScanOutcome {
  entryPoints: any[]
  findings: any[]
}

async function runZipSlipScan(
  files: Record<string, string>,
  options: { entryPointMode?: string } = {}
): Promise<ScanOutcome> {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-zipslip-test-'))
  const prevMaindir = Config.maindir
  const prevMaindirPrefix = Config.maindirPrefix
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevEntryPointMode = Config.entryPointMode
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds

  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(projectDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }

    const normalizedDir = projectDir.replace(/\\/g, '/')
    Config.maindir = `${normalizedDir}/`
    Config.maindirPrefix = normalizedDir
    Config.language = 'javascript'
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = options.entryPointMode || 'BOTH'
    Config.ruleConfigFile = ZIPSLIP_RULE_CONFIG
    Config.checkerIds = ['taint_flow_js_zipslip']
    BasicRuleHandler.initRules()

    const analyzer = new JsAnalyzer({
      language: 'javascript',
      analyzer: 'JavaScriptAnalyzer',
      checkerIds: ['taint_flow_js_zipslip'],
      checkerPackIds: [],
      ruleConfigFile: ZIPSLIP_RULE_CONFIG,
      entryPointMode: Config.entryPointMode,
    })

    await analyzer.analyzeProject(projectDir)

    const { resultManager } = analyzer.getCheckerManager()
    const findings = resultManager.getFindings().taintflow || []
    return {
      entryPoints: analyzer.entryPoints || [],
      findings,
    }
  } finally {
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.entryPointMode = prevEntryPointMode
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    fs.rmSync(projectDir, { recursive: true, force: true })
  }
}

function hasAttribute(findings: any[], attr: string): boolean {
  return findings.some((f) => {
    const ruleName: string = f?.ruleName || ''
    const sinkAttrs: string[] = f?.sinkAttribute || f?.sinkInfo?.sinkAttribute || []
    return ruleName.includes(attr) || sinkAttrs.includes(attr)
  })
}

describe('JS/TS Archive Zip-Slip / Tar-Slip Checker (CWE-22) end-to-end tests', function () {
  this.timeout(30000)

  let savedPreprocessReady: boolean

  beforeEach(() => {
    savedPreprocessReady = BasicRuleHandler.getPreprocessReady()
  })

  afterEach(() => {
    BasicRuleHandler.setPreprocessReady(savedPreprocessReady)
  })

  it('detects vulnerable adm-zip extraction via path.join + fs.writeFileSync', async () => {
    const { findings } = await runZipSlipScan({
      'src/extract-adm.js': `
        const AdmZip = require('adm-zip');
        const fs = require('fs');
        const path = require('path');

        function extractArchive(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          const entries = zip.getEntries();
          for (const entry of entries) {
            const targetPath = path.join(destDir, entry.entryName);
            fs.writeFileSync(targetPath, entry.getData());
          }
        }
      `,
    })

    assert.ok(findings.length >= 1, `expected >= 1 ArchiveZipSlipWrite finding, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'ArchiveZipSlipWrite'))
  })

  it('detects vulnerable tar-stream symlink escape (ArchiveSymlinkEscape)', async () => {
    const { findings } = await runZipSlipScan({
      'src/extract-tar.js': `
        const tar = require('tar-stream');
        const fs = require('fs');
        const path = require('path');

        function extractTarEntry(header, destDir) {
          const target = path.join(destDir, header.name);
          if (header.type === 'symlink') {
            fs.symlinkSync(header.linkname, target);
          }
        }
      `,
    })

    assert.ok(findings.length >= 1, `expected >= 1 ArchiveSymlinkEscape finding, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'ArchiveSymlinkEscape'))
  })

  it('detects tar.extract({ preservePaths: true }) and ignores safe tar.extract defaults', async () => {
    const { findings } = await runZipSlipScan({
      'src/tar-extract.ts': `
        import * as tar from 'tar';

        export async function unsafeTar(archivePath: string, dest: string) {
          return tar.extract({ file: archivePath, cwd: dest, preservePaths: true });
        }

        export async function safeTar(archivePath: string, dest: string) {
          return tar.extract({ file: archivePath, cwd: dest });
        }
      `,
    })

    assert.strictEqual(findings.length, 1, `expected exactly 1 finding (unsafeTar only), got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'ArchiveUnsafeExtract'))
  })

  it('flags weak startsWith(dest) guard missing trailing path separator as ArchiveWeakPrefixGuard', async () => {
    const { findings } = await runZipSlipScan({
      'src/weak-guard.js': `
        const AdmZip = require('adm-zip');
        const fs = require('fs');
        const path = require('path');

        function extractWeak(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          const resolvedRoot = path.resolve(destDir);
          for (const entry of zip.getEntries()) {
            const targetPath = path.resolve(destDir, entry.entryName);
            if (!targetPath.startsWith(resolvedRoot)) {
              throw new Error('blocked');
            }
            fs.writeFileSync(targetPath, entry.getData());
          }
        }
      `,
    })

    assert.ok(findings.length >= 1, `expected weak prefix guard finding, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'ArchiveWeakPrefixGuard'))
  })

  it('suppresses findings with strong separator-anchored startsWith(root + path.sep) guard', async () => {
    const { findings } = await runZipSlipScan({
      'src/strong-guard.js': `
        const AdmZip = require('adm-zip');
        const fs = require('fs');
        const path = require('path');

        function extractSafe(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          const resolvedRoot = path.resolve(destDir);
          for (const entry of zip.getEntries()) {
            const targetPath = path.resolve(destDir, entry.entryName);
            if (!targetPath.startsWith(resolvedRoot + path.sep)) {
              throw new Error('blocked');
            }
            fs.writeFileSync(targetPath, entry.getData());
          }
        }
      `,
    })

    assert.strictEqual(findings.length, 0, `expected 0 findings with strong separator guard, got ${findings.length}`)
  })

  it('suppresses findings when guarded by path.relative() or sanitized with path.basename()', async () => {
    const { findings } = await runZipSlipScan({
      'src/safe-relative.js': `
        const AdmZip = require('adm-zip');
        const fs = require('fs');
        const path = require('path');

        function extractByRelative(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          for (const entry of zip.getEntries()) {
            const targetPath = path.resolve(destDir, entry.entryName);
            const rel = path.relative(destDir, targetPath);
            if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
              fs.writeFileSync(targetPath, entry.getData());
            }
          }
        }

        function extractByBasename(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          for (const entry of zip.getEntries()) {
            const safeName = path.basename(entry.entryName);
            fs.writeFileSync(path.join(destDir, safeName), entry.getData());
          }
        }
      `,
    })

    assert.strictEqual(findings.length, 0, `expected 0 findings for relative/basename safe extraction, got ${findings.length}`)
  })

  it('detects yauzl/unzipper entry write streams and ignores non-archive fs.writeFileSync', async () => {
    const vulnRes = await runZipSlipScan({
      'src/unzip-stream.js': `
        const unzipper = require('unzipper');
        const fs = require('fs');
        const path = require('path');

        function handleEntry(entry, destDir) {
          const outPath = path.join(destDir, entry.path);
          fs.createWriteStream(outPath);
        }
      `,
    })
    assert.ok(vulnRes.findings.length >= 1, `expected unzipper createWriteStream finding, got ${vulnRes.findings.length}`)
    assert.ok(hasAttribute(vulnRes.findings, 'ArchiveZipSlipWrite'))

    const nonArchiveRes = await runZipSlipScan({
      'src/plain-fs.js': `
        const fs = require('fs');
        const path = require('path');

        function writeConfig(entry, destDir) {
          const outPath = path.join(destDir, entry.path);
          fs.writeFileSync(outPath, 'ok');
        }
      `,
    })
    assert.strictEqual(nonArchiveRes.findings.length, 0, `expected 0 findings without archive import provenance`)
  })

  it('detects path.resolve() traversal and AdmZip.extractEntryTo() with tainted entry', async () => {
    const { findings } = await runZipSlipScan({
      'src/resolve-and-extract.js': `
        const AdmZip = require('adm-zip');
        const fs = require('fs');
        const path = require('path');

        function unsafeResolve(zipPath, destDir) {
          const zip = new AdmZip(zipPath);
          for (const entry of zip.getEntries()) {
            const target = path.resolve(destDir, entry.entryName);
            fs.appendFileSync(target, 'data');
          }
        }

        function unsafeExtractEntry(zipPath, entryName, destDir) {
          const zip = new AdmZip(zipPath);
          const entry = zip.getEntry(entryName);
          zip.extractEntryTo(entry.entryName, destDir);
        }
      `,
    })

    assert.ok(findings.length >= 2, `expected >= 2 findings for path.resolve & extractEntryTo, got ${findings.length}`)
  })

  it('honors ONLY_CUSTOM entryPointMode and skips auto-collection', async () => {
    const { entryPoints, findings } = await runZipSlipScan(
      {
        'src/skip.js': `
          const AdmZip = require('adm-zip');
          const fs = require('fs');
          const path = require('path');
          function extract(zipPath, dest) {
            const zip = new AdmZip(zipPath);
            for (const entry of zip.getEntries()) {
              fs.writeFileSync(path.join(dest, entry.entryName), entry.getData());
            }
          }
        `,
      },
      { entryPointMode: 'ONLY_CUSTOM' }
    )

    assert.strictEqual(entryPoints.length, 0)
    assert.strictEqual(findings.length, 0)
  })
})

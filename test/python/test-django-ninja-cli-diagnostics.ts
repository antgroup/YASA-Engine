import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import type { DjangoNinjaMetadataReport } from '../../src/engine/analyzer/python/django-ninja/django-ninja-metadata-report'

const repo = path.resolve(__dirname, '../..')
const fixtures = path.join(__dirname, 'django-ninja-metadata-cases')

/**
 * Execute only the entrypoint diagnostic over bundled, benign Python fixtures.
 * @param input A file or directory from the bundled fixture set.
 * @returns Parsed diagnostic sidecar.
 */
function runDiagnostic(input: string): DjangoNinjaMetadataReport {
  assert.strictEqual(process.env.DJANGO_NINJA_OFFLINE_TEST, '1', 'Run only in a network-isolated test environment')
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-ninja-cli-'))
  const sdk = process.env.DJANGO_NINJA_UAST_SDK || path.join(repo, 'deps')
  const args = ['--require', require.resolve('tsx/cjs')]
  // Optional local Windows parser compatibility adapter, not required by upstream builds.
  const adapter = process.env.DJANGO_NINJA_TEST_PARSER_ADAPTER
  if (adapter) args.push('--require', adapter)
  args.push(
    path.join(repo, 'src/main.ts'),
    '--sourcePath',
    input,
    '--language',
    'python',
    '--checkerIds',
    'callgraph',
    '--uastSDKPath',
    sdk,
    '--dumpEntrypoint',
    '--report',
    reportDir
  )
  try {
    const result = spawnSync(process.execPath, args, {
      cwd: repo,
      encoding: 'utf8',
      timeout: 120000,
      maxBuffer: 8 * 1024 * 1024,
    })
    assert.ifError(result.error)
    assert.strictEqual(result.signal, null)
    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`.slice(-4000))
    const entrypointOutput = JSON.parse(fs.readFileSync(path.join(reportDir, 'entrypoints.json'), 'utf8'))
    assert.ok(Array.isArray(entrypointOutput.entryPoints), 'Existing entrypoint output must remain readable')
    const raw = fs.readFileSync(path.join(reportDir, 'django-ninja-metadata.json'), 'utf8')
    const report = JSON.parse(raw) as DjangoNinjaMetadataReport
    assert.strictEqual(report.schemaVersion, 1)
    assert.strictEqual(report.kind, 'django-ninja-route-declarations')
    assert.ok(Array.isArray(report.declarations))
    assert.ok(!raw.includes(repo), 'The sidecar must not copy absolute repository paths')
    return report
  } finally {
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

describe('Django Ninja CLI diagnostic integration (offline fixture only)', function () {
  this.timeout(130000)

  it('writes the diagnostic for the complete bundled sample', () => {
    const report = runDiagnostic(fixtures)
    assert.deepStrictEqual(report.declarations.map((r) => [r.handler, r.registration]).sort(), [
      ['attached', 'router-attached'],
      ['dynamic_operation', 'api-declared'],
      ['greeting', 'api-declared'],
      ['hello', 'api-declared'],
      ['keyword_operation', 'api-declared'],
      ['not_attached', 'router-unattached'],
      ['status', 'api-declared'],
      ['typed', 'api-declared'],
    ])
  })

  it('accepts a single Python file and preserves both signatures', () => {
    const report = runDiagnostic(path.join(fixtures, 'basic.py'))
    assert.deepStrictEqual(report.declarations.map((r) => [r.handler, r.isAsync]).sort(), [
      ['greeting', true],
      ['hello', false],
    ])
  })

  it('writes an empty sidecar for a plain Python file without Ninja declarations', () => {
    assert.deepStrictEqual(runDiagnostic(path.join(fixtures, 'plain.py')).declarations, [])
  })
})

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'mocha'

// Set the stream capabilities before importing format-util, which caches its palette.
if (require.main === module) {
  const [, , out, err] = process.argv
  for (const [stream, mode] of [
    [process.stdout, out],
    [process.stderr, err],
  ] as const) {
    Object.defineProperty(stream, 'isTTY', { value: mode !== 'pipe' })
    Object.defineProperty(stream, 'hasColors', { value: () => mode === 'color' })
  }
  const { yasaLog, yasaWarning, yasaError } = require('../src/util/format-util')
  yasaLog('running', 'build.start')
  yasaWarning('warning', ['build', 'warn'])
  yasaError('error')
} else {
  function render(out: string, err: string, overrides: NodeJS.ProcessEnv = {}) {
    const env: NodeJS.ProcessEnv = { ...process.env, TERM: 'xterm-256color', ...overrides }
    delete env.FORCE_COLOR
    if (!overrides.NO_COLOR) delete env.NO_COLOR
    const result = spawnSync(process.execPath, ['--require', require.resolve('tsx/cjs'), __filename, out, err], {
      encoding: 'utf8',
      timeout: 8000,
      env,
    })
    assert.equal(result.status, 0, result.stderr)
    return result
  }
  const plainOut = '[YASA][build][start] running\n'
  const plainErr = '[YASA][build][warn] warning\n[YASA] error\n'
  describe('per-stream terminal colors', function () {
    this.timeout(10000)
    it('keeps stderr clean when only stdout is a terminal', () => {
      const { stdout, stderr } = render('color', 'pipe')
      assert.ok(stdout.includes('\x1b[90m'))
      assert.equal(stderr, plainErr)
    })
    it('keeps terminal warnings and errors colored when stdout is piped', () => {
      const { stdout, stderr } = render('pipe', 'color')
      assert.equal(stdout, plainOut)
      assert.ok(stderr.includes('\x1b[33m[YASA][build][warn]\x1b[0m warning'))
      assert.ok(stderr.includes('\x1b[31m[YASA]\x1b[0m error'))
    })
    it('respects a terminal that reports no color support', () => {
      const { stdout, stderr } = render('mono', 'mono')
      assert.equal(stdout, plainOut)
      assert.equal(stderr, plainErr)
    })
    it('honors NO_COLOR for both streams', () => {
      const { stdout, stderr } = render('color', 'color', { NO_COLOR: '1' })
      assert.equal(stdout, plainOut)
      assert.equal(stderr, plainErr)
    })
    it('keeps both streams plain for TERM=dumb', () => {
      const { stdout, stderr } = render('color', 'color', { TERM: 'dumb' })
      assert.equal(stdout, plainOut)
      assert.equal(stderr, plainErr)
    })
  })
}

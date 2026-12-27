import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'mocha'
import { getCurrentWriterContext } from '../src/engine/analyzer/common/dataflow-writer-context'
import {
  executeViaEntryPointExecutor,
  getCurrentExecutorResultBuffer,
} from '../src/engine/analyzer/common/entrypoint/entrypoint-executor'

function run<T>(name: string, current: () => T | undefined, check: (local: T) => void): T {
  const previous = current()
  let local: T | undefined
  executeViaEntryPointExecutor(
    { analyzer: {}, entryPoint: { name }, metricStartTime: 0, findingsBefore: 0 },
    {
      language: 'java',
      classify: () => 'function',
      execute() {
        local = current()
        assert.ok(local)
        check(local)
      },
    },
  )
  assert.ok(local)
  assert.notEqual(local, previous)
  assert.equal(current(), previous)
  return local
}

function checkBuffer() {
  const current = getCurrentExecutorResultBuffer
  assert.equal(current(), undefined)
  let nested: ReturnType<typeof current>
  const outer = run('outer', current, buffer => {
    assert.deepEqual(buffer.getFindings(), {})
    buffer.append('shared', { id: 5 })
    buffer.append('other', { id: 2 })
    buffer.append('shared', { id: 1 })

    nested = run('inner', current, inner => {
      assert.deepEqual(inner.getFindings(), {}, 'inner buffer inherited outer findings')
      inner.append('shared', { id: 3 })
      inner.append('other', { id: 6 })
      assert.deepEqual(inner.getFindings(), { shared: [{ id: 3 }], other: [{ id: 6 }] })
      assert.deepEqual(buffer.getFindings(), { shared: [{ id: 5 }, { id: 1 }], other: [{ id: 2 }] })
      inner.clear()
      assert.deepEqual(inner.getFindings(), {})
    })

    buffer.append('shared', { id: 4 })
    assert.deepEqual(buffer.getFindings(), { shared: [{ id: 5 }, { id: 1 }, { id: 4 }], other: [{ id: 2 }] })
  })

  run('next', current, next => {
    assert.notEqual(next, outer)
    assert.notEqual(next, nested)
    assert.deepEqual(next.getFindings(), {})
    assert.deepEqual(outer.getFindings().shared, [{ id: 5 }, { id: 1 }, { id: 4 }])
  })
  assert.equal(current(), undefined)
}

function checkWriter() {
  const current = getCurrentWriterContext
  assert.equal(current(), undefined)
  let nested: ReturnType<typeof current>
  const outer = run('outer', current, writer => {
    assert.equal(writer.nodeIdCache.size, 0)
    writer.nodeIdCache.set('shared', 11)

    nested = run('inner', current, inner => {
      assert.equal(inner.nodeIdCache.get('shared'), undefined, 'inner writer inherited outer node ID')
      inner.nodeIdCache.set('shared', 22)
      assert.equal(inner.nodeIdCache.get('shared'), 22)
      assert.equal(writer.nodeIdCache.get('shared'), 11)
    })

    assert.equal(writer.nodeIdCache.get('shared'), 11)
  })

  run('next', current, next => {
    assert.notEqual(next, outer)
    assert.notEqual(next, nested)
    assert.equal(next.nodeIdCache.size, 0)
    assert.equal(outer.nodeIdCache.get('shared'), 11)
  })
  assert.equal(current(), undefined)
}

// The deadline tests observe Date.now calls during the executor's first use.
function isolated(scenario: string) {
  const result = spawnSync(process.execPath, ['-r', require.resolve('tsx/cjs'), __filename, scenario], {
    encoding: 'utf8', timeout: 20000,
  })
  if (result.error) throw result.error
  assert.equal(result.status, 0, result.stderr || result.stdout)
  assert.match(result.stdout, /^scenario passed$/m)
}

if (require.main === module) {
  if (process.argv[2] === 'buffer') checkBuffer()
  else if (process.argv[2] === 'writer') checkWriter()
  else throw new Error('Unknown scenario')
  console.log('scenario passed')
} else {
  describe('nested entrypoint executors', function () {
    this.timeout(25000)

    it('preserves outer finding buckets when the inner buffer is cleared', () => isolated('buffer'))
    it('keeps the same node key local to each writer context', () => isolated('writer'))
  })
}

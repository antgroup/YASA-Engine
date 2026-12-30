import { afterEach, beforeEach, describe, it } from 'mocha'
import * as assert from 'assert'
import { shortenSourceFile, sourceFileURI } from '../../src/util/finding-util'

const Config = require('../../src/config') as {
  maindirPrefix?: string
  taintTraceOutputStrategy?: string
}
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

interface SarifThreadLocation {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
    }
  }
}

interface SarifDocument {
  runs?: Array<{
    results?: Array<{
      codeFlows?: Array<{
        threadFlows?: Array<{
          locations?: SarifThreadLocation[]
        }>
      }>
    }>
  }>
}

describe('finding-util URI normalization', () => {
  let previousMaindirPrefix: string | undefined
  let previousStrategy: string | undefined

  beforeEach(() => {
    previousMaindirPrefix = Config.maindirPrefix
    previousStrategy = Config.taintTraceOutputStrategy
    Config.maindirPrefix = ''
    Config.taintTraceOutputStrategy = 'callstack-only'
  })

  afterEach(() => {
    Config.maindirPrefix = previousMaindirPrefix
    Config.taintTraceOutputStrategy = previousStrategy
  })

  describe('shortenSourceFile', () => {
    it('strips matching Windows backslash prefix', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(shortenSourceFile('D:\\repo\\src\\importer.py'), '\\importer.py')
    })

    it('strips mixed-slash Windows prefix without altering original separator style', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(shortenSourceFile('D:/repo/src/importer.py'), '/importer.py')

      Config.maindirPrefix = 'D:/repo/src'
      assert.strictEqual(shortenSourceFile('D:\\repo\\src\\importer.py'), '\\importer.py')
    })

    it('preserves POSIX prefix stripping behavior', () => {
      Config.maindirPrefix = '/repo/src'
      assert.strictEqual(shortenSourceFile('/repo/src/importer.py'), '/importer.py')

      Config.maindirPrefix = '/repo/src/'
      assert.strictEqual(shortenSourceFile('/repo/src/importer.py'), 'importer.py')
    })

    it('does not strip sibling Windows backslash directory prefix', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(shortenSourceFile('D:\\repo\\src2\\importer.py'), 'D:\\repo\\src2\\importer.py')
      assert.strictEqual(sourceFileURI('D:\\repo\\src2\\importer.py'), 'file:///D:/repo/src2/importer.py')
    })

    it('does not strip sibling Windows mixed-slash directory prefix', () => {
      Config.maindirPrefix = 'D:/repo/src'
      assert.strictEqual(shortenSourceFile('D:\\repo\\src2\\importer.py'), 'D:\\repo\\src2\\importer.py')
      assert.strictEqual(sourceFileURI('D:\\repo\\src2\\importer.py'), 'file:///D:/repo/src2/importer.py')
    })

    it('does not strip sibling POSIX directory prefix', () => {
      Config.maindirPrefix = '/repo/src'
      assert.strictEqual(shortenSourceFile('/repo/src2/importer.py'), '/repo/src2/importer.py')
      assert.strictEqual(sourceFileURI('/repo/src2/importer.py'), 'file:///repo/src2/importer.py')
    })

    it('returns empty or nullish input unchanged when maindirPrefix is set', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(shortenSourceFile(''), '')
      assert.strictEqual(shortenSourceFile(undefined as unknown as string), undefined)
      assert.strictEqual(shortenSourceFile(null as unknown as string), null)
    })
  })

  describe('sourceFileURI', () => {
    it('normalizes Windows absolute path with matching backslash prefix', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(sourceFileURI('D:\\repo\\src\\importer.py'), 'file:///importer.py')
      assert.strictEqual(sourceFileURI('D:\\repo\\src\\nested\\importer.py'), 'file:///nested/importer.py')
    })

    it('normalizes Windows absolute path with trailing backslash prefix', () => {
      Config.maindirPrefix = 'D:\\repo\\src\\'
      assert.strictEqual(sourceFileURI('D:\\repo\\src\\importer.py'), 'file:///importer.py')
    })

    it('normalizes Windows path with mixed slashes in prefix and file path', () => {
      Config.maindirPrefix = 'D:/repo/src'
      assert.strictEqual(sourceFileURI('D:\\repo\\src\\sub/importer.py'), 'file:///sub/importer.py')

      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(sourceFileURI('D:/repo/src/sub\\importer.py'), 'file:///sub/importer.py')
    })

    it('normalizes Windows relative path with backslashes', () => {
      assert.strictEqual(sourceFileURI('src\\importer.py'), 'file:///src/importer.py')
      assert.strictEqual(sourceFileURI('importer.py'), 'file:///importer.py')
    })

    it('normalizes Windows drive-letter path when prefix does not match', () => {
      Config.maindirPrefix = 'C:\\other\\repo'
      assert.strictEqual(sourceFileURI('D:\\foo\\bar.py'), 'file:///D:/foo/bar.py')

      Config.maindirPrefix = ''
      assert.strictEqual(sourceFileURI('D:\\foo\\bar.py'), 'file:///D:/foo/bar.py')
    })

    it('preserves POSIX absolute and relative URI behavior', () => {
      Config.maindirPrefix = '/repo/src'
      assert.strictEqual(sourceFileURI('/repo/src/importer.py'), 'file:///importer.py')

      Config.maindirPrefix = '/repo/src/'
      assert.strictEqual(sourceFileURI('/repo/src/importer.py'), 'file:///importer.py')

      Config.maindirPrefix = ''
      assert.strictEqual(sourceFileURI('/repo/src/importer.py'), 'file:///repo/src/importer.py')
      assert.strictEqual(sourceFileURI('src/importer.py'), 'file:///src/importer.py')
    })

    it('handles UNC paths and repeated leading slashes without backslashes', () => {
      assert.strictEqual(sourceFileURI('\\\\server\\share\\dir\\importer.py'), 'file://server/share/dir/importer.py')
      assert.strictEqual(sourceFileURI('\\\\server/share/dir/importer.py'), 'file://server/share/dir/importer.py')
      assert.strictEqual(sourceFileURI('//server/share/a.py'), 'file://server/share/a.py')
      assert.strictEqual(sourceFileURI('///a/b.py'), 'file:///a/b.py')
      assert.strictEqual(sourceFileURI('\\\\\\a\\b.py'), 'file:///a/b.py')

      Config.maindirPrefix = '\\\\server\\share'
      assert.strictEqual(sourceFileURI('\\\\server\\share\\dir\\importer.py'), 'file:///dir/importer.py')
    })

    it('returns empty string for empty, undefined, and null inputs', () => {
      assert.strictEqual(sourceFileURI(''), '')
      assert.strictEqual(sourceFileURI(undefined as unknown as string), '')
      assert.strictEqual(sourceFileURI(null as unknown as string), '')
    })

    it('handles exact prefix match consistently', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      assert.strictEqual(sourceFileURI('D:\\repo\\src'), 'file:///')
    })
  })

  describe('TaintOutputStrategy.getTaintFlowAsSarif integration', () => {
    it('emits codeFlow artifactLocation.uri values with forward slashes and file:/// prefix', () => {
      Config.maindirPrefix = 'D:\\repo\\src'
      const sourceFile = 'D:\\repo\\src\\importer.py'
      const sinkFile = 'D:\\repo\\src\\sub\\sink.py'
      const makeNode = (file: string, line: number, hash: string, code: string) => ({
        loc: {
          sourcefile: file,
          start: { line, column: 1 },
          end: { line, column: 20 },
        },
        _meta: { nodehash: hash },
        _prettyPrint: code,
      })

      const finding = {
        desc: 'Command injection',
        severity: 1,
        sourcefile: sinkFile,
        node: makeNode(sinkFile, 12, 'sink-hash', 'os.system(cmd)'),
        entrypoint: { filePath: '/importer.py', functionName: 'run', attribute: 'HTTP' },
        sinkInfo: { sinkRule: 'cmd_exec', sinkAttribute: 'os.system' },
        matchedSanitizerTags: [],
        callstack: [],
        trace: [
          {
            file: sourceFile,
            line: 5,
            tag: 'SOURCE: ',
            affectedNodeName: 'cmd',
            node: makeNode(sourceFile, 5, 'source-hash', 'cmd = request.args.get("cmd")'),
          },
          {
            file: sinkFile,
            line: 12,
            tag: 'SINK: ',
            affectedNodeName: 'os.system',
            node: makeNode(sinkFile, 12, 'sink-hash', 'os.system(cmd)'),
          },
        ],
      }

      const strategy = new TaintOutputStrategy()
      const sarif = strategy.getTaintFlowAsSarif([finding], []) as SarifDocument
      const threadLocations =
        sarif.runs?.[0]?.results?.[0]?.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []

      assert.strictEqual(threadLocations.length, 2)
      const uris = threadLocations.map((entry) => entry.location?.physicalLocation?.artifactLocation?.uri)
      assert.deepStrictEqual(uris, ['file:///importer.py', 'file:///sub/sink.py'])
      for (const uri of uris) {
        assert.ok(typeof uri === 'string' && uri.startsWith('file:///'))
        assert.strictEqual(uri.includes('\\'), false)
      }
    })
  })
})

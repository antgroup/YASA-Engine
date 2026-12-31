import * as assert from 'assert'
import { describe, it } from 'mocha'

const { introduceFlowConfig, convertToUAST } = require('../src/checker/common/ql-uast-convert/converter')

function makeAst(sourcefile: string, startLine: number, endLine: number): any {
  return {
    loc: {
      filename: sourcefile,
      start: { line: startLine, column: 1 },
      end: { line: endLine, column: 20 },
    },
    _meta: {},
  }
}

describe('QL flow source and sink locations', () => {
  it('applies source and sink locations with a Windows drive letter', () => {
    const filename = String.raw`C:\work\project\demo.ts`
    const ast = makeAst(filename, 10, 20)
    const source = `${filename}:12:3:12:18`
    const sink = `${filename}:16:3:16:18`

    introduceFlowConfig({ FlowConfig: { source: [source], sink: [sink] } }, ast, filename)

    assert.strictEqual(ast._meta.isSource, true)
    assert.strictEqual(ast._meta.sourcePos, source)
    assert.strictEqual(ast._meta.isSink, true)
    assert.strictEqual(ast._meta.sinkPos, sink)
  })

  it('preserves embedded colons in Unix file names', () => {
    const filename = '/work/a:b/demo.ts'
    const ast = makeAst(filename, 10, 20)
    const source = `${filename}:12:3:12:18`
    const sink = `${filename}:16:3:16:18`

    introduceFlowConfig({ FlowConfig: { source: [source], sink: [sink] } }, ast, filename)

    assert.strictEqual(ast._meta.isSource, true)
    assert.strictEqual(ast._meta.isSink, true)
  })

  it('keeps supporting ordinary relative file names', () => {
    const filename = 'src/demo.ts'
    const ast = makeAst(filename, 10, 20)
    const source = `${filename}:12:3:12:18`
    const sink = `${filename}:16:3:16:18`

    introduceFlowConfig({ FlowConfig: { source: [source], sink: [sink] } }, ast, filename)

    assert.strictEqual(ast._meta.isSource, true)
    assert.strictEqual(ast._meta.isSink, true)
  })

  it('ignores malformed locations instead of throwing', () => {
    const filename = 'src/demo.ts'
    const ast = makeAst(filename, 10, 20)

    assert.doesNotThrow(() => {
      introduceFlowConfig(
        { FlowConfig: { source: [`${filename}:12:3`], sink: [`${filename}:not:coordinates`] } },
        ast,
        filename
      )
    })
    assert.strictEqual(ast._meta.isSource, undefined)
    assert.strictEqual(ast._meta.isSink, undefined)
    assert.strictEqual(convertToUAST(ast, `${filename}:12:3`, 'source'), null)
  })
})

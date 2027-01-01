import * as assert from 'assert'
import { describe, it } from 'mocha'

const {
  getJavaMainEntryPointAndSource,
} = require('../../src/engine/analyzer/java/common/entrypoint-collector/java-default-entrypoint')

describe('getJavaMainEntryPointAndSource cycle guard', () => {
  it('terminates without RangeError on cyclic class/package member references and collects main()', () => {
    const mainFn = {
      vtype: 'fclos',
      sid: 'main',
      ast: {
        node: {
          type: 'FunctionDefinition',
          id: { type: 'Identifier', name: 'main' },
          parameters: [
            {
              type: 'VariableDeclaration',
              id: {
                type: 'Identifier',
                name: 'args',
                loc: { start: { line: 3, column: 26 }, end: { line: 3, column: 30 } },
              },
            },
          ],
          loc: { sourcefile: '/demo/App.java' },
        },
      },
    }

    const classA: any = { vtype: 'class', members: new Map() }
    const classB: any = { vtype: 'class', members: new Map() }
    // Introduce mutual cycle + self-reference + null member
    classA.members.set('b', classB)
    classA.members.set('self', classA)
    classA.members.set('empty', null)
    classA.members.set('main', mainFn)
    classB.members.set('a', classA)

    const pkg: any = { vtype: 'package', members: new Map([['ClassA', classA]]) }

    const { selfCollectMainEntryPoints } = getJavaMainEntryPointAndSource(pkg)
    assert.strictEqual(selfCollectMainEntryPoints.length, 1)
    assert.strictEqual(selfCollectMainEntryPoints[0], mainFn)
  })
})

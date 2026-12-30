import { strict as assert } from 'assert'
import { describe, it } from 'mocha'

const { annotateAST, deleteParent, getAncestor } = require('../../src/util/ast-util')
const Java = require('../../src/engine/parser/java/java-ast-builder')
const JavaScript = require('../../src/engine/parser/javascript/js-ast-builder')

describe('AST parent links in declaration metadata', () => {
  it('links TypeScript decorator calls and their arguments to the decorated method', () => {
    const ast = JavaScript.parseSingleFile('class Palette { @alias("favorite") choose() {} }', {
      sourcefile: 'old.ts',
    })
    annotateAST(ast, { sourcefile: 'palette.ts' })
    const method = ast.body[0].body[0]
    const decorator = method._meta.decorators[0]
    const argument = decorator.arguments[0]

    assert.equal(decorator.parent, method)
    assert.equal(decorator.callee.parent, decorator)
    assert.equal(argument.parent, decorator)
    assert.equal(argument.loc.sourcefile, 'palette.ts')
    assert.equal(
      getAncestor(argument, (node: { type: string }) => node.type === 'ClassDefinition'),
      ast.body[0]
    )
  })

  it('annotates Java annotation descendants and restores their parents after serialization', () => {
    const ast = Java.parseSingleFile('@Group("colors") class Palette {}', { sourcefile: 'Palette.java' })
    annotateAST(ast, { sourcefile: 'Palette.java' })
    const annotation = ast.body[0]._meta.annotations[0]
    assert.equal(annotation.parent, ast.body[0])
    assert.equal(annotation.body[0].parent, annotation)
    assert.equal(annotation.body[0].id.loc.sourcefile, 'Palette.java')

    deleteParent(ast)
    const restored = JSON.parse(JSON.stringify(ast))
    annotateAST(restored, { sourcefile: 'src/Palette.java' })
    const restoredAnnotation = restored.body[0]._meta.annotations[0]
    assert.equal(restoredAnnotation.parent, restored.body[0])
    assert.equal(restoredAnnotation.body[0].id.loc.sourcefile, 'src/Palette.java')
  })

  it('preserves external locations and ignores unrelated metadata', () => {
    const ast = JavaScript.parseSingleFile('@color class Palette {}', { sourcefile: 'external.ts' })
    const owner = ast.body[0]
    owner._meta.extra = { type: 'Identifier', name: 'auxiliary' }
    annotateAST(ast, { skipSourcefile: true, sourcefile: 'local.ts' })
    const decorator = owner._meta.decorators[0]
    assert.equal(decorator.loc.sourcefile, 'external.ts')
    assert.deepEqual(owner._meta.extra, { type: 'Identifier', name: 'auxiliary' })
    assert.equal(decorator.parent, owner)
  })
})

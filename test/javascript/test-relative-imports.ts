import * as assert from 'assert'
import * as path from 'path'
import { describe, it } from 'mocha'

const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')

describe('JavaScript and TypeScript relative imports', function () {
  this.timeout(15000)

  const entry = path.join(__dirname, 'fixtures', 'entry.ts')
  const target = path.join(__dirname, 'fixtures', 'relative-imports', 'index.ts')

  function checkDefinition(source: string) {
    const analyzer = new JsAnalyzer({ language: 'javascript', checkerIds: ['callgraph'], printers: [] })
    analyzer.preProcess4SingleFile(source, entry)
    const entryModule = analyzer.topScope.context.modules.members.get(entry)
    const definition = entryModule.members.get('twice')?.ast?.node?.loc
    assert.strictEqual(definition?.sourcefile, target)
    assert.strictEqual(definition.start.line, 1)
  }

  it('resolves an extensionless named import to its original definition', () => {
    checkDefinition("import { scale as twice } from './relative-imports/index'\nexport { twice }")
  })

  it('resolves an extensionless default import', () => {
    checkDefinition("import twice from './relative-imports/index'\nexport { twice }")
  })

  it('resolves an extensionless re-export', () => {
    checkDefinition("export { scale as twice } from './relative-imports/index'")
  })

  it('resolves an explicit file extension', () => {
    checkDefinition("export { scale as twice } from './relative-imports/index.ts'")
  })

  it('falls back to the directory index', () => {
    checkDefinition("export { scale as twice } from './relative-imports'")
  })
})

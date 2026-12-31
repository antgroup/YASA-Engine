import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { it } from 'mocha'
import { sys } from 'typescript'
import { TypeScriptAliasResolver } from '../../src/engine/analyzer/javascript/egg/tsconfig-alias-resolver'

it('reads inherited Egg aliases without expanding the TypeScript file list', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'egg-alias-'))
  const readDirectory = sys.readDirectory
  try {
    fs.writeFileSync(path.join(root, 'tsconfig.json'), JSON.stringify({
      extends: './base.json',
      include: ['app/**/*.ts', 'types/**/*.d.ts'],
    }))
    fs.writeFileSync(path.join(root, 'base.json'), JSON.stringify({
      compilerOptions: { baseUrl: '.', paths: { '@services/*': ['app/service/*'] } },
    }))
    sys.readDirectory = () => assert.fail('alias lookup should only read configuration files')
    const resolver = TypeScriptAliasResolver.load(root)
    const service = path.join(root, 'app/service/orders.ts')
    const modules = new Map([[service, {}]])
    assert.strictEqual(resolver?.resolveScannedModulePath('@services/orders', modules), service)
    assert.strictEqual(resolver?.resolveScannedModulePath('@services/missing', modules), undefined)
  } finally {
    sys.readDirectory = readDirectory
    fs.rmSync(root, { recursive: true, force: true })
  }
})

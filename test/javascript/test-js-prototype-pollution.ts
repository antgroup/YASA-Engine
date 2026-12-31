import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const RULES = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_prototype_pollution.json')

// Static strings are parsed by YASA. None of the fixture functions is executed.
async function scan(code: string, custom = false, egg = false) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-prototype-'))
  try {
    const file = egg ? 'app/controller/settings.ts' : 'index.ts'
    fs.mkdirSync(path.dirname(path.join(root,file)), {recursive:true})
    if (egg) fs.mkdirSync(path.join(root,'config'))
    fs.writeFileSync(path.join(root, file), code, 'utf8')
    let rules = RULES
    if (custom) {
      const config = JSON.parse(fs.readFileSync(RULES, 'utf8'))
      config[0].entrypoints = [{ filePath: 'index.ts', functionName: 'handler' }]
      rules = path.join(root, 'rules.json')
      fs.writeFileSync(rules, JSON.stringify(config), 'utf8')
    }
    Object.assign(Config, { single: false, dumpCG: false, dumpAllCG: false, dumpAST: false, dumpAllAST: false,
      checkerIds: [], checkerPackIds: [], language: undefined, analyzer: undefined, ruleConfigFile: '', reportDir: '',
      entryPointMode: custom ? 'ONLY_CUSTOM' : 'BOTH', uastSDKPath: undefined })
    const report = path.join(root, 'report')
    const result = await execute(null, [root, '--language', 'javascript', '--checkerPackIds', 'taint-flow-js-prototype-pollution',
      '--ruleConfigFile', rules, '--report', report, '--workerCount', '1', ...(egg ? ['--analyzer','EggAnalyzer'] : [])])
    if (egg) assert.strictEqual(Config.analyzer,'EggAnalyzer')
    const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
    const findings = result?.taintflow || []
    assert.strictEqual(summary.findingCount, findings.length)
    if (findings.length) {
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      assert.strictEqual(sarif.runs[0].results.length, findings.length)
      for (const finding of findings) {
        assert.strictEqual(finding.type, 'taint_flow_js_prototype_pollution')
        assert.strictEqual(finding.trace[0].tag, 'SOURCE: ')
        assert.strictEqual(finding.trace[finding.trace.length - 1].tag, 'SINK: ')
        assert.ok(finding.sinkAttribute.includes('CWE-1321'))
      }
      for (const result of sarif.runs[0].results) {
        const locations = result.codeFlows[0].threadFlows[0].locations
        assert.ok(locations.length >= 2)
        const snippets = locations.map((x: any) => x.location.physicalLocation.region.snippet.text)
        assert.match(snippets[0], /SOURCE:/)
        assert.match(snippets[snippets.length - 1], /SINK:/)
        for (const location of locations) assert.ok(location.location.physicalLocation.region.startLine >= 1)
      }
    }
    return findings.length
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
}
const handler = (body: string) => `export function handler(req) { const obj = {}; ${body} }`
const guard = `if (k === '__proto__' || k === 'constructor' || k === 'prototype') return;`
const recursive = (prefix = '', condition = '') => `export function deepMerge(target, source) {
  for (const k of Object.keys(source)) { ${prefix}
    ${condition ? `if (${condition}) {` : ''}
    if (typeof source[k] === 'object') deepMerge(target[k], source[k]);
    target[k] = source[k];
    ${condition ? '}' : ''}
  }
}`
const cases: [string, string, boolean][] = [
  ['nested request keys produce a SOURCE to SINK SARIF trace', handler(`obj[req.query.a][req.query.b] = req.query.v;`), true],
  ['exported dotted path utility', `export function setByPath(target, path, val) {
    const parts = path.split('.'); let cur = target;
    for (let i = 0; i < parts.length - 1; i++) { const p = parts[i]; cur = cur[p]; }
    const last = parts[parts.length - 1]; cur[last] = val;
  }`, true],
  ['tainted traversal with a fixed final property', `export function setFlag(target, path, val) {
    let cur=target; for (const k of path.split('.')) { cur=cur[k]; } cur['flag']=val;
  }`, true],
  ['guarded traversal with a fixed final property', `export function setFlag(target, path, val) {
    let cur=target; for (const k of path.split('.')) { ${guard} cur=cur[k]; } cur['flag']=val;
  }`, false],
  ['single-level object key copying is clean', `export function copy(target, source) { for (const k of Object.keys(source)) target[k]=source[k]; }`, false],
  ['recursive merge with Object.keys source', recursive(), true],
  ['recursive merge with for-in source', recursive().replace('const k of Object.keys(source)', 'const k in source'), true],
  ['lodash merge', handler(`_.merge({}, req.body);`), true],
  ['lodash path setter', handler(`_.set(obj, req.body.path, req.body.val);`), true],
  ['lodash alias import', `import lodash from 'lodash'; ${handler(`lodash.merge({}, req.body);`)}`, true],
  ['named lodash import', `import { merge as combine } from 'lodash'; ${handler(`combine({}, req.body);`)}`, true],
  ['defaultsDeep source object', handler(`_.defaultsDeep({}, req.body);`), true],
  ['mergeWith source object', handler(`_.mergeWith({}, req.body, customizer);`), true],
  ['deepmerge import', `import deepmerge from 'deepmerge'; ${handler(`deepmerge({}, req.body);`)}`, true],
  ['extend deep mode', `import extend from 'extend'; ${handler(`extend(true, {}, req.body);`)}`, true],
  ['JSON.parse source', `const parsed = JSON.parse(externalText); const obj = {}; obj[parsed.a][parsed.b] = parsed.v;`, true],
  ['Express registration callback', `const app = require('express')(); app.post('/save', (request, response) => {
    const obj = {}; obj[request.body.a][request.body.b] = request.body.v;
  });`, true],
  ['Egg request properties', `module.exports = class Settings { async save() {
    const obj = {}; obj[this.ctx.query.a][this.ctx.query.b] = this.ctx.request.body.value;
  } };`, true],
  ['single-level cache write is clean', handler(`obj[req.query.id] = 'ok';`), false],
  ['one trusted nested key is clean', handler(`obj[req.query.id]['fixed'] = req.body;`), false],
  ['tainted RHS alone is clean', handler(`obj['fixed']['value'] = req.body;`), false],
  ['complete key rejection dominates recursive writes', recursive(guard.replace('return;', 'continue;')), false],
  ['complete key rejection dominates nested writes', handler(`const k = req.query.k; ${guard} obj[k][k] = req.body;`), false],
  ['null-prototype dictionary root is clean', `export function handler(req) { const obj = Object.create(null); obj[req.query.a][req.query.b] = req.body; }`, false],
  ['null-prototype alias is clean', `export function handler(req) { const dictionary = Object.create(null); const obj = dictionary; obj[req.query.a][req.query.b] = req.body; }`, false],
  ['Map target is clean', `export function handler(req) { const obj = new Map(); obj[req.query.a][req.query.b] = req.body; }`, false],
  ['Set target is clean', `export function handler(req) { const obj = new Set(); obj[req.query.a][req.query.b] = req.body; }`, false],
  ['Object.hasOwn guards traversal and write', recursive('', 'Object.hasOwn(target, k)'), false],
  ['hasOwnProperty.call guards traversal and write', recursive('', 'Object.prototype.hasOwnProperty.call(target, k)'), false],
  ['constant safe-key allowlist guards traversal and write', `const SAFE_KEYS = ['name', 'title']; ${recursive('', 'SAFE_KEYS.includes(k)')}`, false],
  ['denylist includes early return is clean', `const BLOCKED = ['__proto__','constructor','prototype']; ${recursive('if (BLOCKED.includes(k)) continue;')}`, false],
  ['guard after the sink cannot suppress it', handler(`const k = req.query.k; obj[k][k] = req.body; ${guard}`), true],
  ['guard for another key cannot suppress it', handler(`const k = req.query.k; const other = req.query.other; ${guard.replaceAll('k ===', 'other ===')} obj[k][k] = req.body;`), true],
  ['incomplete denylist cannot suppress it', handler(`const k = req.query.k; if (k === '__proto__') return; obj[k][k] = req.body;`), true],
  ['shallow extend is clean', `import extend from 'extend'; ${handler(`extend(false, {}, req.body);`)}`, false],
  ['safe lodash path with tainted value is clean', handler(`_.set(obj, 'name', req.body);`), false],
  ['null-prototype library target is clean', handler(`const dictionary=Object.create(null); _.merge(dictionary, req.body);`), false],
  ['clean library source argument is clean', handler(`_.merge({}, { name: 'fixed' });`), false],
]

describe('JavaScript/TypeScript prototype pollution integration', function () {
  this.timeout(120000)
  for (const [name, code, positive] of cases) it(name, async function () {
    const findings = await scan(code)
    if (positive) assert.ok(findings >= 1, `Expected prototype-pollution finding for ${name}`)
    else assert.strictEqual(findings, 0, `Unexpected finding for ${name}`)
  })
  it('uses the actual Egg analyzer for controller request sources', async function () {
    assert.ok(await scan(`module.exports = class Settings extends require('egg').Controller { async save() {
      const obj={}; obj[this.ctx.query.a][this.ctx.query.b]=this.ctx.request.body.value;
    } };`, false, true) >= 1)
  })
  it('uses JSON.parse return sources in the Egg analyzer', async function () {
    assert.ok(await scan(`module.exports = class Settings extends require('egg').Controller { async save() {
      const value=JSON.parse(this.ctx.request.body.text); const obj={}; obj[value.a][value.b]=value.v;
    } };`, false, true) >= 1)
  })
  it('reuses scoped custom entrypoints and request sources', async function () {
    assert.ok(await scan(`function handler(req) { const obj={}; obj[req.params.a][req.params.b]=req.body; }`, true) >= 1)
  })
})

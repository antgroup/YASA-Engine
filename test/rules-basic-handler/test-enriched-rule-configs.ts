import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const Sanitizer = require('../../src/checker/sanitizer/sanitizer-checker')
const rootPath = path.resolve(__dirname, '../..')
const loadRules = (language: string) => JSON.parse(fs.readFileSync(path.join(rootPath, `resource/example-rule-config/rule_config_${language}.json`), 'utf8'))

// Only YASA parses these fixtures; no Java, PHP or JS fixture is ever executed.
async function scan(language: string, code: string, mutate?: (rule: any) => void) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-enriched-rules-'))
  try {
    process.exitCode = 0
    const extension = language === 'java' ? 'java' : language === 'js' ? 'js' : 'php'
    const config = loadRules(language)
    if (language === 'java') {
      config[0].entrypoints = [{ filePath: 'Probe.java', packageName: 'sample.Probe', functionName: 'handler' }]
    }
    mutate?.(config[0])
    const ruleFile = path.join(root, 'rules.json')
    fs.writeFileSync(ruleFile, JSON.stringify(config), 'utf8')
    let targetFile = path.join(root, `Probe.${extension}`)
    if (language === 'js') {
      code = `function fixture() {\nconst input = process.argv[2];\n${code.replace(/process\.argv\[2\]/g, 'input')}\n}\nfixture();`
    }
    if (language === 'php') {
      const controllersDir = path.join(root, 'controllers')
      fs.mkdirSync(controllersDir, { recursive: true })
      targetFile = path.join(controllersDir, 'ProbeController.php')
      code = `<?php\nclass ProbeController {\npublic function handle($req) {\n$input = $_GET['dummy'];\n${code.replace('<?php', '').replace(/\$_GET\['dummy'\]/g, '$input')}\n}\n}\n`
    }
    fs.writeFileSync(targetFile, code, 'utf8')
    const checker = language === 'java' ? 'taint_flow_java_input' : language === 'js' ? 'taint_flow_js_input' : 'taint_flow_php_input'
    Object.assign(Config, { single: false, dumpCG: false, dumpAllCG: false, dumpAST: false, dumpAllAST: false,
      checkerIds: [], checkerPackIds: [], language: undefined, analyzer: undefined, ruleConfigFile: '', reportDir: '', entryPointMode: language === 'java' ? 'ONLY_CUSTOM' : 'BOTH' })
    // The sanitizer registry is per scan. Different rule configurations must not reuse test state.
    Sanitizer.sanitizerMap = undefined
    Sanitizer.matchSanitizerResultMap.clear()
    const result = await execute(null, [root, '--language', language === 'js' ? 'javascript' : language,
      '--checkerIds', `${checker},sanitizer`, '--ruleConfigFile', ruleFile,
      '--entrypointMode', language === 'java' ? 'ONLY_CUSTOM' : 'BOTH', '--report', path.join(root, 'report')])
    return result?.taintflow || []
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
}
const java = (body: string, parameters = 'javax.servlet.http.HttpServletRequest request') =>
  `package sample;
public class Probe {
public void handler(${parameters}) throws Exception {
${body}
}
}`
const source = `String value = request.getParameter("dummy");\n`
const without = (group: string, key: string, fsig: string, calleeType = '') => (rule: any) => {
  if (Array.isArray(rule[group])) rule[group] = rule[group].filter((r: any) => !(r.fsig === fsig && (r.calleeType || '') === calleeType))
  else rule[group][key] = rule[group][key].filter((r: any) => !(r.fsig === fsig && (r.calleeType || '') === calleeType))
}
const hasRule = (findings: any[], fsig: string) => findings.some(f => f.sinkRule === fsig || f.ruleName?.split('\n')[0] === fsig)
const hasSanitizer = (findings: any[], id: string) => findings.some(f => f.matchedSanitizerTags?.some((t: any) => t.id === id))

describe('24 enriched RuleConfig rules execute end to end', function () {
  this.timeout(120000)
  for (const [type, getter] of [
    ['javax.servlet.http.HttpServletRequest', 'getParameter'],
    ['javax.servlet.http.HttpServletRequest', 'getHeader'],
    ['javax.servlet.http.HttpServletRequest', 'getQueryString'],
    ['jakarta.servlet.http.HttpServletRequest', 'getParameter'],
  ]) {
    it(`Java source ${type}.${getter}`, async () => {
      const code = java(`String value = request.${getter}(${getter === 'getQueryString' ? '' : '"dummy"'}); Runtime.getRuntime().exec(value);`, `${type} request`)
      const findings = await scan('java', code)
      assert.ok(findings.length > 0, 'configured servlet return must reach exec')
      assert.ok(findings.some((f: any) => f.trace?.some((t: any) => t.tag === 'SOURCE: ' && t.affectedNodeName?.includes(getter))))
      assert.strictEqual((await scan('java', code, without('sources', 'FuncCallReturnValueTaintSource', getter, type))).length, 0)
    })
  }
  for (const [fsig, type, body, extra] of [
    ['command', 'java.lang.ProcessBuilder', 'builder.command(value);', ', java.lang.ProcessBuilder builder'],
    ['eval', 'javax.script.ScriptEngine', 'engine.eval(value);', ', javax.script.ScriptEngine engine'],
    ['lookup', 'javax.naming.InitialContext', 'context.lookup(value);', ', javax.naming.InitialContext context'],
    ['parseExpression', 'org.springframework.expression.ExpressionParser', 'parser.parseExpression(value);', ', org.springframework.expression.ExpressionParser parser'],
    ['readAllBytes', 'java.nio.file.Files', 'java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(value));', ''],
    ['prepareStatement', 'java.sql.Connection', 'connection.prepareStatement(value);', ', java.sql.Connection connection'],
  ]) {
    it(`Java sink ${type}.${fsig}`, async () => {
      const code = java(source + body, 'javax.servlet.http.HttpServletRequest request' + extra)
      const findings = await scan('java', code)
      assert.ok(hasRule(findings, fsig), `missing ${type}.${fsig}: ${findings.map((f: any) => f.ruleName)}`)
      assert.strictEqual(hasRule(await scan('java', code, without('sinks', 'FuncCallTaintSink', fsig, type)), fsig), false)
    })
  }
  for (const [id, fsig, type, body] of [
    ['java.filename.getName', 'getName', 'org.apache.commons.io.FilenameUtils', 'java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(org.apache.commons.io.FilenameUtils.getName(value)));'],
    ['java.integer.parseInt', 'parseInt', 'java.lang.Integer', 'connection.prepareStatement("SELECT " + java.lang.Integer.parseInt(value));'],
  ]) {
    it(`Java sanitizer ${type}.${fsig} annotates only its linked sink`, async () => {
      const code = java(source + body, 'javax.servlet.http.HttpServletRequest request, java.sql.Connection connection')
      const findings = await scan('java', code)
      assert.ok(hasSanitizer(findings, id), `missing sanitizer ${id}: ${findings.map((f: any) => f.ruleName)}`)
      assert.strictEqual(hasSanitizer(await scan('java', code, without('sanitizers', 'FunctionCallSanitizer', fsig, type)), id), false)
    })
  }
  for (const [fsig, body] of [
    ['child_process.execFile', `const child_process = require('child_process'); child_process.execFile(process.argv[2], []);`],
    ['child_process.execFileSync', `const child_process = require('child_process'); child_process.execFileSync('dummy', [process.argv[2]]);`],
    ['child_process.spawnSync', `const child_process = require('child_process'); child_process.spawnSync('dummy', [process.argv[2]]);`],
    ['js-yaml.load', `const yaml = require('js-yaml'); yaml.load(process.argv[2]);`],
    ['knex.raw', `const knex = require('knex'); knex.raw(process.argv[2]);`],
  ]) {
    it(`JS sink ${fsig}`, async () => {
      assert.ok(hasRule(await scan('js', body), fsig), `missing ${fsig}`)
      assert.strictEqual(hasRule(await scan('js', body, without('sinks', 'FuncCallTaintSink', fsig)), fsig), false)
    })
  }
  for (const [id, fsig, code] of [
    ['js.integer.parseInt', 'parseInt', `const child_process = require('child_process'); child_process.execFile(String(parseInt(process.argv[2], 10)), []);`],
    ['js.path.basename', 'path.basename', `const fs = require('fs'), path = require('path'); fs.readFileSync(path.basename(process.argv[2]));`],
    ['js.DOMPurify.sanitize', 'DOMPurify.sanitize', `const DOMPurify = require('dompurify'); dangerouslySetInnerHTML(DOMPurify.sanitize(process.argv[2]));`],
  ]) {
    it(`JS sanitizer ${fsig} attaches its configured tag`, async () => {
      assert.ok(hasSanitizer(await scan('js', code), id), `missing sanitizer ${id}`)
      assert.strictEqual(hasSanitizer(await scan('js', code, without('sanitizers', 'FunctionCallSanitizer', fsig)), id), false)
    })
  }
  for (const [fsig, type, code] of [
    ['ssh2_exec', '', `<?php ssh2_exec($connection, $_GET['dummy']);`],
    ['extractTo', 'ZipArchive', `<?php $archive = new ZipArchive(); $archive->extractTo($_GET['dummy']);`],
    ['extractTo', 'PharData', `<?php $archive = new PharData('dummy.tar'); $archive->extractTo($_GET['dummy']);`],
    ['yaml_parse', '', `<?php yaml_parse($_GET['dummy']);`],
  ]) {
    it(`PHP sink ${type ? type + '.' : ''}${fsig}`, async () => {
      assert.ok(hasRule(await scan('php', code), fsig), `missing ${type}.${fsig}`)
      assert.strictEqual(hasRule(await scan('php', code, without('sinks', 'FuncCallTaintSink', fsig, type)), fsig), false)
    })
  }
  it('retains the existing pcntl_exec rule without duplicating it', async () => {
    const rules = loadRules('php')[0].sinks.FuncCallTaintSink.filter((r: any) => r.fsig === 'pcntl_exec')
    assert.strictEqual(rules.length, 1)
    assert.ok(hasRule(await scan('php', `<?php pcntl_exec($_GET['dummy'], array());`), 'pcntl_exec'))
  })
  it('does not turn a same-named non-servlet getter into a source', async () => {
    assert.strictEqual((await scan('java', java('Runtime.getRuntime().exec(request.getParameter("dummy"));', 'OtherRequest request'))).length, 0)
  })
  it('does not apply the path sanitizer to a SQL sink', async () => {
    const findings = await scan('java', java(source + 'connection.prepareStatement(org.apache.commons.io.FilenameUtils.getName(value));', 'javax.servlet.http.HttpServletRequest request, java.sql.Connection connection'))
    assert.ok(hasRule(findings, 'prepareStatement'))
    assert.strictEqual(hasSanitizer(findings, 'java.filename.getName'), false)
  })
})

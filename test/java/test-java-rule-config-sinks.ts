import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')

const JAVA_SINK_FIXTURE = `package com.example.demo;

import java.io.FileInputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Statement;
import javax.naming.InitialContext;
import javax.script.ScriptEngine;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.yaml.snakeyaml.Yaml;

@RestController
public class VulnController {
  @GetMapping("/cmd")
  public void cmd(@RequestParam String input) throws Exception {
    ProcessBuilder pb = new ProcessBuilder(input);
    pb.start();
  }

  @GetMapping("/sqli")
  public void sqli(@RequestParam String user, Statement stmt, JdbcTemplate jdbc) throws Exception {
    stmt.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");
    jdbc.queryForList("SELECT * FROM users WHERE name = '" + user + "'");
  }

  @GetMapping("/ssrf")
  public void ssrf(@RequestParam String target, RestTemplate rest) throws Exception {
    URL url = new URL(target);
    url.openConnection();
    rest.getForObject(target, String.class);
  }

  @GetMapping("/file")
  public void file(@RequestParam String name) throws Exception {
    Files.readAllBytes(Paths.get(name));
    new FileInputStream(name);
  }

  @GetMapping("/deser")
  public void deser(@RequestParam String payload) {
    Yaml yaml = new Yaml();
    yaml.load(payload);
  }

  @GetMapping("/xxe")
  public void xxe(@RequestParam String xmlUri, DocumentBuilder builder) throws Exception {
    builder.parse(xmlUri);
  }

  @GetMapping("/spel")
  public void spel(@RequestParam String expr, ScriptEngine engine) throws Exception {
    SpelExpressionParser parser = new SpelExpressionParser();
    parser.parseExpression(expr);
    engine.eval(expr);
  }

  @GetMapping("/jndi")
  public void jndi(@RequestParam String name) throws Exception {
    InitialContext ctx = new InitialContext();
    ctx.lookup(name);
  }

  @GetMapping("/redirect")
  public void redirect(@RequestParam String nextUrl, HttpServletResponse resp) throws Exception {
    resp.sendRedirect(nextUrl);
  }
}
`

describe('rule_config_java.json sink coverage', function () {
  this.timeout(60000)

  let tempRoot = ''
  let sarifResults: any[] = []

  before(async function () {
    tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-rules-'))
    const srcDir = path.join(tempRoot, 'src', 'com', 'example', 'demo')
    const reportDir = path.join(tempRoot, 'report')
    fs.mkdirSync(srcDir, { recursive: true })
    fs.writeFileSync(path.join(srcDir, 'VulnController.java'), JAVA_SINK_FIXTURE, 'utf8')

    const ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java.json')
    await execute(null, [
      '--sourcePath',
      path.join(tempRoot, 'src'),
      '--language',
      'java',
      '--checkerPackIds',
      'taint-flow-java-default',
      '--ruleConfigFile',
      ruleConfigFile,
      '--report',
      reportDir,
    ])

    const sarifPath = path.join(reportDir, 'report.sarif')
    assert.ok(fs.existsSync(sarifPath), 'report.sarif should be generated')
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    sarifResults = sarif.runs?.[0]?.results || []
  })

  after(function () {
    if (tempRoot && fs.existsSync(tempRoot)) {
      fs.rmSync(tempRoot, { recursive: true, force: true })
    }
  })

  function hasFinding(attribute: string, sinkRule: string): boolean {
    return sarifResults.some(
      (r) =>
        Array.isArray(r.sinkInfo?.sinkAttribute) &&
        r.sinkInfo.sinkAttribute.includes(attribute) &&
        r.sinkInfo?.sinkRule === sinkRule
    )
  }

  it('labels java.sql.Statement.executeQuery as JavaSqlInjection (not JavaSSRF)', function () {
    assert.ok(hasFinding('JavaSqlInjection', 'executeQuery'), 'Expected JavaSqlInjection for Statement.executeQuery')
    assert.ok(!hasFinding('JavaSSRF', 'executeQuery'), 'Statement.executeQuery must not be labeled JavaSSRF')
    assert.ok(hasFinding('JavaSqlInjection', 'queryForList'), 'Expected JavaSqlInjection for JdbcTemplate.queryForList')
  })

  it('detects ProcessBuilder command execution sinks', function () {
    assert.ok(
      hasFinding('JavaCommandExec', 'ProcessBuilder') || hasFinding('JavaCommandExec', 'start'),
      'Expected JavaCommandExec for ProcessBuilder'
    )
  })

  it('detects URL.openConnection (receiver taint -1) and RestTemplate SSRF', function () {
    assert.ok(hasFinding('JavaSSRF', 'openConnection'), 'Expected JavaSSRF for URL.openConnection with args ["-1"]')
    assert.ok(hasFinding('JavaSSRF', 'getForObject'), 'Expected JavaSSRF for RestTemplate.getForObject')
  })

  it('detects JavaPathTraversal sinks (Files.readAllBytes & FileInputStream)', function () {
    assert.ok(hasFinding('JavaPathTraversal', 'readAllBytes'), 'Expected JavaPathTraversal for Files.readAllBytes')
    assert.ok(hasFinding('JavaPathTraversal', 'FileInputStream'), 'Expected JavaPathTraversal for new FileInputStream')
  })

  it('detects JavaDeserialization, JavaXXE, JavaCodeExec, JavaJNDIInjection, and JavaOpenRedirect', function () {
    assert.ok(hasFinding('JavaDeserialization', 'load'), 'Expected JavaDeserialization for Yaml.load')
    assert.ok(hasFinding('JavaXXE', 'parse'), 'Expected JavaXXE for DocumentBuilder.parse')
    assert.ok(hasFinding('JavaCodeExec', 'parseExpression'), 'Expected JavaCodeExec for SpelExpressionParser.parseExpression')
    assert.ok(hasFinding('JavaCodeExec', 'eval'), 'Expected JavaCodeExec for ScriptEngine.eval')
    assert.ok(hasFinding('JavaJNDIInjection', 'lookup'), 'Expected JavaJNDIInjection for InitialContext.lookup')
    assert.ok(hasFinding('JavaOpenRedirect', 'sendRedirect'), 'Expected JavaOpenRedirect for HttpServletResponse.sendRedirect')
  })
})

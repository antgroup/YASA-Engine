import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')

const EXPRESS_APP_FIXTURE = `const express = require('express');
const child_process = require('child_process');
const fs = require('fs');
const axios = require('axios');

const app = express();
const router = express.Router();

function authMiddleware(req, res, next) {
  next();
}

function handleReadFile(req, res) {
  const target = req.params.name;
  return fs.readFileSync('/data/' + target);
}

// 1. Inline arrow route handler
app.get('/cmd', (req, res) => {
  const cmd = req.query.cmd;
  child_process.exec('echo ' + cmd);
});

// 2. Router + multi-middleware + named handler
router.post('/file/:name', authMiddleware, handleReadFile);
app.use('/api', router);

// 3. Chained app.route() with custom request parameter name (r)
app.route('/proxy').post((r, res) => {
  const targetUrl = r.body.url;
  axios.get(targetUrl);
});

// 4. req.get() header return value taint source
app.get('/header-cmd', (req, res) => {
  const h = req.get('X-Cmd');
  child_process.exec(h);
});

// 5. 4-argument Express error middleware (err, customReq, res, next)
app.use((err, customReq, res, next) => {
  const p = customReq.query.path;
  fs.readFileSync(p);
});

// 6. False-positive guards: Map.get / redis.get / app.get('env') must NOT be treated as routes
const cache = new Map();
cache.get('key');
const redis = { get(k, cb) { cb(null, k); } };
redis.get('secret', (err, val) => {
  child_process.exec(val);
});
app.get('env');
`

const MINIMAL_RULE_CONFIG = [
  {
    checkerIds: ['taint_flow_express_input'],
    sources: {},
    sinks: {
      FuncCallTaintSink: [
        { args: ['*'], attribute: 'NodejsCommandInjection', fsig: 'child_process.exec' },
        { args: ['*'], attribute: 'NodejsPathTraversal', fsig: 'fs.readFileSync' },
        { args: ['*'], attribute: 'NodejsSSRF', fsig: 'axios.get' },
      ],
    },
  },
]

describe('Express automatic entrypoint & source collector', function () {
  this.timeout(60000)

  let tempRoot = ''
  let sarifResults: any[] = []
  let summary: any = {}

  before(async function () {
    tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-express-ep-'))
    const srcDir = path.join(tempRoot, 'src')
    const reportDir = path.join(tempRoot, 'report')
    const ruleFile = path.join(tempRoot, 'rule_config.json')
    fs.mkdirSync(srcDir, { recursive: true })
    fs.writeFileSync(path.join(srcDir, 'server.js'), EXPRESS_APP_FIXTURE, 'utf8')
    fs.writeFileSync(ruleFile, JSON.stringify(MINIMAL_RULE_CONFIG, null, 2), 'utf8')

    await execute(null, [
      '--sourcePath',
      srcDir,
      '--language',
      'javascript',
      '--checkerPackIds',
      'taint-flow-express',
      '--ruleConfigFile',
      ruleFile,
      '--report',
      reportDir,
    ])

    const sarifPath = path.join(reportDir, 'report.sarif')
    assert.ok(fs.existsSync(sarifPath), 'report.sarif should exist')
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    sarifResults = sarif.runs?.[0]?.results || []
    summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
  })

  after(function () {
    if (tempRoot && fs.existsSync(tempRoot)) {
      fs.rmSync(tempRoot, { recursive: true, force: true })
    }
  })

  function findByLineAndAttr(line: number, attr: string): any {
    return sarifResults.find(
      (r) =>
        r.locations?.[0]?.physicalLocation?.region?.startLine === line &&
        Array.isArray(r.sinkInfo?.sinkAttribute) &&
        r.sinkInfo.sinkAttribute.includes(attr)
    )
  }

  it('automatically collects inline app.get arrow handler and detects command injection', function () {
    assert.ok(findByLineAndAttr(21, 'NodejsCommandInjection'), 'Expected CommandInjection at line 21')
  })

  it('automatically collects router.post with middleware + named handler and detects path traversal', function () {
    assert.ok(findByLineAndAttr(15, 'NodejsPathTraversal'), 'Expected PathTraversal at line 15')
  })

  it('automatically collects chained app.route().post() with custom request param name and detects SSRF', function () {
    assert.ok(findByLineAndAttr(31, 'NodejsSSRF'), 'Expected SSRF at line 31')
  })

  it('supports req.get() header return value as taint source', function () {
    assert.ok(findByLineAndAttr(37, 'NodejsCommandInjection'), 'Expected CommandInjection via req.get() at line 37')
  })

  it('taints 2nd parameter in 4-arg Express error middleware (err, customReq, res, next)', function () {
    assert.ok(findByLineAndAttr(43, 'NodejsPathTraversal'), 'Expected PathTraversal at line 43')
  })

  it('does NOT falsely collect redis.get callback as an Express route', function () {
    assert.ok(!findByLineAndAttr(51, 'NodejsCommandInjection'), 'redis.get callback must not be treated as Express route')
  })

  it('skips automatic collection when --entrypointMode ONLY_CUSTOM is set', async function () {
    const reportCustomDir = path.join(tempRoot, 'report-custom')
    await execute(null, [
      '--sourcePath',
      path.join(tempRoot, 'src'),
      '--language',
      'javascript',
      '--checkerPackIds',
      'taint-flow-express',
      '--ruleConfigFile',
      path.join(tempRoot, 'rule_config.json'),
      '--entrypointMode',
      'ONLY_CUSTOM',
      '--report',
      reportCustomDir,
    ])
    const customSummary = JSON.parse(fs.readFileSync(path.join(reportCustomDir, 'scan_summary.json'), 'utf8'))
    assert.strictEqual(customSummary.findingCount, 0, 'ONLY_CUSTOM without custom entrypoints should yield 0 findings')
    assert.ok(summary.findingCount >= 5, `Auto collection should find at least 5 vulnerabilities, got ${summary.findingCount}`)
  })
})

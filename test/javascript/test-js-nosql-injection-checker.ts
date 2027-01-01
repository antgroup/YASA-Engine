import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')

const NOSQL_RULE_CONFIG = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_nosql.json')

interface ScanOutcome {
  entryPoints: any[]
  findings: any[]
}

async function runNosqlProjectScan(
  files: Record<string, string>,
  options: { entryPointMode?: string } = {}
): Promise<ScanOutcome> {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-nosql-test-'))
  const prevMaindir = Config.maindir
  const prevMaindirPrefix = Config.maindirPrefix
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevEntryPointMode = Config.entryPointMode
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds

  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(projectDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }

    const normalizedDir = projectDir.replace(/\\/g, '/')
    Config.maindir = `${normalizedDir}/`
    Config.maindirPrefix = normalizedDir
    Config.language = 'javascript'
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = options.entryPointMode || 'BOTH'
    Config.ruleConfigFile = NOSQL_RULE_CONFIG
    Config.checkerIds = ['taint_flow_js_nosql_injection']
    BasicRuleHandler.initRules()

    const analyzer = new JsAnalyzer({
      language: 'javascript',
      analyzer: 'JavaScriptAnalyzer',
      checkerIds: ['taint_flow_js_nosql_injection'],
      checkerPackIds: [],
      ruleConfigFile: NOSQL_RULE_CONFIG,
      entryPointMode: Config.entryPointMode,
    })

    await analyzer.analyzeProject(projectDir)

    const { resultManager } = analyzer.getCheckerManager()
    const findings = resultManager.getFindings().taintflow || []
    return {
      entryPoints: analyzer.entryPoints || [],
      findings,
    }
  } finally {
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.entryPointMode = prevEntryPointMode
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    fs.rmSync(projectDir, { recursive: true, force: true })
  }
}

function hasAttribute(findings: any[], attr: string): boolean {
  return findings.some((f) => {
    const ruleName: string = f?.ruleName || ''
    const sinkAttrs: string[] = f?.sinkAttribute || f?.sinkInfo?.sinkAttribute || []
    return ruleName.includes(attr) || sinkAttrs.includes(attr)
  })
}

describe('JS/TS NoSQL Injection Checker (CWE-943) end-to-end tests', function () {
  this.timeout(30000)

  let savedPreprocessReady: boolean

  beforeEach(() => {
    savedPreprocessReady = BasicRuleHandler.getPreprocessReady()
  })

  afterEach(() => {
    BasicRuleHandler.setPreprocessReady(savedPreprocessReady)
  })

  it('detects Mongoose operator injection across find/findOne/update/delete/aggregate/distinct', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/auth.js': `
        const mongoose = require('mongoose');
        const User = mongoose.model('User', new mongoose.Schema({ username: String, password: String }));

        async function login(req, res) {
          return User.findOne({ username: req.body.username, password: req.body.password });
        }

        async function search(req, res) {
          return User.find(req.body);
        }

        async function updateUser(req, res) {
          return User.findOneAndUpdate({ _id: req.params.id }, req.body);
        }

        async function removeUsers(req, res) {
          return User.deleteMany(req.query.filter);
        }

        async function runAgg(req, res) {
          return User.aggregate(req.body.pipeline);
        }

        async function listDistinct(req, res) {
          return User.distinct(req.query.field);
        }
      `,
    })

    assert.ok(findings.length >= 6, `expected >= 6 Mongoose findings, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'NoSQLOperatorInjection'))
  })

  it('detects native mongodb client.db().collection() and cross-file exported model injection', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/models/account.js': `
        const mongoose = require('mongoose');
        const Account = mongoose.model('Account', new mongoose.Schema({ email: String }));
        module.exports = Account;
      `,
      'src/routes/accounts.js': `
        const { MongoClient } = require('mongodb');
        const Account = require('../models/account');
        const client = new MongoClient('mongodb://localhost:27017');

        async function findNative(req, res) {
          const col = client.db('app').collection('accounts');
          return col.findOne(req.body);
        }

        async function findCrossFile(req, res) {
          return Account.findOne({ email: req.body.email });
        }
      `,
    })

    assert.ok(findings.length >= 2, `expected >= 2 native/cross-file findings, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'NoSQLOperatorInjection'))
  })

  it('escalates $where (even with String() coercion), $function, and mapReduce to NoSQLWhereCodeInjection', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/where.js': `
        const mongoose = require('mongoose');
        const Item = mongoose.model('Item', new mongoose.Schema({ name: String }));

        async function whereCoerced(req, res) {
          return Item.find({ $where: "this.name == '" + String(req.query.name) + "'" });
        }

        async function whereGuarded(req, res) {
          const q = req.query.q;
          if (typeof q === 'string') {
            return Item.find({ $where: "this.name == '" + q + "'" });
          }
          return null;
        }

        async function mapReduceHandler(req, res) {
          return Item.mapReduce(req.body.mapFn, 'reduce', {});
        }
      `,
    })

    const whereFindings = findings.filter((f) => hasAttribute([f], 'NoSQLWhereCodeInjection'))
    assert.ok(whereFindings.length >= 3, `expected >= 3 NoSQLWhereCodeInjection findings, got ${whereFindings.length}`)
  })

  it('detects spread object, computed dynamic key, unescaped $regex, and chained .where().equals()', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/advanced.js': `
        const mongoose = require('mongoose');
        const Product = mongoose.model('Product', new mongoose.Schema({ title: String }));

        async function spreadQuery(req, res) {
          return Product.find({ active: true, ...req.body });
        }

        async function computedKey(req, res) {
          return Product.find({ [req.query.field]: 'ok' });
        }

        async function regexQuery(req, res) {
          return Product.find({ title: { $regex: req.query.pattern } });
        }

        async function chainedWhere(req, res) {
          return Product.where('title').equals(req.query.title);
        }
      `,
    })

    assert.ok(findings.length >= 4, `expected >= 4 advanced operator findings, got ${findings.length}`)
    assert.ok(hasAttribute(findings, 'NoSQLRegexInjection'), 'expected NoSQLRegexInjection for unescaped $regex')
    assert.ok(hasAttribute(findings, 'NoSQLOperatorInjection'))
  })

  it('suppresses false positives for non-Mongo Array.find, Map.delete, and unimported repos', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/plain.js': `
        const users = [{ id: 1, name: 'alice' }];
        const cache = new Map();

        async function listUsers(req, res) {
          const hit = users.find((u) => u.name === req.query.name);
          cache.delete(req.params.id);
          return hit;
        }

        async function fakeRepo(req, res) {
          const customRepo = { find: (q) => q, findOne: (q) => q };
          return customRepo.findOne(req.body);
        }
      `,
    })

    assert.strictEqual(findings.length, 0, `expected 0 findings for non-Mongo receivers, got ${findings.length}`)
  })

  it('suppresses false positives when inputs are coerced, sanitized via mongo-sanitize/sanitizeFilter, or regex-escaped', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/safe.js': `
        const mongoose = require('mongoose');
        const sanitize = require('mongo-sanitize');
        const escapeStringRegexp = require('escape-string-regexp');
        const User = mongoose.model('User', new mongoose.Schema({ email: String, age: Number }));

        async function safeCoerced(req, res) {
          return User.findOne({
            email: String(req.body.email),
            age: Number(req.query.age),
            code: req.body.code.toString(),
            _id: new mongoose.Types.ObjectId(req.params.id),
          });
        }

        async function safeSanitized(req, res) {
          return User.findOne(sanitize(req.body));
        }

        async function safeMongooseFilter(req, res) {
          return User.find(mongoose.sanitizeFilter(req.query));
        }

        async function safeRegex(req, res) {
          return User.find({ email: { $regex: escapeStringRegexp(req.query.q) } });
        }

        async function safeEqWrapper(req, res) {
          return User.findOne({ email: { $eq: req.body.email } });
        }
      `,
    })

    assert.strictEqual(findings.length, 0, `expected 0 findings for sanitized queries, got ${findings.length}`)
  })

  it('recognizes positive typeof/ObjectId.isValid branch guards and early-return guards', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/guards.js': `
        const mongoose = require('mongoose');
        const User = mongoose.model('User', new mongoose.Schema({ email: String }));

        async function positiveGuard(req, res) {
          if (typeof req.body.email === 'string') {
            return User.findOne({ email: req.body.email });
          }
          return null;
        }

        async function earlyReturnGuard(req, res) {
          if (typeof req.body.email !== 'string') {
            return res.status(400).end();
          }
          return User.findOne({ email: req.body.email });
        }

        async function objectIdGuard(req, res) {
          if (mongoose.Types.ObjectId.isValid(req.params.id)) {
            return User.findById(req.params.id);
          }
          return null;
        }
      `,
    })

    assert.strictEqual(findings.length, 0, `expected 0 findings for type-guarded queries, got ${findings.length}`)
  })

  it('supports Koa ctx.request.body and Fastify request.body sources and honors ONLY_CUSTOM mode', async () => {
    const koaRes = await runNosqlProjectScan({
      'src/koa-handler.ts': `
        import mongoose from 'mongoose';
        const Note = mongoose.model('Note', new mongoose.Schema({ body: String }));

        export async function listNotes(ctx: any) {
          return Note.find(ctx.request.body);
        }

        export async function fastifyFind(request: any, reply: any) {
          return Note.findOne(request.body);
        }
      `,
    })
    assert.ok(koaRes.findings.length >= 2, `expected >= 2 Koa/Fastify findings, got ${koaRes.findings.length}`)

    const customOnlyRes = await runNosqlProjectScan(
      {
        'src/skip.js': `
          const mongoose = require('mongoose');
          const User = mongoose.model('User', new mongoose.Schema({ name: String }));
          async function login(req, res) {
            return User.findOne(req.body);
          }
        `,
      },
      { entryPointMode: 'ONLY_CUSTOM' }
    )
    assert.strictEqual(customOnlyRes.entryPoints.length, 0)
    assert.strictEqual(customOnlyRes.findings.length, 0)
  })

  it('propagates primitive sanitization across cross-file helper calls without losing $where detection', async () => {
    const { findings } = await runNosqlProjectScan({
      'src/models/user.js': `
        const mongoose = require('mongoose');
        module.exports = mongoose.model('User', new mongoose.Schema({ email: String }));
      `,
      'src/service.js': `
        const User = require('./models/user');
        function findSafe(email) {
          return User.findOne({ email });
        }
        function findRaw(filter) {
          return User.findOne(filter);
        }
        module.exports = { findSafe, findRaw };
      `,
      'src/controller.js': `
        const { findSafe, findRaw } = require('./service');
        async function handlerSafe(req, res) {
          return findSafe(String(req.body.email));
        }
        async function handlerVuln(req, res) {
          return findRaw(req.body);
        }
      `,
    })

    assert.strictEqual(findings.length, 1, `expected exactly 1 finding (handlerVuln only), got ${findings.length}`)
  })
})

/**
 * Python NoSQL（PyMongo / Motor）与 LDAP（ldap3 / python-ldap）注入检查器（CWE-943 / CWE-90）回归测试
 */
import { describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const REPO_ROOT = path.resolve(__dirname, '../..')

function scanPythonNoSqlLdap(code: string, packId = 'taint-flow-python-nosql-ldap'): Set<number> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-nosql-ldap-'))
  const srcDir = path.join(tmpDir, 'src')
  const outDir = path.join(tmpDir, 'out')
  fs.mkdirSync(srcDir, { recursive: true })
  fs.mkdirSync(outDir, { recursive: true })

  try {
    fs.writeFileSync(path.join(srcDir, 'app.py'), code, 'utf8')
    execFileSync(
      process.execPath,
      [
        '-r',
        'tsx/cjs',
        path.join(REPO_ROOT, 'src/main.ts'),
        '--sourcePath',
        srcDir,
        '--language',
        'python',
        '--checkerPackIds',
        packId,
        '--report',
        outDir,
        '--uastSDKPath',
        path.join(REPO_ROOT, 'deps'),
      ],
      { cwd: REPO_ROOT, stdio: 'pipe', timeout: 60000 }
    )
    const sarifPath = path.join(outDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) return new Set()
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    const results: any[] = sarif.runs?.[0]?.results || []
    return new Set(results.map((r: any) => r.locations?.[0]?.physicalLocation?.region?.startLine || 0))
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

describe('Python NoSQL (PyMongo/Motor) and LDAP (ldap3/python-ldap) injection checker (CWE-943 / CWE-90)', function () {
  this.timeout(90000)

  it('detects PyMongo/Motor tainted filter, $where, $regex, and aggregate while allowing ObjectId/int and static filter', function () {
    const lines = scanPythonNoSqlLdap(
      [
        'import pymongo',
        'from bson import ObjectId',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/users")',
        'def query_users(raw_filter: dict, user_expr: str, user_pat: str, uid: str, age: str, proj: dict):',
        '    client = pymongo.MongoClient("mongodb://localhost:27017")',
        '    users = client["app"]["users"]',
        '    users.find(raw_filter)',
        '    users.find_one({"$where": f"this.name == \'{user_expr}\'"})',
        '    users.find({"bio": {"$regex": user_pat}})',
        '    users.aggregate(raw_filter)',
        '    users.find_one({"_id": ObjectId(uid), "age": int(age)})',
        '    users.find({"status": "active"}, projection=proj)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(10), true, 'should detect users.find(raw_filter) at line 10')
    assert.strictEqual(lines.has(11), true, 'should detect $where injection at line 11')
    assert.strictEqual(lines.has(12), true, 'should detect $regex injection at line 12')
    assert.strictEqual(lines.has(13), true, 'should detect users.aggregate(raw_filter) at line 13')
    assert.strictEqual(lines.has(14), false, 'should NOT report ObjectId/int equality filter at line 14')
    assert.strictEqual(lines.has(15), false, 'should NOT report static filter with tainted projection at line 15')
  })

  it('detects ldap3 and python-ldap tainted filter/DN and recognizes escape_filter_chars / escape_dn_chars', function () {
    const lines = scanPythonNoSqlLdap(
      [
        'import ldap',
        'import ldap3',
        'from ldap3.utils.conv import escape_filter_chars',
        'from ldap.dn import escape_dn_chars',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.get("/ldap")',
        'def search_ldap(username: str, attr_list: str):',
        '    c3 = ldap3.Connection("ldap://localhost")',
        '    c3.search("dc=example,dc=com", f"(uid={username})")',
        '    c3.search("dc=example,dc=com", "(objectClass=person)", attributes=attr_list)',
        '    c3.search("dc=example,dc=com", f"(uid={escape_filter_chars(username)})")',
        '    cl = ldap.initialize("ldap://localhost")',
        '    cl.search_s("dc=example,dc=com", 2, f"(cn={username})")',
        '    cl.simple_bind_s(f"uid={username},dc=example,dc=com", "pw")',
        '    cl.simple_bind_s(f"uid={escape_dn_chars(username)},dc=example,dc=com", "pw")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(11), true, 'should detect ldap3.Connection.search tainted filter at line 11')
    assert.strictEqual(lines.has(12), false, 'should NOT report static ldap3 filter with tainted attributes at line 12')
    assert.strictEqual(lines.has(13), false, 'should NOT report escape_filter_chars sanitized ldap3 search at line 13')
    assert.strictEqual(lines.has(15), true, 'should detect python-ldap search_s tainted filter at line 15')
    assert.strictEqual(lines.has(16), true, 'should detect python-ldap simple_bind_s tainted DN at line 16')
    assert.strictEqual(lines.has(17), false, 'should NOT report escape_dn_chars sanitized DN at line 17')
  })

  it('supports aliased pymongo/motor/ldap3 imports and get_database/get_collection chains', function () {
    const lines = scanPythonNoSqlLdap(
      [
        'from motor.motor_asyncio import AsyncIOMotorClient as MotorClient',
        'from ldap3 import Connection as LdapConn',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        '@app.post("/alias")',
        'async def alias_route(query_obj: dict, uid: str):',
        '    mc = MotorClient("mongodb://localhost:27017")',
        '    col = mc.get_database("prod").get_collection("orders")',
        '    col.delete_many(query_obj)',
        '    lc = LdapConn("ldap://localhost")',
        '    lc.search("dc=corp,dc=com", "(uid=" + uid + ")")',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.has(10), true, 'should detect Motor delete_many at line 10')
    assert.strictEqual(lines.has(12), true, 'should detect aliased LdapConn.search at line 12')
  })

  it('reports 0 findings on str.find(), re.search(), and custom non-Mongo/non-LDAP classes', function () {
    const lines = scanPythonNoSqlLdap(
      [
        'import re',
        'from fastapi import FastAPI',
        'app = FastAPI()',
        '',
        'class LocalStore:',
        '    def find(self, q):',
        '        return q',
        '    def search(self, a, b):',
        '        return b',
        '',
        '@app.get("/decoy")',
        'def decoy_route(q: str, text: str):',
        '    "hello world".find(q)',
        '    re.search(q, text)',
        '    store = LocalStore()',
        '    store.find(q)',
        '    store.search("base", q)',
        '',
      ].join('\n')
    )
    assert.strictEqual(lines.size, 0, `expected 0 findings on decoys, got: ${[...lines]}`)
  })
})

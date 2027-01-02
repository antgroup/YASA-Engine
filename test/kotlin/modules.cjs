const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path')
const { spawnSync } = require('node:child_process')
const assert = require('node:assert/strict')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa reactor '))
const bin = process.env.YASA_KOTLIN_BIN
function write(file, s) {
  const dest = path.join(tmp, file)
  fs.mkdirSync(path.dirname(dest), { recursive: true })
  fs.writeFileSync(dest, s)
}
function run(kind, name, error) {
  const dest = path.resolve(process.env.KOTLIN_MODULE_REPORT || path.join(tmp, 'out'), name)
  const args = [
    '--sourcePath',
    tmp,
    '--language',
    'kotlin',
    '--kotlinBuild',
    kind,
    '--checkerIds',
    'kotlin_reachability,kotlin_unreachable_call',
    '--report',
    dest,
  ]
  const r = spawnSync(bin || process.execPath, bin ? args : ['dist/main.js', ...args], {
    encoding: 'utf8',
    timeout: 120000,
  })
  const log = r.stdout + r.stderr
  if (error) {
    assert.notEqual(r.status, 0)
    assert.match(log, error)
    console.log('PASS', name)
    return
  }
  assert.equal(r.status, 0, log.slice(-1800))
  const a = require(path.join(dest, 'kotlin-reachability.json'))
  assert.deepEqual(
    a.sources.map((x) => x.module.id).sort(),
    kind === 'gradle' ? ['app', 'core'] : ['demo:app', 'demo:core']
  )
  if (name === 'mixed') {
    assert.equal(a.frontend, 'k2-jvm')
    assert(a.reachable.some((x) => x.includes('Helper') && x.includes('answer')))
  } else {
    assert.equal(a.frontend, 'k2-fir')
    assert(a.reachable.includes('lib.Cell.bump()'))
    assert(
      Object.values(a.flow.results).some((x) => x.includes(41)),
      JSON.stringify(a.flow)
    )
  }
  console.log('PASS', name)
}
try {
  const app = 'app/src/main/kotlin/Main.kt',
    lib = 'core/src/main/kotlin/Cell.kt'
  write(
    app,
    'package app\nimport lib.make\nfun answer():Int { val cell=make(40);cell.bump();return cell.value }\nfun main(){answer()}'
  )
  write(lib, 'package lib\nclass Cell(var value:Int) { fun bump(){ value=value+1 } }\nfun make(v:Int)=Cell(v)')
  write('app/src/test/kotlin/Broken.kt', 'invalid test source')
  write('settings.gradle.kts', 'include(":app",":core")')
  const build = 'app/build.gradle.kts',
    base = 'core/build.gradle.kts',
    dep = 'dependencies { implementation(project(":core")) }'
  write(build, dep)
  write(base, 'error("never execute")')
  run('gradle', 'gradle')
  const pom = (id, extra = '') =>
    '<project><modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>' +
    id +
    '</artifactId><version>1</version>' +
    extra +
    '</project>'
  write(
    'pom.xml',
    pom('root', '<packaging>pom</packaging><modules><module>app</module><module>core</module></modules>')
  )
  write('core/pom.xml', pom('core'))
  write(
    'app/pom.xml',
    pom(
      'app',
      '<dependencies><dependency><groupId>demo</groupId><artifactId>core</artifactId><version>1</version></dependency></dependencies>'
    )
  )
  run('maven', 'maven')
  write(base, 'dependencies { api(project(":app")) }')
  run('gradle', 'cycle', /Cyclic module dependency/)
  write(base, '')
  write(build, '')
  run('gradle', 'missing', /unresolved[ _]reference/i)
  write(build, dep)
  fs.unlinkSync(path.join(tmp, lib))
  write(
    'core/src/main/java/lib/Helper.java',
    'package lib; public class Helper { public static int answer(){return 41;} }'
  )
  write(app, 'package app\nfun main(){lib.Helper.answer()}')
  run('gradle', 'mixed')
  const home = bin ? path.resolve(path.dirname(fs.realpathSync(bin)), '..') : path.resolve(__dirname, '../..')
  const { planModules } = require(path.join(home, 'dist/engine/parser/kotlin/project-modules.js'))
  write('settings.gradle.kts', 'include(":app",":core",":util")')
  write('util/src/main/kotlin/Util.kt', 'package util')
  write('util/build.gradle.kts', '')
  for (const scope of ['implementation', 'compileOnly', 'api']) {
    write(base, 'dependencies { ' + scope + '(project(":util")) }')
    const plan = planModules(tmp, 'gradle')
    assert.deepEqual(
      plan.map((m) => m.id),
      ['util', 'core', 'app']
    )
    assert.deepEqual(plan[2].visible, scope === 'api' ? ['core', 'util'] : ['core'])
  }
  console.log('PASS Gradle transitive visibility')
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}

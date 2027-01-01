import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { detectAnalyzer } from '../../src/util/framework-util'
import Statistics from '../../src/util/statistics'

function sofaPom(artifact: string): string {
  return `<project><dependencies><dependency>
    <groupId>com.alipay.sofa</groupId>
    <artifactId>${artifact}</artifactId>
  </dependency></dependencies></project>`
}

function gradle(coordinates: string): string {
  return `dependencies { implementation '${coordinates}' }`
}

describe('Java analyzer selection from project metadata', () => {
  let root: string
  let parsingTime: number

  beforeEach(() => {
    parsingTime = Statistics.parsingTime
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-metadata-'))
  })

  afterEach(() => {
    Statistics.parsingTime = parsingTime
    fs.rmSync(root, { recursive: true, force: true })
  })

  function write(relativePath: string, content: string): void {
    const file = path.join(root, relativePath)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, content)
  }

  it('checks the Maven artifact as well as the SOFA group', () => {
    write('pom.xml', sofaPom('sofaboot-dependencies'))
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')

    write('pom.xml', sofaPom('common'))
    assert.strictEqual(detectAnalyzer('java', root), 'JavaAnalyzer')
  })

  it('finds a sofa-boot starter in a nested Gradle module', () => {
    write('pom.xml', '<project><artifactId>parent</artifactId></project>')
    assert.strictEqual(detectAnalyzer('java', root), 'JavaAnalyzer')

    write('services/api/build.gradle', gradle('com.alipay.sofa:sofa-boot-starter:1.0'))
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')
  })

  it('keeps SOFA group and artifact matches local to one build file', () => {
    write('a/pom.xml', sofaPom('common'))
    write('b/build.gradle', gradle('example:sofaboot-utils:1.0'))
    assert.strictEqual(detectAnalyzer('java', root), 'JavaAnalyzer')

    write('b/build.gradle', gradle('com.alipay.sofa:sofaboot-utils:1.0'))
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')
  })

  it('ignores sofa.web.mvc in documentation and Gradle settings', () => {
    const dependency = gradle('com.alipay.sofa:sofa.web.mvc:1.0')
    write('README.md', dependency)
    write('settings.gradle', dependency)
    assert.strictEqual(detectAnalyzer('java', root), 'JavaAnalyzer')

    write('build.gradle', dependency)
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')
  })

  it('does not let spring-core alone select Spring or mask a SOFA dependency', () => {
    const core = "implementation 'org.springframework:spring-core:5.3.0'"
    write('build.gradle', 'dependencies { ' + core + ' }')
    assert.strictEqual(detectAnalyzer('java', root), 'JavaAnalyzer')

    const sofa = "implementation 'com.alipay.sofa:sofaboot-starter:1.0'"
    write('build.gradle', 'dependencies { ' + core + '\n' + sofa + ' }')
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')
  })

  it('returns no analyzer for an unspecified project root or language', () => {
    write('pom.xml', sofaPom('sofaboot-dependencies'))
    assert.strictEqual(detectAnalyzer('java', ''), '')
    assert.strictEqual(detectAnalyzer('', root), '')
  })

  it('does not let Java build metadata override other languages in a shared workspace', () => {
    write('backend/pom.xml', sofaPom('sofaboot-dependencies'))
    assert.strictEqual(detectAnalyzer('java', root), 'SpringAnalyzer')
    assert.strictEqual(detectAnalyzer('golang', root), 'GoAnalyzer')
    assert.strictEqual(detectAnalyzer('python', root), 'PythonAnalyzer')
  })
})

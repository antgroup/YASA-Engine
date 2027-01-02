import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { detectAnalyzer } from '../../src/util/framework-util'

describe('Java analyzer selection from build metadata', () => {
  const spring = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'
  const plain = 'plugins { java }'
  const cases = [
    ['build.gradle.kts', spring, 'SpringAnalyzer'],
    ['service/build.gradle.kts', spring, 'SpringAnalyzer'],
    ['build.gradle.kts', plain, 'JavaAnalyzer'],
    ['settings.gradle.kts', spring, 'JavaAnalyzer'],
    ['build.gradle', spring, 'SpringAnalyzer'],
    [
      'pom.xml',
      '<project><groupId>org.springframework</groupId><artifactId>spring-web</artifactId></project>',
      'SpringAnalyzer',
    ],
  ]

  for (const [file, content, expected] of cases) {
    it(`selects ${expected} for ${file}`, () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-build-'))
      try {
        const target = path.join(root, file)
        fs.mkdirSync(path.dirname(target), { recursive: true })
        fs.writeFileSync(target, content)
        assert.strictEqual(detectAnalyzer('java', root), expected)
      } finally {
        fs.rmSync(root, { recursive: true, force: true })
      }
    })
  }
})

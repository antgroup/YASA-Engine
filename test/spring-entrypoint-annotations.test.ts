import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'mocha'

describe('Spring HTTP entry points', () => {
  it('matches the annotation name independently of qualifiers and arguments', function () {
    this.timeout(60000)
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spring-annotations-'))
    const source = path.join(root, 'app')
    const pkg = path.join(source, 'src/main/java/shop')
    const report = path.join(root, 'report')
    try {
      fs.mkdirSync(pkg, { recursive: true })
      fs.writeFileSync(path.join(pkg, 'Orders.java'), `
package shop;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.web.bind.annotation.*;

@RestController
public class Orders {
    @GetMapping("/invoice")
    public int invoice(int id) { return id; }

    @org.springframework.web.bind.annotation.PostMapping(value = "/refund")
    public int refund(int id) { return id; }

    @Value("\${store.logPath}")
    public void setPath(String path) {}

    @Bean("exportTool")
    public Object exporter() { return new Object(); }

    @jakarta.ws.rs.PathParam("region")
    public void setRegion(String region) {}

    @jakarta.ws.rs.Path("/other")
    public String other() { return "ok"; }
}
`)
      execFileSync(process.execPath, [
        '-r', 'tsx/cjs', 'src/main.ts', source, '--language', 'java', '--analyzer', 'SpringAnalyzer',
        '--checkerIds', 'callchain_java', '--workerCount', '1', '--dumpEntrypoint', '--report', report,
      ], { cwd: path.resolve(__dirname, '..'), stdio: 'pipe' })
      const { entryPoints } = JSON.parse(fs.readFileSync(path.join(report, 'entrypoints.json'), 'utf8'))
      const http = entryPoints.filter((ep: { attribute: string }) => ep.attribute === 'HTTP')
      assert.deepEqual(http.map((ep: { functionName: string }) => ep.functionName).sort(), ['invoice', 'other', 'refund'])
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})

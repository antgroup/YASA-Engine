import { describe, it, beforeEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'

const Config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const FileUtil = require('../../src/util/file-util')

interface SsrfFindingLike {
  sinkRule?: string
  sinkAttribute?: string[]
  node?: { loc?: { start?: { line?: number } } }
}

async function analyzeSsrfSnippet(code: string, virtualPath = '/tmp/ssrf-case.ts'): Promise<SsrfFindingLike[]> {
  Config.language = 'javascript'
  Config.analyzer = 'JavaScriptAnalyzer'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = ['taint_flow_js_ssrf']
  Config.ruleConfigFile = FileUtil.getAbsolutePath(
    path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_ssrf.json')
  )
  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    checkers: { taint_flow_js_ssrf: true },
    ruleConfigFile: Config.ruleConfigFile,
  })
  await analyzer.analyzeSingleFile(code, virtualPath)
  const findings = analyzer.getCheckerManager().resultManager.getFindings()
  return (findings.taintflow || []) as SsrfFindingLike[]
}

describe('js-ssrf-taint-checker (CWE-918) end-to-end verification', () => {
  beforeEach(() => {
    Config.maindirPrefix = ''
    Config.maindir = ''
  })

  it('TP 1: detects direct unvalidated SSRF in fetch(req.query.targetUrl)', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function proxyFetchHandler(req: any, res: any) {
        const targetUrl = req.query.targetUrl;
        const response = await fetch(targetUrl);
        return response;
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'fetch')
    assert.ok(findings[0].sinkAttribute?.includes('CWE-918'))
  })

  it('TP 2: detects direct unvalidated SSRF in axios.get(req.body.webhookUrl)', async () => {
    const findings = await analyzeSsrfSnippet(`
      import axios from 'axios';
      export async function triggerWebhook(req: any, res: any) {
        const response = await axios.get(req.body.webhookUrl);
        return response;
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'axios.get')
  })

  it('TP 3: detects config-object SSRF in axios.request({ url: req.body.endpointUrl })', async () => {
    const findings = await analyzeSsrfSnippet(`
      import axios from 'axios';
      export async function sendConfiguredRequest(req: any, res: any) {
        return await axios.request({
          method: 'POST',
          url: req.body.endpointUrl,
          timeout: 3000,
        });
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'axios.request')
  })

  it('TP 4: detects headless browser navigation SSRF in page.goto(input.url)', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function captureSnapshot(browser: any, input: any) {
        const page = await browser.newPage();
        await page.goto(input.url, { waitUntil: 'networkidle' });
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'page.goto')
  })

  it('TP 5: detects Node http.request({ hostname }) when host option is tainted', async () => {
    const findings = await analyzeSsrfSnippet(`
      import * as http from 'http';
      export function checkUpstream(req: any, res: any) {
        const clientReq = http.request({
          hostname: req.query.upstreamHost,
          port: 8080,
          path: '/healthz',
        });
        clientReq.end();
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'http.request')
  })

  it('TP 6: detects weak substring host bypass via targetUrl.includes("example.org")', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function weakSubstringGuardHandler(req: any, res: any) {
        const targetUrl = req.query.targetUrl;
        if (targetUrl.includes('example.org')) {
          return await fetch(targetUrl);
        }
        return null;
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'fetch')
  })

  it('TP 7: detects protocol-smuggling risk when hostname is checked without restricting protocol', async () => {
    const findings = await analyzeSsrfSnippet(`
      const ALLOWED_HOSTS = ['api.example.org'];
      export async function missingProtocolGuardHandler(req: any, res: any) {
        const parsedUrl = new URL(req.query.targetUrl);
        if (ALLOWED_HOSTS.includes(parsedUrl.hostname)) {
          return await fetch(parsedUrl.toString());
        }
        return null;
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'fetch')
  })

  it('TP 8: detects tainted authority/scheme prefix in template URLs', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function dynamicOriginHandler(req: any, res: any) {
        return await fetch(\`\${req.query.serviceOrigin}/v1/status\`);
      }
    `)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, 'fetch')
  })

  it('TN 1 (FP suppression): ignores constant URL when only fetch init.body or init.headers is tainted', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function forwardTelemetry(req: any, res: any) {
        return await fetch('https://api.example.org/v1/events', {
          method: 'POST',
          body: req.body.payload,
          headers: {
            'X-Request-Trace': req.headers['x-trace-id'],
          },
        });
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 2 (FP suppression): ignores constant URL when only axios.post data body is tainted', async () => {
    const findings = await analyzeSsrfSnippet(`
      import axios from 'axios';
      export async function createRemoteItem(req: any, res: any) {
        await axios.post('https://api.example.org/items', req.body);
        await axios.request({
          method: 'PUT',
          url: 'https://api.example.org/items/1',
          data: req.body.content,
        });
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 3 (FP suppression): ignores constant-origin URL when taint only enters query parameters after ?', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function searchCatalog(req: any, res: any) {
        const searchUrl = \`https://api.example.org/search?q=\${encodeURIComponent(req.query.keyword)}\`;
        return await fetch(searchUrl);
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 4 (FP suppression): ignores new URL(safePath, "https://api.example.org") where origin cannot be overridden', async () => {
    const findings = await analyzeSsrfSnippet(`
      export async function loadRecordById(req: any, res: any) {
        const safePath = '/v1/records/' + encodeURIComponent(req.params.recordId);
        const endpoint = new URL(safePath, 'https://api.example.org');
        return await fetch(endpoint.toString());
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 5 (FP suppression): suppresses finding when guarded by BOTH strict parsed hostname allowlist and https: protocol', async () => {
    const findings = await analyzeSsrfSnippet(`
      const ALLOWED_HOSTS = ['api.example.org', 'cdn.example.org'];
      export async function guardedPositiveBranchHandler(req: any, res: any) {
        const parsed = new URL(req.query.targetUrl);
        if (parsed.protocol === 'https:' && ALLOWED_HOSTS.includes(parsed.hostname)) {
          return await fetch(parsed.toString());
        }
        return null;
      }
    `)
    assert.strictEqual(findings.length, 0)
  })

  it('TN 6 (FP suppression): suppresses finding on early-throw guard checking Set.has(u.hostname) and http/https protocol list', async () => {
    const findings = await analyzeSsrfSnippet(`
      import axios from 'axios';
      const ALLOWED_HOSTS = new Set(['api.example.org']);
      export async function guardedEarlyThrowHandler(req: any, res: any) {
        const targetUrl = req.query.targetUrl;
        const parsed = new URL(targetUrl);
        if (!['http:', 'https:'].includes(parsed.protocol) || !ALLOWED_HOSTS.has(parsed.hostname)) {
          throw new Error('Disallowed target URL');
        }
        return await axios.get(targetUrl);
      }
    `)
    assert.strictEqual(findings.length, 0)
  })
})

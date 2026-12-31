import { describe, it, afterEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const ServletEntryPoint = require('../../src/engine/analyzer/java/servlet/entrypoint-collector/servlet-default-entrypoint')

describe('Java Servlet / Filter Framework Taint Checker (taint_flow_java_servlet_input)', function () {
  this.timeout(60000)

  const tempDirs: string[] = []

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true })
      }
    }
  })

  describe('unit: servlet-default-entrypoint helpers', () => {
    it('classifies javax/jakarta ServletRequest vs non-source response/chain types accurately', () => {
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('HttpServletRequest'), true)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('javax.servlet.http.HttpServletRequest'), true)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('jakarta.servlet.http.HttpServletRequest'), true)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('ServletRequest'), true)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('HttpServletRequestWrapper'), true)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('MultipartHttpServletRequest'), true)

      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('HttpServletResponse'), false)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('FilterChain'), false)
      assert.strictEqual(ServletEntryPoint.isServletRequestTypeName('String'), false)

      assert.strictEqual(ServletEntryPoint.isNonSourceServletParamType('HttpServletResponse'), true)
      assert.strictEqual(ServletEntryPoint.isNonSourceServletParamType('jakarta.servlet.FilterChain'), true)
      assert.strictEqual(ServletEntryPoint.isNonSourceServletParamType('ServletConfig'), true)
      assert.strictEqual(ServletEntryPoint.isNonSourceServletParamType('HttpServletRequest'), false)
    })

    it('extracts @WebServlet and @WebFilter annotations and URL patterns from AST metadata', () => {
      const fakeClassNode = {
        _meta: {
          modifiers: ['public', '@WebServlet'],
          annotations: [
            {
              type: 'ScopedStatement',
              body: [
                { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'WebServlet' } },
                { type: 'Literal', literalType: 'string', value: '/api/exec' },
              ],
            },
          ],
        },
      }
      const { annotationNames, urlPatterns } = ServletEntryPoint.extractClassAnnotations(fakeClassNode)
      assert.strictEqual(annotationNames.has('WebServlet'), true)
      assert.deepStrictEqual(urlPatterns, ['/api/exec'])
    })
  })

  describe('e2e: Servlet and Filter taint analysis (TP and FP adversarial matrix)', () => {
    it('detects javax/jakarta Servlet, transitive inheritance, Filter, inter-procedural, Cookie/Part/Attribute flows with zero FPs', async () => {
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-servlet-'))
      tempDirs.push(tmpRoot)

      const srcDir = path.join(tmpRoot, 'project')
      const reportDir = path.join(tmpRoot, 'report')
      const pkgDir = path.join(srcDir, 'src', 'main', 'java', 'com', 'demo', 'web')
      fs.mkdirSync(pkgDir, { recursive: true })
      fs.mkdirSync(reportDir, { recursive: true })

      // 1. Helper class for inter-procedural request passing (TP-7) + non-Servlet decoy method (FP-4)
      const helperJava = `package com.demo.web;

import javax.servlet.http.HttpServletRequest;

public class RequestHelper {
    public static String readQueryParam(HttpServletRequest req) {
        return req.getParameter("q");
    }

    // FP-4: Non-Servlet regular class with a method named doGet(String) must NOT be collected as Servlet entrypoint
    public void doGet(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
`

      // 2. Abstract base servlet for transitive inheritance test (TP-3)
      const baseServletJava = `package com.demo.web;

import javax.servlet.http.HttpServlet;

public abstract class BaseAdminServlet extends HttpServlet {
    protected String getPrefix() {
        return "SELECT * FROM users WHERE name = ";
    }
}
`

      // 3. javax.servlet HttpServlet covering TP-1, TP-7, TP-8, TP-9, FP-1, FP-2, FP-3
      const javaxServletJava = `package com.demo.web;

import javax.servlet.annotation.WebServlet;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.Part;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

@WebServlet("/javax")
public class JavaxDemoServlet extends HttpServlet {

    // TP-1: Classic javax.servlet doGet parameter -> Command Execution
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String cmd = req.getParameter("cmd");
        Runtime.getRuntime().exec(cmd);

        // TP-7: Inter-procedural helper reading req.getParameter -> Reflected XSS
        String q = RequestHelper.readQueryParam(req);
        resp.getWriter().println(q);

        // FP-1: Safe request metadata must NOT be tainted
        String ctx = req.getContextPath();
        String scheme = req.getScheme();
        Runtime.getRuntime().exec(ctx);
        resp.sendRedirect(scheme);

        // FP-2: Hardcoded literal must NOT be tainted
        Runtime.getRuntime().exec("whoami");
    }

    // TP-4 + TP-8 + TP-9 + FP-3: Multipart Part, Cookie, and key-sensitive request attributes
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // TP-4: Multipart Part filename -> Path Traversal
        Part filePart = req.getPart("upload");
        String fname = filePart.getSubmittedFileName();
        Files.readAllBytes(Paths.get(fname));

        // TP-8: Cookie value -> Command Execution
        Cookie[] cookies = req.getCookies();
        String ckVal = cookies[0].getValue();
        Runtime.getRuntime().exec(ckVal);

        // TP-9 & FP-3: Key-sensitive request.setAttribute / getAttribute
        req.setAttribute("userCmd", req.getParameter("c"));
        req.setAttribute("safeKey", "fixed_value");
        String taintedAttr = (String) req.getAttribute("userCmd");
        String safeAttr = (String) req.getAttribute("safeKey");
        Runtime.getRuntime().exec(taintedAttr);
        Runtime.getRuntime().exec(safeAttr);
    }
}
`

      // 4. jakarta.servlet HttpServlet (Jakarta EE 9+/10+) covering TP-2 & FP-6 (sanitizer)
      const jakartaServletJava = `package com.demo.web;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.util.HtmlUtils;
import java.io.IOException;

@WebServlet("/jakarta")
public class JakartaRedirectServlet extends HttpServlet {

    // TP-2: Jakarta EE HttpServlet header -> Open Redirect
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String next = req.getHeader("X-Redirect-To");
        resp.sendRedirect(next);
    }

    // FP-6: HTML-escaped parameter -> PrintWriter.println (sanitized)
    @Override
    protected void doPut(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String raw = req.getParameter("bio");
        String escaped = HtmlUtils.htmlEscape(raw);
        resp.getWriter().println(escaped);
    }
}
`

      // 5. Transitive inheritance Servlet (TP-3)
      const adminServletJava = `package com.demo.web;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.Statement;

public class UserAdminServlet extends BaseAdminServlet {
    private Statement stmt;

    // TP-3: Inherited via BaseAdminServlet -> HttpServlet, queryString -> SQL Injection
    @Override
    protected void doDelete(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String qs = req.getQueryString();
        stmt.executeQuery(getPrefix() + qs);
    }
}
`

      // 6. javax.servlet Filter (TP-5) & OncePerRequestFilter (TP-6)
      const filtersJava = `package com.demo.web;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.annotation.WebFilter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;

@WebFilter("/*")
public class SecurityAuditFilter implements Filter {
    // TP-5: Filter.doFilter with cast to HttpServletRequest -> Command Execution
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException {
        HttpServletRequest httpReq = (HttpServletRequest) request;
        String token = httpReq.getHeader("X-Debug-Cmd");
        Runtime.getRuntime().exec(token);
        chain.doFilter(request, response);
    }
}

public class TraceHeaderFilter extends OncePerRequestFilter {
    // TP-6: OncePerRequestFilter.doFilterInternal -> Response Header Injection
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain) throws IOException {
        String path = req.getPathInfo();
        resp.setHeader("X-Matched-Path", path);
    }
}
`

      fs.writeFileSync(path.join(pkgDir, 'RequestHelper.java'), helperJava, 'utf8')
      fs.writeFileSync(path.join(pkgDir, 'BaseAdminServlet.java'), baseServletJava, 'utf8')
      fs.writeFileSync(path.join(pkgDir, 'JavaxDemoServlet.java'), javaxServletJava, 'utf8')
      fs.writeFileSync(path.join(pkgDir, 'JakartaRedirectServlet.java'), jakartaServletJava, 'utf8')
      fs.writeFileSync(path.join(pkgDir, 'UserAdminServlet.java'), adminServletJava, 'utf8')
      fs.writeFileSync(path.join(pkgDir, 'Filters.java'), filtersJava, 'utf8')

      const ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java_servlet.json')
      const prevLanguage = Config.language
      const prevAnalyzer = Config.analyzer
      const prevCheckerPackIds = Config.checkerPackIds
      const prevCheckerIds = Config.checkerIds
      const prevRuleConfigFile = Config.ruleConfigFile

      try {
        Config.analyzer = ''
        Config.checkerIds = []
        Config.checkerPackIds = []

        await execute(null, [
          '--sourcePath',
          srcDir,
          '--language',
          'java',
          '--checkerPackIds',
          'taint-flow-java-servlet',
          '--ruleConfigFile',
          ruleConfigFile,
          '--report',
          reportDir,
        ])
      } finally {
        Config.language = prevLanguage
        Config.analyzer = prevAnalyzer
        Config.checkerPackIds = prevCheckerPackIds
        Config.checkerIds = prevCheckerIds
        Config.ruleConfigFile = prevRuleConfigFile
      }

      const sarifPath = path.join(reportDir, 'report.sarif')
      assert.ok(fs.existsSync(sarifPath), 'report.sarif must be generated')
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
      const results: any[] = sarif.runs?.[0]?.results || []

      const hits = new Set<string>()
      for (const r of results) {
        const loc = r.locations?.[0]?.physicalLocation
        const uri = String(loc?.artifactLocation?.uri || '')
        const base = path.basename(uri)
        const line = loc?.region?.startLine
        if (base && typeof line === 'number') {
          hits.add(`${base}:${line}`)
        }
      }

      const findLine = (source: string, needle: string): number => {
        const idx = source.split('\n').findIndex((l) => l.includes(needle))
        assert.ok(idx >= 0, `Needle "${needle}" not found in test source`)
        return idx + 1
      }

      const expectedTPs: Array<[string, string, number]> = [
        ['TP-1 javax doGet exec(cmd)', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec(cmd)')],
        ['TP-7 inter-procedural helper XSS', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'resp.getWriter().println(q)')],
        ['TP-4 multipart Part filename PathTraversal', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Files.readAllBytes(Paths.get(fname))')],
        ['TP-8 Cookie getValue exec', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec(ckVal)')],
        ['TP-9 request.setAttribute/getAttribute tainted', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec(taintedAttr)')],
        ['TP-2 jakarta doPost sendRedirect', 'JakartaRedirectServlet.java', findLine(jakartaServletJava, 'resp.sendRedirect(next)')],
        ['TP-3 transitive BaseAdminServlet SQLi', 'UserAdminServlet.java', findLine(adminServletJava, 'stmt.executeQuery(getPrefix() + qs)')],
        ['TP-5 Filter doFilter cast header exec', 'Filters.java', findLine(filtersJava, 'Runtime.getRuntime().exec(token)')],
        ['TP-6 OncePerRequestFilter setHeader', 'Filters.java', findLine(filtersJava, 'resp.setHeader("X-Matched-Path", path)')],
      ]

      const expectedFPs: Array<[string, string, number]> = [
        ['FP-1a safe getContextPath', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec(ctx)')],
        ['FP-1b safe getScheme', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'resp.sendRedirect(scheme)')],
        ['FP-2 hardcoded literal', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec("whoami")')],
        ['FP-3 safe attribute key', 'JavaxDemoServlet.java', findLine(javaxServletJava, 'Runtime.getRuntime().exec(safeAttr)')],
        ['FP-4 non-Servlet decoy doGet', 'RequestHelper.java', findLine(helperJava, 'Runtime.getRuntime().exec(cmd)')],
      ]

      const hitList = Array.from(hits).sort().join(', ')
      for (const [label, file, line] of expectedTPs) {
        assert.ok(hits.has(`${file}:${line}`), `Missing expected finding [${label}] at ${file}:${line}. Actual hits: [${hitList}]`)
      }
      for (const [label, file, line] of expectedFPs) {
        assert.ok(!hits.has(`${file}:${line}`), `Unexpected false positive [${label}] at ${file}:${line}. Actual hits: [${hitList}]`)
      }

      // Verify sanitizer tag was matched on FP-6 (escaped XSS) — either suppressed or carries SERVLET_XSS_HTML_UTILS
      const fp6Line = findLine(jakartaServletJava, 'resp.getWriter().println(escaped)')
      const fp6Result = results.find((r) => {
        const loc = r.locations?.[0]?.physicalLocation
        return path.basename(String(loc?.artifactLocation?.uri || '')) === 'JakartaRedirectServlet.java' && loc?.region?.startLine === fp6Line
      })
      if (fp6Result) {
        const rawSanitizers = fp6Result.matchedSanitizerTags ?? fp6Result.properties?.matchedSanitizerTags
        const serialized = typeof rawSanitizers === 'string' ? rawSanitizers : JSON.stringify(rawSanitizers || '')
        assert.ok(
          serialized.includes('SERVLET_XSS_HTML_UTILS'),
          `FP-6 sanitized XSS must carry SERVLET_XSS_HTML_UTILS matchedSanitizerTags, got: ${serialized}`
        )
      }
    })
  })
})

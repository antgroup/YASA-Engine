import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

const { execute } = require('../../src/interface/starter')
const Config = require('../../src/config')
const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const {
  extractAnnotationSimpleNames,
  getJaxrsEntryPointAndSource,
} = require('../../src/engine/analyzer/java/jaxrs/entrypoint-collector/jaxrs-default-entrypoint')

const WORKSPACE_ROOT = path.resolve(__dirname, '../..')
const RULE_CONFIG_JAXRS = path.resolve(WORKSPACE_ROOT, 'resource/example-rule-config/rule_config_jaxrs.json')

interface SarifResultItem {
  ruleId?: string
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[] | string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: unknown[]
    }>
  }>
}

function resetYasaRuntimeConfig(): void {
  Config.dumpCG = false
  Config.dumpAllCG = false
  Config.dumpAST = false
  Config.dumpAllAST = false
  Config.single = false
  Config.analyzer = ''
  Config.language = 'java'
  Config.entryPointMode = 'BOTH'
  Config.checkerIds = []
  Config.checkerPackIds = []
  Config.ruleConfigFile = ''
  Config.reportDir = ''
  Config.workerCount = 0
  SanitizerChecker.sanitizerMap = undefined
  SanitizerChecker.matchSanitizerResultMap = new Map()
}

function writeJavaFiles(baseDir: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = path.join(baseDir, relPath)
    fs.mkdirSync(path.dirname(fullPath), { recursive: true })
    fs.writeFileSync(fullPath, content, { encoding: 'utf8' })
  }
}

async function runJaxrsScan(sourceDir: string, reportDir: string): Promise<SarifResultItem[]> {
  fs.rmSync(reportDir, { recursive: true, force: true })
  fs.mkdirSync(reportDir, { recursive: true })
  resetYasaRuntimeConfig()

  await execute(null, [
    '--sourcePath',
    sourceDir,
    '--language',
    'java',
    '--checkerPackIds',
    'taint-flow-jaxrs-default',
    '--ruleConfigFile',
    RULE_CONFIG_JAXRS,
    '--report',
    reportDir,
    '--workerCount',
    '0',
  ])

  const sarifPath = path.join(reportDir, 'report.sarif')
  assert.ok(fs.existsSync(sarifPath), `Expected SARIF report at ${sarifPath}`)
  const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
  const results: SarifResultItem[] = []
  for (const run of sarif.runs ?? []) {
    results.push(...(run.results ?? []))
  }
  return results
}

function hasFindingMatching(
  results: SarifResultItem[],
  fileSuffix: string,
  sinkKeyword: string
): boolean {
  return results.some((item) => {
    const uri = (item.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
    const msg = item.message?.text ?? ''
    const sinkRule = item.sinkInfo?.sinkRule ?? ''
    const sinkAttr = Array.isArray(item.sinkInfo?.sinkAttribute)
      ? item.sinkInfo!.sinkAttribute.join(',')
      : String(item.sinkInfo?.sinkAttribute ?? '')
    return (
      uri.endsWith(fileSuffix) &&
      (sinkAttr.includes(sinkKeyword) || sinkRule.includes(sinkKeyword) || msg.includes(sinkKeyword))
    )
  })
}

describe('Java / Jakarta JAX-RS Framework Support (taint_flow_jaxrs_input)', function () {
  this.timeout(0)

  const tempDirs: string[] = []
  const makeTempDir = (prefix: string): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
    tempDirs.push(dir)
    return dir
  }

  after(() => {
    for (const dir of tempDirs) {
      try {
        fs.rmSync(dir, { recursive: true, force: true })
      } catch {
        // Ignore Windows temp file lock cleanup errors
      }
    }
  })

  describe('Unit Tests: JAX-RS Entrypoint & TaintSource Collector', () => {
    it('1. normalizes javax.ws.rs and jakarta.ws.rs simple and FQN annotation tokens', () => {
      assert.deepStrictEqual(
        extractAnnotationSimpleNames('@jakarta.ws.rs.QueryParam("cmd") @javax.ws.rs.DefaultValue("id")'),
        ['QueryParam', 'DefaultValue']
      )
      assert.deepStrictEqual(
        extractAnnotationSimpleNames('@javax.ws.rs.Path("/v1") @jakarta.ws.rs.POST'),
        ['Path', 'POST']
      )
    })

    it('2. collects all HTTP verb methods (@GET/@POST/@PUT/@DELETE/@PATCH/@HEAD/@OPTIONS) and @Path sub-resources', async () => {
      const root = makeTempDir('yasa-jaxrs-verbs-')
      writeJavaFiles(root, {
        'demo/VerbResource.java': `package demo;
import jakarta.ws.rs.*;

@Path("/verbs")
public class VerbResource {
    @GET public String mGet(@QueryParam("a") String a) { return a; }
    @POST public String mPost(String body) { return body; }
    @PUT public String mPut(String body) { return body; }
    @DELETE public String mDelete(@PathParam("id") String id) { return id; }
    @PATCH public String mPatch(String body) { return body; }
    @HEAD public String mHead(@HeaderParam("h") String h) { return h; }
    @OPTIONS public String mOptions(@QueryParam("o") String o) { return o; }
    @Path("/sub") public Object subLocator(@PathParam("sub") String sub) { return sub; }
    private String internalHelper(String x) { return x; }
}
`,
      })
      Config.maindirPrefix = root
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: [],
        checkerPackIds: [],
        printers: [],
      })
      await analyzer.preProcess(root)
      const { selfCollectJaxrsEntryPoints } = getJaxrsEntryPointAndSource(analyzer.topScope.context.packages)
      const methodNames = selfCollectJaxrsEntryPoints.map((ep: any) => ep.functionName).sort()
      assert.deepStrictEqual(methodNames, [
        'mDelete',
        'mGet',
        'mHead',
        'mOptions',
        'mPatch',
        'mPost',
        'mPut',
        'subLocator',
      ])
    })

    it('3. marks @*Param sources while excluding @Context and @Suspended parameters', async () => {
      const root = makeTempDir('yasa-jaxrs-params-')
      writeJavaFiles(root, {
        'demo/ParamResource.java': `package demo;
import javax.ws.rs.*;
import javax.ws.rs.container.AsyncResponse;
import javax.ws.rs.container.Suspended;
import javax.ws.rs.core.*;

@Path("/params")
public class ParamResource {
    @GET
    public void inspect(
        @QueryParam("q") String q,
        @PathParam("p") String p,
        @HeaderParam("h") String h,
        @CookieParam("c") String c,
        @MatrixParam("m") String m,
        @Context UriInfo uriInfo,
        @Context SecurityContext secCtx,
        @Suspended AsyncResponse asyncResp
    ) {}
}
`,
      })
      Config.maindirPrefix = root
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: [],
        checkerPackIds: [],
        printers: [],
      })
      await analyzer.preProcess(root)
      const { selfCollectJaxrsTaintSource } = getJaxrsEntryPointAndSource(analyzer.topScope.context.packages)
      const sourcePaths = selfCollectJaxrsTaintSource.map((s: any) => s.path).sort()
      assert.deepStrictEqual(sourcePaths, ['c', 'h', 'm', 'p', 'q'])
    })

    it('4. marks unannotated entity body on @POST/@PUT/@PATCH but not on @GET/@DELETE', async () => {
      const root = makeTempDir('yasa-jaxrs-entity-')
      writeJavaFiles(root, {
        'demo/EntityResource.java': `package demo;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;

@Path("/entities")
public class EntityResource {
    @POST
    public void createEntity(String postBody, @Context HttpHeaders headers) {}

    @PUT
    public void updateEntity(String putBody) {}

    @PATCH
    public void patchEntity(String patchBody) {}

    @GET
    public void listEntities(String unannotatedGetArg) {}

    @DELETE
    public void removeEntity(String unannotatedDeleteArg) {}
}
`,
      })
      Config.maindirPrefix = root
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: [],
        checkerPackIds: [],
        printers: [],
      })
      await analyzer.preProcess(root)
      const { selfCollectJaxrsTaintSource } = getJaxrsEntryPointAndSource(analyzer.topScope.context.packages)
      const sourcePaths = selfCollectJaxrsTaintSource.map((s: any) => s.path).sort()
      assert.deepStrictEqual(sourcePaths, ['patchBody', 'postBody', 'putBody'])
    })

    it('5. inherits JAX-RS @Path, HTTP verb, and @PathParam annotations from an implemented interface', async () => {
      const root = makeTempDir('yasa-jaxrs-iface-')
      writeJavaFiles(root, {
        'demo/AccountContract.java': `package demo;
import jakarta.ws.rs.*;

@Path("/accounts")
public interface AccountContract {
    @GET
    @Path("/{accountId}")
    String lookup(@PathParam("accountId") String accountId);
}
`,
        'demo/AccountContractImpl.java': `package demo;

public class AccountContractImpl implements AccountContract {
    @Override
    public String lookup(String idFromImpl) {
        return idFromImpl;
    }
}
`,
      })
      Config.maindirPrefix = root
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: [],
        checkerPackIds: [],
        printers: [],
      })
      await analyzer.preProcess(root)
      const { selfCollectJaxrsEntryPoints, selfCollectJaxrsTaintSource } = getJaxrsEntryPointAndSource(
        analyzer.topScope.context.packages
      )
      assert.strictEqual(selfCollectJaxrsEntryPoints.length, 1)
      assert.strictEqual(selfCollectJaxrsEntryPoints[0].functionName, 'lookup')
      assert.ok(selfCollectJaxrsTaintSource.some((s: any) => s.path === 'idFromImpl' && s.scopeFunc === 'lookup'))
    })

    it('6. ignores non-JAX-RS Retrofit client interfaces that use retrofit2.http.GET', async () => {
      const root = makeTempDir('yasa-jaxrs-retrofit-')
      writeJavaFiles(root, {
        'demo/RetrofitClient.java': `package demo;
import retrofit2.http.GET;
import retrofit2.http.Query;

public interface RetrofitClient {
    @GET("/remote")
    String fetchRemote(@Query("q") String q);
}
`,
      })
      Config.maindirPrefix = root
      const analyzer = new JavaAnalyzer({
        language: 'java',
        sourcePath: root,
        checkerIds: [],
        checkerPackIds: [],
        printers: [],
      })
      await analyzer.preProcess(root)
      const { selfCollectJaxrsEntryPoints } = getJaxrsEntryPointAndSource(analyzer.topScope.context.packages)
      assert.strictEqual(selfCollectJaxrsEntryPoints.length, 0)
    })
  })

  describe('End-to-End Integration Tests: taint-flow-jaxrs-default Full Taint Flows & Sanitizers', () => {
    let fixtureDir: string
    let reportDir: string
    let findings: SarifResultItem[] = []

    before(async () => {
      fixtureDir = makeTempDir('yasa-jaxrs-e2e-src-')
      reportDir = makeTempDir('yasa-jaxrs-e2e-report-')

      writeJavaFiles(fixtureDir, {
        // Case 7: jakarta.ws.rs @GET + @QueryParam -> Command Execution
        'app/CmdResource.java': `package app;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

@Path("/cmd")
public class CmdResource {
    @GET
    @Path("/ping")
    public Response ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return Response.ok().build();
    }
}
`,
        // Case 8: javax.ws.rs @GET + @PathParam -> SQL Injection
        'app/SqlResource.java': `package app;
import javax.ws.rs.*;
import java.sql.Statement;

@Path("/users")
public class SqlResource {
    private Statement statement;

    @GET
    @Path("/{username}")
    public void findUser(@PathParam("username") String username) throws Exception {
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        statement.executeQuery(sql);
    }
}
`,
        // Case 9: @HeaderParam -> JNDI Lookup Injection
        'app/JndiResource.java': `package app;
import jakarta.ws.rs.*;
import javax.naming.InitialContext;

@Path("/jndi")
public class JndiResource {
    @GET
    public void resolveService(@HeaderParam("X-Service-Jndi") String jndiUrl) throws Exception {
        InitialContext ctx = new InitialContext();
        ctx.lookup(jndiUrl);
    }
}
`,
        // Case 10: @CookieParam -> Path Traversal (FileInputStream)
        'app/CookieFileResource.java': `package app;
import javax.ws.rs.*;
import java.io.FileInputStream;

@Path("/theme")
public class CookieFileResource {
    @GET
    public void loadTheme(@CookieParam("themeFile") String themeFile) throws Exception {
        new FileInputStream("/var/www/themes/" + themeFile);
    }
}
`,
        // Case 11: @FormParam on @POST -> SSRF (JAX-RS Client.target & java.net.URL)
        'app/WebhookResource.java': `package app;
import jakarta.ws.rs.*;
import jakarta.ws.rs.client.Client;

@Path("/webhook")
public class WebhookResource {
    private Client httpClient;

    @POST
    public void trigger(@FormParam("callbackUrl") String callbackUrl) {
        httpClient.target(callbackUrl);
    }
}
`,
        // Case 12: @MatrixParam -> Path Traversal (Paths.get / Files.readAllBytes)
        'app/MatrixAssetResource.java': `package app;
import jakarta.ws.rs.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

@Path("/assets")
public class MatrixAssetResource {
    @GET
    public byte[] readAsset(@MatrixParam("rel") String rel) throws Exception {
        Path target = Paths.get("/opt/assets", rel);
        return Files.readAllBytes(target);
    }
}
`,
        // Case 13: @BeanParam DTO class field & getter -> Command Execution
        'app/DiagnosticFilterBean.java': `package app;
import jakarta.ws.rs.QueryParam;

public class DiagnosticFilterBean {
    @QueryParam("toolArg")
    private String toolArg;

    public String getToolArg() {
        return this.toolArg;
    }
}
`,
        'app/BeanParamResource.java': `package app;
import jakarta.ws.rs.*;

@Path("/diag")
public class BeanParamResource {
    @GET
    public void runDiag(@BeanParam DiagnosticFilterBean filter) throws Exception {
        String arg = filter.getToolArg();
        new ProcessBuilder("sh", "-c", arg);
    }
}
`,
        // Case 14: Class-level @QueryParam field injection on resource class -> Path Traversal
        'app/FieldInjectedResource.java': `package app;
import javax.ws.rs.*;
import java.io.File;

@Path("/logs")
public class FieldInjectedResource {
    @QueryParam("logName")
    private String logName;

    @GET
    public void openLog() {
        new File("/var/log/app/" + this.logName);
    }
}
`,
        // Case 15: Unannotated @POST request entity body DTO -> XXE (DocumentBuilder.parse)
        'app/XmlImportRequest.java': `package app;

public class XmlImportRequest {
    private String xmlUri;

    public String getXmlUri() {
        return this.xmlUri;
    }
}
`,
        'app/XmlImportResource.java': `package app;
import jakarta.ws.rs.*;
import javax.xml.parsers.DocumentBuilder;

@Path("/xml")
public class XmlImportResource {
    private DocumentBuilder docBuilder;

    @POST
    public void importXml(XmlImportRequest req) throws Exception {
        docBuilder.parse(req.getXmlUri());
    }
}
`,
        // Case 16: @Context UriInfo & @Context HttpHeaders getters -> Open Redirect & SSRF
        'app/ContextAwareResource.java': `package app;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import java.net.URI;
import java.net.URL;

@Path("/ctx")
public class ContextAwareResource {
    @GET
    @Path("/redirect")
    public Response bounce(@Context UriInfo uriInfo) {
        String next = uriInfo.getQueryParameters().getFirst("next");
        return Response.seeOther(URI.create(next)).build();
    }

    @GET
    @Path("/proxy")
    public void proxyHeader(@Context HttpHeaders headers) throws Exception {
        String upstream = headers.getHeaderString("X-Upstream-Url");
        new URL(upstream);
    }
}
`,
        // Case 17: Interface-driven JAX-RS resource contract -> SQL Injection
        'app/ReportApi.java': `package app;
import jakarta.ws.rs.*;

@Path("/reports")
public interface ReportApi {
    @GET
    @Path("/{orderCol}")
    void exportReport(@PathParam("orderCol") String orderCol) throws Exception;
}
`,
        'app/ReportApiImpl.java': `package app;
import java.sql.Connection;

public class ReportApiImpl implements ReportApi {
    private Connection connection;

    @Override
    public void exportReport(String col) throws Exception {
        connection.prepareStatement("SELECT * FROM reports ORDER BY " + col);
    }
}
`,
        // Case 18: Safe sanitized endpoints (Integer.parseInt, FilenameUtils.getName, @Context, @GET unannotated) -> 0 findings!
        'app/SafeSanitizedResource.java': `package app;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.apache.commons.io.FilenameUtils;
import java.io.FileInputStream;
import java.sql.Statement;

@Path("/safe")
public class SafeSanitizedResource {
    private Statement statement;

    @GET
    @Path("/user/{id}")
    public void safeNumericId(@PathParam("id") String id) throws Exception {
        int numericId = Integer.parseInt(id);
        statement.executeQuery("SELECT * FROM users WHERE id = " + numericId);
    }

    @GET
    @Path("/download")
    public void safeBasename(@QueryParam("file") String file) throws Exception {
        String cleanName = FilenameUtils.getName(file);
        new FileInputStream("/srv/downloads/" + cleanName);
    }

    @GET
    @Path("/principal")
    public void safeContextOnly(@Context SecurityContext securityContext, String unannotatedOnGet) throws Exception {
        statement.executeQuery("SELECT * FROM audit WHERE note = '" + unannotatedOnGet + "'");
    }
}
`,
      })

      findings = await runJaxrsScan(fixtureDir, reportDir)
    })

    it('7. detects Command Execution from jakarta.ws.rs @GET + @QueryParam', () => {
      assert.ok(
        hasFindingMatching(findings, 'CmdResource.java', 'JavaCommandExec'),
        `Expected JavaCommandExec in CmdResource.java, got: ${JSON.stringify(findings.map((f) => f.message?.text))}`
      )
    })

    it('8. detects SQL Injection from javax.ws.rs @GET + @PathParam', () => {
      assert.ok(
        hasFindingMatching(findings, 'SqlResource.java', 'JavaSQLInjection'),
        'Expected JavaSQLInjection in SqlResource.java'
      )
    })

    it('9. detects JNDI Lookup Injection from @HeaderParam', () => {
      assert.ok(
        hasFindingMatching(findings, 'JndiResource.java', 'JavaJNDIInjection'),
        'Expected JavaJNDIInjection in JndiResource.java'
      )
    })

    it('10. detects Path Traversal from @CookieParam into FileInputStream constructor', () => {
      assert.ok(
        hasFindingMatching(findings, 'CookieFileResource.java', 'JavaPathTraversal'),
        'Expected JavaPathTraversal in CookieFileResource.java'
      )
    })

    it('11. detects SSRF from @FormParam on @POST into JAX-RS Client.target', () => {
      assert.ok(
        hasFindingMatching(findings, 'WebhookResource.java', 'JavaSSRF'),
        'Expected JavaSSRF in WebhookResource.java'
      )
    })

    it('12. detects Path Traversal from @MatrixParam into Paths.get / Files.readAllBytes', () => {
      assert.ok(
        hasFindingMatching(findings, 'MatrixAssetResource.java', 'JavaPathTraversal'),
        'Expected JavaPathTraversal in MatrixAssetResource.java'
      )
    })

    it('13. detects Command Execution through @BeanParam DTO @QueryParam field and getter', () => {
      assert.ok(
        hasFindingMatching(findings, 'BeanParamResource.java', 'JavaCommandExec'),
        'Expected JavaCommandExec in BeanParamResource.java'
      )
    })

    it('14. detects Path Traversal from resource class-level @QueryParam field injection', () => {
      assert.ok(
        hasFindingMatching(findings, 'FieldInjectedResource.java', 'JavaPathTraversal'),
        'Expected JavaPathTraversal in FieldInjectedResource.java'
      )
    })

    it('15. detects XXE from unannotated @POST request entity body DTO getter into DocumentBuilder.parse', () => {
      assert.ok(
        hasFindingMatching(findings, 'XmlImportResource.java', 'JavaXXE'),
        'Expected JavaXXE in XmlImportResource.java'
      )
    })

    it('16. detects Open Redirect and SSRF from @Context UriInfo.getQueryParameters and HttpHeaders.getHeaderString', () => {
      assert.ok(
        hasFindingMatching(findings, 'ContextAwareResource.java', 'JaxrsOpenRedirect'),
        'Expected JaxrsOpenRedirect in ContextAwareResource.java'
      )
      assert.ok(
        hasFindingMatching(findings, 'ContextAwareResource.java', 'JavaSSRF'),
        'Expected JavaSSRF in ContextAwareResource.java'
      )
    })

    it('17. detects SQL Injection in an implementation class whose JAX-RS annotations live on its interface', () => {
      assert.ok(
        hasFindingMatching(findings, 'ReportApiImpl.java', 'JavaSQLInjection'),
        'Expected JavaSQLInjection in ReportApiImpl.java'
      )
    })

    it('18. produces 0 false positives on Integer.parseInt, FilenameUtils.getName, @Context, and unannotated @GET parameters', () => {
      const falsePositives = findings.filter((item) => {
        const uri = (item.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
        return uri.endsWith('SafeSanitizedResource.java')
      })
      assert.strictEqual(
        falsePositives.length,
        0,
        `Expected 0 findings in SafeSanitizedResource.java, but got ${falsePositives.length}: ${JSON.stringify(falsePositives)}`
      )
    })
  })
})
